#include "worker.h"
#include "protection.h"
#include "crypto.h"
#include "proto.h"

#include <openssl/crypto.h>

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <stdatomic.h>
#include <time.h>
#include <unistd.h>

#define N_WORKERS 4
#define RESULT_RING 256
/* Bound on queued-but-not-yet-run jobs. Every accepted connection can enqueue
 * up to three (rDNS + ident + DNSBL), so a resolver having a bad day used to
 * let this grow without limit. Past the cap, submit fails and the caller
 * clears its own *_pending flag, so the client proceeds immediately instead
 * of waiting out net.c's 30-second rescue. */
#define QUEUE_MAX 4096

typedef struct qnode {
    job_t job;
    struct qnode *next;
} qnode_t;

/* Each scrypt verify/hash holds ~16 MiB while it runs (crypto.c), so with every worker busy on logins the process would
 * briefly carry 4x that. Letting only two run at once halves the peak; a login burst still clears at ~60/s per pair, and
 * the third and fourth workers stay free for DNS/ident jobs. */
#define SCRYPT_MAX_CONCURRENT 2
static pthread_mutex_t g_smutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_scond = PTHREAD_COND_INITIALIZER;
static int g_scrypt_running = 0;

static void scrypt_enter(void) {
    pthread_mutex_lock(&g_smutex);
    while (g_scrypt_running >= SCRYPT_MAX_CONCURRENT) pthread_cond_wait(&g_scond, &g_smutex);
    g_scrypt_running++;
    pthread_mutex_unlock(&g_smutex);
}

static void scrypt_leave(void) {
    pthread_mutex_lock(&g_smutex);
    g_scrypt_running--;
    pthread_cond_signal(&g_scond);
    pthread_mutex_unlock(&g_smutex);
}

/* A job's secrets are wiped and its zone list freed wherever a queued job is dropped or finished. */
static void job_release(job_t *j) {
    OPENSSL_cleanse(j->secret, sizeof j->secret);
    free(j->zones);
    j->zones = NULL;
}

static pthread_mutex_t g_qmutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_qcond = PTHREAD_COND_INITIALIZER;
static qnode_t *g_qhead = NULL, *g_qtail = NULL;
static int g_qlen = 0;
static volatile int g_running = 0;
static pthread_t g_threads[N_WORKERS];
static int g_nthreads = 0;

/* conn_ids of clients that disconnected: queued jobs for them are skipped at
 * dequeue instead of burning a worker for a full resolver/ident timeout whose
 * result nobody will read. Small ring -- a miss only costs the wasted work. */
#define CANCEL_RING 512
static uint64_t g_cancelled[CANCEL_RING];
static int g_cancel_next = 0;

void worker_cancel(uint64_t conn_id) {
    pthread_mutex_lock(&g_qmutex);
    g_cancelled[g_cancel_next] = conn_id;
    g_cancel_next = (g_cancel_next + 1) % CANCEL_RING;
    pthread_mutex_unlock(&g_qmutex);
}

/* Caller holds g_qmutex. */
static int is_cancelled(uint64_t conn_id) {
    for (int i = 0; i < CANCEL_RING; i++) if (g_cancelled[i] == conn_id) return 1;
    return 0;
}

static pthread_mutex_t g_rmutex = PTHREAD_MUTEX_INITIALIZER;
static job_result_t g_results[RESULT_RING];
static int g_result_head = 0, g_result_tail = 0;
static int g_wake[2] = {-1, -1};

int worker_wake_fd(void) { return g_wake[0]; }

void worker_drain_wake(void) {
    char buf[64];
    while (read(g_wake[0], buf, sizeof buf) > 0) {}
}

void worker_wake(void) {
    pthread_mutex_lock(&g_rmutex); /* worker_pool_stop may be closing the pipe under a thread it doesn't join */
    if (g_wake[1] >= 0 && write(g_wake[1], "", 1) < 0) { /* EAGAIN: pipe already full of wakeups -- fine */ }
    pthread_mutex_unlock(&g_rmutex);
}

static void push_result(const job_result_t *r) {
    pthread_mutex_lock(&g_rmutex);
    int next = (g_result_tail + 1) % RESULT_RING;
    if (next != g_result_head) { /* ring full: drop -- the client's own timeout tick will move on */
        g_results[g_result_tail] = *r;
        g_result_tail = next;
    }
    pthread_mutex_unlock(&g_rmutex);
    worker_wake();
}

int worker_poll_results(job_result_t *out, int max) {
    int n = 0;
    pthread_mutex_lock(&g_rmutex);
    while (g_result_head != g_result_tail && n < max) {
        out[n++] = g_results[g_result_head];
        g_result_head = (g_result_head + 1) % RESULT_RING;
    }
    pthread_mutex_unlock(&g_rmutex);
    return n;
}

/* `ip` (IPv4, or IPv6 in any form including our "0::1") as a socket address with `port`. Its length, 0 if not an IP. */
static socklen_t ip_sockaddr(const char *ip, int port, struct sockaddr_storage *ss) {
    memset(ss, 0, sizeof *ss);
    struct sockaddr_in *s4 = (struct sockaddr_in *)ss;
    struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)ss;
    if (inet_pton(AF_INET, ip, &s4->sin_addr) == 1) {
        s4->sin_family = AF_INET; s4->sin_port = htons((uint16_t)port);
        return sizeof *s4;
    }
    if (inet_pton(AF_INET6, ip, &s6->sin6_addr) == 1) {
        s6->sin6_family = AF_INET6; s6->sin6_port = htons((uint16_t)port);
        return sizeof *s6;
    }
    return 0;
}

static int do_rdns(const char *ip, char *out, size_t outsz) {
    struct sockaddr_storage sa;
    socklen_t salen = ip_sockaddr(ip, 0, &sa);
    if (!salen) return 0;
    char host[256];
    /* NI_NAMEREQD: fail (rather than fall back to the numeric IP) when
     * there's no PTR record -- "not found" must look like "not found". */
    if (getnameinfo((struct sockaddr *)&sa, salen, host, sizeof host, NULL, 0, NI_NAMEREQD) != 0) return 0;
    /* The PTR record is controlled by whoever owns the IP block: reject
     * junk characters and require forward confirmation (the name must
     * resolve back to this IP), or anyone could claim e.g. staff.example. */
    if (!irc_valid_host(host)) return 0;
    struct addrinfo hints, *res, *ai;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = sa.ss_family;
    hints.ai_socktype = SOCK_STREAM; /* one entry per address, not one per socket type */
    if (getaddrinfo(host, NULL, &hints, &res) != 0) return 0;
    char want[64], got[64];
    if (irc_ip_normalize(ip, want, sizeof want) != 0) { freeaddrinfo(res); return 0; }
    int confirmed = 0;
    for (ai = res; ai && !confirmed; ai = ai->ai_next)
        confirmed = irc_sockaddr_ip(ai->ai_addr, got, sizeof got, NULL) == 0 && strcmp(got, want) == 0;
    freeaddrinfo(res);
    if (!confirmed) return 0;
    snprintf(out, outsz, "%s", host);
    return 1;
}

/* Asks one DNSBL zone about `ip` and stores the reply code of every answer (the last octet) in codes: an address can be
 * listed for several reasons at once, and the caller's policy may care about any of them. Returns 0 when the zone gave no
 * answer at all (the resolver failed), which is not the same as "not listed". */
static int do_dnsbl(const char *ip, const char *zone, int16_t *codes) {
    /* The reversed name: 4.3.2.1 for IPv4, the 32 nibbles backwards for IPv6 (the convention zones that list IPv6 use;
     * one that doesn't simply answers "not listed"). */
    char rev[80];
    unsigned char a6[16];
    unsigned int a, b, c, d;
    if (sscanf(ip, "%u.%u.%u.%u", &a, &b, &c, &d) == 4 && strchr(ip, ':') == NULL) {
        snprintf(rev, sizeof rev, "%u.%u.%u.%u", d, c, b, a);
    } else if (inet_pton(AF_INET6, ip, a6) == 1) {
        char *w = rev;
        for (int i = 15; i >= 0; i--) w += sprintf(w, "%x.%x.", a6[i] & 0xf, a6[i] >> 4);
        w[-1] = '\0';
    } else {
        return 1;
    }
    char query[340];
    snprintf(query, sizeof query, "%s.%s", rev, zone);
    struct addrinfo hints, *res;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM; /* one entry per address, not one per socket type */
    int rc = getaddrinfo(query, NULL, &hints, &res);
    if (rc != 0) return rc != EAI_AGAIN && rc != EAI_FAIL;
    int n = 0;
    for (struct addrinfo *ai = res; ai && n < BL_CODES; ai = ai->ai_next) {
        int code = protection_bl_code(ntohl(((struct sockaddr_in *)ai->ai_addr)->sin_addr.s_addr));
        if (code >= 0) codes[n++] = (int16_t)code;
    }
    freeaddrinfo(res);
    return 1;
}

/* A zone that stops answering would hold every new connection for the whole timeout, and leave a stuck resolver thread
 * behind each time. After ZONE_FAILS lookups in a row without an answer only one connection every ZONE_REST seconds
 * still asks it, until it answers. */
#define ZONE_FAILS 3
#define ZONE_REST 30
static struct { char name[256]; int fails; time_t next; } g_zones[WORKER_MAX_ZONES];
static int g_zone_evict = 0;
static pthread_mutex_t g_zmutex = PTHREAD_MUTEX_INITIALIZER;

/* Caller holds g_zmutex. -1 = not known (yet). */
static int zone_find(const char *zone) {
    for (int i = 0; i < WORKER_MAX_ZONES; i++) if (strcmp(g_zones[i].name, zone) == 0) return i;
    return -1;
}

static int zone_due(const char *zone) {
    int due = 1;
    time_t now = time(NULL);
    pthread_mutex_lock(&g_zmutex);
    int i = zone_find(zone);
    if (i >= 0 && g_zones[i].fails >= ZONE_FAILS) {
        due = now >= g_zones[i].next;
        if (due) g_zones[i].next = now + ZONE_REST; /* this one tries; the others don't wait for it */
    }
    pthread_mutex_unlock(&g_zmutex);
    return due;
}

static void zone_result(const char *zone, int answered) {
    pthread_mutex_lock(&g_zmutex);
    int i = zone_find(zone);
    if (i < 0 && !answered) { /* only zones with trouble take a slot */
        i = zone_find("");
        if (i < 0) { i = g_zone_evict; g_zone_evict = (g_zone_evict + 1) % WORKER_MAX_ZONES; }
        snprintf(g_zones[i].name, sizeof g_zones[i].name, "%s", zone);
        g_zones[i].fails = 0;
    }
    if (i >= 0) {
        if (answered) g_zones[i].fails = 0;
        else if (++g_zones[i].fails >= ZONE_FAILS) g_zones[i].next = time(NULL) + ZONE_REST;
    }
    pthread_mutex_unlock(&g_zmutex);
}

int worker_zone_down(const char *zone) {
    pthread_mutex_lock(&g_zmutex);
    int i = zone_find(zone), down = i >= 0 && g_zones[i].fails >= ZONE_FAILS;
    pthread_mutex_unlock(&g_zmutex);
    return down;
}

/* --- bounded resolver calls ------------------------------------------------
 *
 * getaddrinfo/getnameinfo have no timeout knob that works on both glibc and
 * macOS's libinfo (glibc's per-thread _res isn't honored by macOS at all), so
 * dnsbl.timeout / security.rdns_timeout used to be parsed, range-checked, and
 * then silently ignored -- a resolver that never answered parked one of the
 * N_WORKERS threads for as long as it felt like.
 *
 * Run the blocking call on a detached helper thread (a DNSBL job: one per zone,
 * so a slow zone can't hold up the others) and wait on a timed condvar instead:
 * the worker gives up after exactly the configured timeout with the answers it
 * has and goes back to the queue, while the helpers finish (or don't) on their
 * own time. The shared block is refcounted because either side can be last to
 * let go of it. */
typedef struct {
    pthread_mutex_t mu;
    pthread_cond_t cv;
    int left; /* lookups still running */
    int refs;
    job_type_t type;
    char ip[64];
    char (*zones)[256];
    int success;    /* JOB_RDNS */
    char text[256]; /* JOB_RDNS */
    int answered[WORKER_MAX_ZONES];
    int16_t codes[WORKER_MAX_ZONES][BL_CODES];
} dns_call_t;

typedef struct { dns_call_t *c; int zone; } dns_part_t; /* what one helper thread looks up */

static void dns_call_release(dns_call_t *c) {
    pthread_mutex_lock(&c->mu);
    int last = (--c->refs == 0);
    pthread_mutex_unlock(&c->mu);
    if (last) {
        pthread_mutex_destroy(&c->mu);
        pthread_cond_destroy(&c->cv);
        free(c->zones);
        free(c);
    }
}

/* Resolver helpers that outlive their worker's deadline stay blocked inside
 * libc for as long as the resolver takes; cap them so a hostile or dead
 * resolver can't pile up threads (and their stacks). Room for every worker asking every zone, and some stuck ones. */
#define MAX_DNS_HELPERS (N_WORKERS * WORKER_MAX_ZONES + 32)
static atomic_int g_dns_helpers = 0;

static void *dns_call_main(void *arg) {
    dns_part_t part = *(dns_part_t *)arg;
    free(arg);
    dns_call_t *c = part.c;
    char text[256] = "";
    int16_t codes[BL_CODES];
    memset(codes, 0xff, sizeof codes); /* all -1 */
    int ok = c->type == JOB_RDNS ? do_rdns(c->ip, text, sizeof text) : do_dnsbl(c->ip, c->zones[part.zone], codes);
    pthread_mutex_lock(&c->mu);
    if (c->type == JOB_RDNS) {
        c->success = ok;
        memcpy(c->text, text, sizeof text);
    } else {
        c->answered[part.zone] = ok;
        memcpy(c->codes[part.zone], codes, sizeof codes);
    }
    if (--c->left == 0) pthread_cond_signal(&c->cv);
    pthread_mutex_unlock(&c->mu);
    atomic_fetch_sub(&g_dns_helpers, 1);
    dns_call_release(c);
    return NULL;
}

/* Starts one helper for `c` (zone: which one, DNSBL only). 0 when it couldn't be. */
static int dns_spawn(dns_call_t *c, int zone) {
    if (atomic_fetch_add(&g_dns_helpers, 1) >= MAX_DNS_HELPERS) { atomic_fetch_sub(&g_dns_helpers, 1); return 0; }
    dns_part_t *part = malloc(sizeof *part);
    if (!part) { atomic_fetch_sub(&g_dns_helpers, 1); return 0; }
    part->c = c;
    part->zone = zone;
    pthread_mutex_lock(&c->mu);
    c->left++;
    c->refs++;
    pthread_mutex_unlock(&c->mu);
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    pthread_t th;
    int rc = pthread_create(&th, &attr, dns_call_main, part);
    pthread_attr_destroy(&attr);
    if (rc == 0) return 1;
    free(part);
    atomic_fetch_sub(&g_dns_helpers, 1);
    pthread_mutex_lock(&c->mu); /* no helper to do its share */
    c->left--;
    c->refs--;
    pthread_mutex_unlock(&c->mu);
    return 0;
}

/* Runs `job`'s resolver lookups under a hard deadline and fills `r` with what was answered in time. */
static void dns_with_timeout(const job_t *job, job_result_t *r) {
    double timeout = job->timeout > 0 ? job->timeout : 5.0;
    dns_call_t *c = calloc(1, sizeof *c);
    if (!c) return;
    pthread_mutex_init(&c->mu, NULL);
    pthread_cond_init(&c->cv, NULL);
    c->refs = 1; /* this thread; dns_spawn adds the helpers' */
    c->type = job->type;
    snprintf(c->ip, sizeof c->ip, "%s", job->ip);
    memset(c->codes, 0xff, sizeof c->codes);
    int asked[WORKER_MAX_ZONES] = {0}, n = job->n_zones < WORKER_MAX_ZONES ? job->n_zones : WORKER_MAX_ZONES;
    if (job->type == JOB_RDNS) {
        dns_spawn(c, 0);
    } else if (job->zones && n > 0) { /* a helper can outlive the queued job, so they get their own copy of the zone list */
        c->zones = malloc((size_t)n * sizeof *job->zones);
        if (c->zones) memcpy(c->zones, job->zones, (size_t)n * sizeof *job->zones);
        for (int i = 0; c->zones && i < n; i++) asked[i] = zone_due(c->zones[i]) && dns_spawn(c, i);
    }

    struct timespec deadline;
    clock_gettime(CLOCK_REALTIME, &deadline);
    time_t whole = (time_t)timeout;
    deadline.tv_sec += whole;
    deadline.tv_nsec += (long)((timeout - (double)whole) * 1e9);
    if (deadline.tv_nsec >= 1000000000L) { deadline.tv_sec++; deadline.tv_nsec -= 1000000000L; }

    int answered[WORKER_MAX_ZONES];
    pthread_mutex_lock(&c->mu);
    while (c->left > 0) {
        if (pthread_cond_timedwait(&c->cv, &c->mu, &deadline) == ETIMEDOUT) break;
    }
    r->success = c->success;
    snprintf(r->text, sizeof r->text, "%s", c->text);
    memcpy(r->zone_code, c->codes, sizeof r->zone_code);
    memcpy(answered, c->answered, sizeof answered);
    pthread_mutex_unlock(&c->mu);
    for (int i = 0; i < n && job->type == JOB_DNSBL; i++) {
        if (asked[i]) zone_result(job->zones[i], answered[i]);
        if (r->zone_code[i][0] >= 0) r->success = 1;
    }
    dns_call_release(c);
}

/* connect(2) ignores SO_SNDTIMEO/SO_RCVTIMEO, so an ident probe to a
 * blackholed client address used to park a worker thread for the OS SYN
 * timeout (~75s on both Linux and macOS) -- four of those wedged the entire
 * pool, including every scrypt verify. Non-blocking connect + poll gives the
 * configured ident_timeout real teeth. Leaves the fd blocking on success. */
static int connect_with_timeout(int fd, const struct sockaddr *sa, socklen_t slen, double timeout) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) return -1;
    if (connect(fd, sa, slen) != 0) {
        if (errno != EINPROGRESS) return -1;
        struct pollfd pfd = {.fd = fd, .events = POLLOUT, .revents = 0};
        int ms = (int)(timeout * 1000);
        if (ms < 1) ms = 1;
        if (poll(&pfd, 1, ms) <= 0) return -1;
        int err = 0;
        socklen_t elen = sizeof err;
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &elen) != 0 || err != 0) return -1;
    }
    fcntl(fd, F_SETFL, flags);
    return 0;
}

static double mono_now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

/* RFC 1413: connect to the client's own IP on port 113, ask "<remote_port>,<local_port>", take the name from the reply.
 * `timeout` is for all of it: an identd that sends a byte now and then can't hold the worker. */
static int do_ident(const job_t *j, char *out, size_t outsz) {
    double timeout = j->timeout > 0 ? j->timeout : 3.0, end = mono_now() + timeout;
    struct sockaddr_storage sa, me;
    socklen_t salen = ip_sockaddr(j->ip, 113, &sa), melen = ip_sockaddr(j->local_ip, 0, &me);
    if (!salen) return 0;
    int fd = socket(sa.ss_family, SOCK_STREAM, 0);
    if (fd < 0) return 0;
    /* An identd looks for a connection between the two addresses of the query, so it must come from the address the client
     * connected to: a server with several addresses heard NO-USER. If that fails, any address is worth a try. */
    if (melen && me.ss_family == sa.ss_family) (void)bind(fd, (struct sockaddr *)&me, melen);

    char buf[256];
    int n = snprintf(buf, sizeof buf, "%d,%d\r\n", j->remote_port, j->local_port);
    if (connect_with_timeout(fd, (struct sockaddr *)&sa, salen, timeout) != 0 || write(fd, buf, (size_t)n) != n) { close(fd); return 0; }

    size_t len = 0;
    while (len + 1 < sizeof buf && !memchr(buf, '\n', len)) { /* the line may come in pieces */
        struct pollfd pfd = {.fd = fd, .events = POLLIN, .revents = 0};
        int ms = (int)((end - mono_now()) * 1000);
        if (ms <= 0 || poll(&pfd, 1, ms) <= 0) break;
        ssize_t got = read(fd, buf + len, sizeof buf - 1 - len);
        if (got <= 0) break;
        len += (size_t)got;
    }
    close(fd);
    buf[len] = '\0';
    return irc_ident_parse(buf, out, outsz < 33 ? outsz : 33);
}

static void *worker_main(void *arg) {
    (void)arg;
    for (;;) {
        pthread_mutex_lock(&g_qmutex);
        while (g_running && !g_qhead) pthread_cond_wait(&g_qcond, &g_qmutex);
        if (!g_running && !g_qhead) { pthread_mutex_unlock(&g_qmutex); break; }
        qnode_t *node = g_qhead;
        if (node) {
            g_qhead = node->next;
            if (!g_qhead) g_qtail = NULL;
            g_qlen--;
        }
        int skip = node && node->job.conn_id != 0 && is_cancelled(node->job.conn_id);
        pthread_mutex_unlock(&g_qmutex);
        if (!node) continue;
        if (skip) { job_release(&node->job); free(node); continue; }

        job_result_t r;
        memset(&r, 0, sizeof r);
        r.type = node->job.type;
        r.conn_id = node->job.conn_id;
        r.purpose = node->job.purpose;
        r.gen = node->job.gen;
        snprintf(r.ip, sizeof r.ip, "%s", node->job.ip);
        switch (node->job.type) {
            case JOB_RDNS:
            case JOB_DNSBL:
                memset(r.zone_code, 0xff, sizeof r.zone_code); /* all -1 */
                dns_with_timeout(&node->job, &r);
                break;
            case JOB_IDENT:
                r.success = do_ident(&node->job, r.text, sizeof r.text);
                break;
            case JOB_SASL:
                scrypt_enter();
                r.success = crypto_verify_password(node->job.secret, node->job.hash);
                scrypt_leave();
                break;
            case JOB_HASH:
                scrypt_enter();
                r.success = crypto_hash_password(node->job.secret, r.text, sizeof r.text) == 0;
                scrypt_leave();
                break;
        }
        job_release(&node->job);
        push_result(&r);
        free(node);
    }
    return NULL;
}

void worker_pool_start(void) {
    if (pipe(g_wake) == 0) {
        for (int i = 0; i < 2; i++) {
            fcntl(g_wake[i], F_SETFL, fcntl(g_wake[i], F_GETFL, 0) | O_NONBLOCK);
            fcntl(g_wake[i], F_SETFD, FD_CLOEXEC);
        }
    }
    g_running = 1;
    /* Track how many actually started: joining an uninitialized pthread_t in
     * worker_pool_stop is undefined behaviour. */
    g_nthreads = 0;
    for (int i = 0; i < N_WORKERS; i++)
        if (pthread_create(&g_threads[g_nthreads], NULL, worker_main, NULL) == 0) g_nthreads++;
}

void worker_pool_stop(void) {
    pthread_mutex_lock(&g_qmutex);
    g_running = 0;
    pthread_cond_broadcast(&g_qcond);
    pthread_mutex_unlock(&g_qmutex);
    for (int i = 0; i < g_nthreads; i++) pthread_join(g_threads[i], NULL);
    g_nthreads = 0;
    while (g_qhead) {
        qnode_t *n = g_qhead;
        g_qhead = n->next;
        job_release(&n->job);
        free(n);
    }
    g_qtail = NULL;
    g_qlen = 0;
    pthread_mutex_lock(&g_rmutex);
    for (int i = 0; i < 2; i++) if (g_wake[i] >= 0) { close(g_wake[i]); g_wake[i] = -1; }
    pthread_mutex_unlock(&g_rmutex);
}

int worker_submit(const job_t *job) {
    /* Auth (scrypt, ~30ms, with a user actively waiting on it) jumps the
     * queue ahead of the DNS jobs, each of which can sit for its full
     * resolver timeout -- otherwise a burst of new connections parks every
     * login behind their lookups. */
    int is_auth = (job->type == JOB_SASL || job->type == JOB_HASH);
    pthread_mutex_lock(&g_qmutex);
    if (g_qlen >= QUEUE_MAX) { pthread_mutex_unlock(&g_qmutex); free(job->zones); return -1; }
    qnode_t *node = malloc(sizeof *node);
    if (!node) { pthread_mutex_unlock(&g_qmutex); free(job->zones); return -1; }
    node->job = *job;
    node->next = NULL;
    if (is_auth) {
        node->next = g_qhead;
        g_qhead = node;
        if (!g_qtail) g_qtail = node;
    } else {
        if (g_qtail) g_qtail->next = node; else g_qhead = node;
        g_qtail = node;
    }
    g_qlen++;
    pthread_cond_signal(&g_qcond);
    pthread_mutex_unlock(&g_qmutex);
    return 0;
}
