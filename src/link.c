#include "link.h"
#include "ev.h"
#include "channel.h"
#include "cmd.h"
#include "crypto.h"
#include "log.h"
#include "net.h"
#include "proto.h"
#include "server.h"
#include "worker.h"

#include <openssl/crypto.h>
#include <openssl/err.h>

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

/* --- TLS (optional, [links] tls=true) --------------------------------------
 * Hub side reuses srv->tls_ctx (the same cert the client-facing TLS listener
 * uses -- config.c requires [tls] enabled whenever [links] tls+mode=hub).
 * Leaf side dials out as a TLS client, honoring tls_insecure_skip_verify;
 * its SSL_CTX is created once, lazily, and freed at shutdown. */

static void send_member_line(link_conn_t *lc, const char *cmd, channel_t *chan, client_t *u, int rank, const char *flag);

/* The address spellings this server uses for the machine it runs on. */
static int link_ip_is_loopback(const char *ip) { return strncmp(ip, "127.", 4) == 0 || strcmp(ip, "0::1") == 0; }
static ssize_t link_io_read(link_conn_t *lc, void *buf, size_t len) {
    if (!lc->ssl) return read(lc->fd, buf, len);
    ERR_clear_error();
    int n = SSL_read(lc->ssl, buf, (int)len);
    if (n > 0) return n;
    int err = SSL_get_error(lc->ssl, n);
    if (err == SSL_ERROR_ZERO_RETURN) return 0;
    if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) { errno = EAGAIN; return -1; }
    SSL_set_quiet_shutdown(lc->ssl, 1); /* a failed session gets no close_notify (tls_close) */
    errno = EIO;
    return -1;
}

static ssize_t link_io_write(link_conn_t *lc, const void *buf, size_t len) {
    if (!lc->ssl) return write(lc->fd, buf, len);
    ERR_clear_error();
    int n = SSL_write(lc->ssl, buf, (int)len);
    if (n > 0) return n;
    int err = SSL_get_error(lc->ssl, n);
    if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) { errno = EAGAIN; return -1; }
    SSL_set_quiet_shutdown(lc->ssl, 1);
    errno = EIO;
    return -1;
}

static SSL_CTX *g_leaf_tls_ctx;

/* A certificate is never judged by its chain on a pinned link (or for a hub requesting one): the fingerprint is. */
static int accept_any_cert(int preverify_ok, X509_STORE_CTX *ctx) { (void)preverify_ok; (void)ctx; return 1; }

/* The dialing side presents this server's own [tls] certificate when it has one, so a hub can pin it. Rebuilt after
 * a /REHASH (link_tls_cleanup) to pick up a renewed certificate. */
static SSL_CTX *leaf_tls_ctx(server_t *srv) {
    if (!g_leaf_tls_ctx) {
        g_leaf_tls_ctx = SSL_CTX_new(TLS_client_method());
        if (!g_leaf_tls_ctx) return NULL;
        SSL_CTX_set_default_verify_paths(g_leaf_tls_ctx);
        char cert[CFG_PATH], key[CFG_PATH];
        config_tls_cert_path(&srv->cfg, cert, sizeof cert);
        config_tls_key_path(&srv->cfg, key, sizeof key);
        if (access(cert, R_OK) == 0 && access(key, R_OK) == 0) {
            if (SSL_CTX_use_certificate_chain_file(g_leaf_tls_ctx, cert) != 1 ||
                SSL_CTX_use_PrivateKey_file(g_leaf_tls_ctx, key, SSL_FILETYPE_PEM) != 1) {
                log_warn("link", "could not load %s / %s to present on outgoing links -- dialing without a certificate", cert, key);
                ERR_clear_error();
            }
        }
    }
    return g_leaf_tls_ctx;
}

/* 1 if `lc`'s peer presented the certificate pinned as `want` (lowercase hex), else `why` says what it did. */
static int fingerprint_ok(link_conn_t *lc, const char *name, const char *want, char *why, size_t whysz) {
    char got[65];
    if (crypto_peer_fingerprint(lc->ssl, got, sizeof got) != 0) {
        snprintf(why, whysz, "link '%s' presented no TLS certificate, but its fingerprint is pinned", name);
        return 0;
    }
    if (strcmp(got, want) != 0) {
        snprintf(why, whysz, "link '%s' presented certificate sha256:%s, not the pinned sha256:%s", name, got, want);
        return 0;
    }
    return 1;
}

void link_tls_cleanup(void) {
    if (g_leaf_tls_ctx) { SSL_CTX_free(g_leaf_tls_ctx); g_leaf_tls_ctx = NULL; }
}

void link_tls_try_handshake(server_t *srv, link_conn_t *lc) {
    if (lc->tls_sniff) { /* loopback: a TLS ClientHello starts with 0x16, anything else is a plain link (services) */
        unsigned char b;
        ssize_t n = recv(lc->fd, &b, 1, MSG_PEEK);
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return;
        if (n <= 0) { link_close(srv, lc); return; }
        lc->tls_sniff = 0;
        if (b != 0x16) {
            SSL_free(lc->ssl);
            lc->ssl = NULL;
            lc->tls_handshaking = lc->tls_want_write = 0;
            log_info("link", "inbound link from %s (fd=%d) is plain text -- allowed from loopback only", lc->ip, lc->fd);
            return; /* the peeked bytes are still queued: the next poll reads them as link lines */
        }
    }
    ERR_clear_error();
    int rc = SSL_accept(lc->ssl);
    if (rc == 1) {
        lc->tls_handshaking = 0;
        lc->tls_want_write = 0;
        log_info("link", "TLS handshake complete for inbound link (fd=%d): %s/%s",
                  lc->fd, SSL_get_version(lc->ssl), SSL_get_cipher_name(lc->ssl));
        return;
    }
    int err = SSL_get_error(lc->ssl, rc);
    if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
        lc->tls_want_write = (err == SSL_ERROR_WANT_WRITE); /* see net.c's tls_try_handshake */
        return;
    }
    char errbuf[256];
    ERR_error_string_n(ERR_get_error(), errbuf, sizeof errbuf);
    log_warn("link", "inbound TLS handshake failed (fd=%d): err=%d (%s)", lc->fd, err, errbuf);
    link_close(srv, lc);
}

int link_start_hub(server_t *srv) {
    if (!srv->cfg.links.enabled || strcmp(srv->cfg.links.mode, "leaf") == 0) return -1;
    int fd = net_listen(srv->cfg.links.bind, srv->cfg.links.port);
    if (fd < 0) {
        log_error("link", "could not bind link listener %s:%d", srv->cfg.links.bind, srv->cfg.links.port);
        return -1;
    }
    srv->link_listen_fd = fd;
    log_info("link", "link listener up on %s:%d (hub mode)", srv->cfg.links.bind, srv->cfg.links.port);
    return fd;
}

/* --- dialing out -------------------------------------------------------------------------------------------------------
 * What can block (the name lookup, connect, TLS, waiting for the peer's SERVER) runs on a thread of its own, one per attempt.
 * On the main loop, an uplink that took the connection and then said nothing froze every client for four seconds at each
 * retry, and a dead resolver for longer. The thread works on copies and never touches the server, nor the log (its hook
 * notifies opers): it leaves its result in the dial_t, sets `done` and wakes the main loop, which does the rest
 * (link_dial_collect). Attempts queue and run one at a time, see dial_next. */
typedef struct dial {
    char name[CFG_STR], host[CFG_STR], fingerprint[65];
    int port, ipv6;
    char hello[1400];   /* our PASS, CAPAB and SERVER lines */
    link_conn_t *lc;    /* the connection being made, on srv->links only once it is a link */
    char answer[512];   /* the peer's SERVER line */
    char why[400];      /* what went wrong; "" = it answered */
    uint64_t by;        /* main loop: conn_id of the oper whose CONNECT it is, 0 = none */
    int started;        /* main loop: its turn came */
    atomic_int done;    /* the last thing the thread sets */
    struct dial *next;
} dial_t;
static dial_t *g_dials; /* main loop: the queue, only the first one is ever started */

#define LINK_DIAL_TIMEOUT_MS 2000      /* each address the name has */
#define LINK_HANDSHAKE_TIMEOUT_MS 2000 /* each read or write after that */

/* Blocking-with-timeout I/O for the handshake, through lc->ssl when set. */
static int read_line_blocking(link_conn_t *lc, char *out, size_t outsz, int timeout_ms) {
    size_t len = 0;
    time_t deadline = time(NULL) + (timeout_ms / 1000) + 1;
    while (time(NULL) < deadline && len + 1 < outsz) {
        char c;
        ssize_t n = link_io_read(lc, &c, 1);
        if (n > 0) {
            if (c == '\n') { out[len] = '\0'; return 0; }
            if (c != '\r') out[len++] = c;
            continue;
        }
        if (n < 0 && errno == EAGAIN) {
            struct pollfd pfd = {.fd = lc->fd, .events = POLLIN};
            if (poll(&pfd, 1, timeout_ms) <= 0) return -1;
            continue;
        }
        return -1; /* EOF or a hard error */
    }
    return -1;
}

static int write_blocking(link_conn_t *lc, const char *buf) {
    size_t sent = 0, len = strlen(buf);
    while (sent < len) {
        ssize_t n = link_io_write(lc, buf + sent, len - sent);
        if (n > 0) { sent += (size_t)n; continue; }
        if (n < 0 && errno == EAGAIN) {
            struct pollfd pfd = {.fd = lc->fd, .events = POLLOUT};
            if (poll(&pfd, 1, LINK_HANDSHAKE_TIMEOUT_MS) <= 0) return -1;
            continue;
        }
        return -1;
    }
    return 0;
}

/* connect() with a limit (the system's own is over a minute), then the same for every read and write on the socket. */
static int connect_bounded(int fd, const struct sockaddr *sa, socklen_t slen, int timeout_ms) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) return -1;
    if (connect(fd, sa, slen) != 0) {
        if (errno != EINPROGRESS) return -1;
        struct pollfd pfd = {.fd = fd, .events = POLLOUT, .revents = 0};
        if (poll(&pfd, 1, timeout_ms) <= 0) return -1;
        int err = 0;
        socklen_t elen = sizeof err;
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &elen) != 0 || err != 0) return -1;
    }
    fcntl(fd, F_SETFL, flags); /* the handshake wants blocking semantics */
    struct timeval tv = {.tv_sec = LINK_HANDSHAKE_TIMEOUT_MS / 1000, .tv_usec = 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    return 0;
}

/* IPv4 only unless [server] ipv6 is on; then each address `host` has, in the resolver's order (IPv6 first where it's
 * preferred), until one connects. */
static int dial_uplink(const char *host, int port, int ipv6) {
    struct addrinfo hints, *res;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = ipv6 ? AF_UNSPEC : AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    char portbuf[16];
    snprintf(portbuf, sizeof portbuf, "%d", port);
    if (getaddrinfo(host, portbuf, &hints, &res) != 0) return -1;
    int fd = -1;
    for (struct addrinfo *ai = res; ai && fd < 0; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) continue;
        fcntl(fd, F_SETFD, FD_CLOEXEC); /* RESTART may exec while this is under way */
        if (connect_bounded(fd, ai->ai_addr, ai->ai_addrlen, LINK_DIAL_TIMEOUT_MS) != 0) { close(fd); fd = -1; }
    }
    freeaddrinfo(res);
    return fd;
}

/* The thread's work: from the name to the peer's SERVER line. */
static void dial_run(dial_t *d) {
    link_conn_t *lc = d->lc;
    lc->fd = dial_uplink(d->host, d->port, d->ipv6);
    if (lc->fd < 0) { snprintf(d->why, sizeof d->why, "could not connect to %s:%d", d->host, d->port); return; }
    if (lc->ssl) {
        SSL_set_fd(lc->ssl, lc->fd);
        ERR_clear_error();
        if (SSL_connect(lc->ssl) != 1) {
            char errbuf[128] = "no answer";
            unsigned long e = ERR_get_error();
            if (e) ERR_error_string_n(e, errbuf, sizeof errbuf);
            snprintf(d->why, sizeof d->why, "TLS handshake to %s:%d failed: %s", d->host, d->port, errbuf);
            return;
        }
        if (d->fingerprint[0] && !fingerprint_ok(lc, d->name, d->fingerprint, d->why, sizeof d->why)) return; /* before PASS: never hand a password to the wrong server */
    }
    if (write_blocking(lc, d->hello) != 0) { snprintf(d->why, sizeof d->why, "write failed sending handshake to %s:%d", d->host, d->port); return; }
    for (int tries = 0; ; tries++) { /* the peer may send CAPAB before its SERVER line */
        if (tries >= 4 || read_line_blocking(lc, d->answer, sizeof d->answer, LINK_HANDSHAKE_TIMEOUT_MS) != 0) {
            snprintf(d->why, sizeof d->why, "peer '%s' did not respond to the handshake", d->name);
            return;
        }
        char line[sizeof d->answer];
        irc_message_t msg;
        memcpy(line, d->answer, sizeof line);
        if (irc_parse_line(line, &msg) != 0) continue;
        const char *last = msg.nparams ? msg.params[msg.nparams - 1] : "?";
        if (strcasecmp(msg.command, "ERROR") == 0) { snprintf(d->why, sizeof d->why, "peer '%s' refused the link: %.200s", d->name, last); return; }
        if (strcasecmp(msg.command, "CAPAB") != 0) return;
        if (strstr(last, "SEKURNET")) snprintf(lc->peer_capab, sizeof lc->peer_capab, "%s", last);
    }
}

static void *dial_main(void *arg) {
    dial_t *d = arg;
    dial_run(d);
    atomic_store(&d->done, 1); /* the main loop may free it from here on */
    worker_wake();
    return NULL;
}

/* The [[links.peers]] entry with `host` an attempt is for, -1 if a rehash took it away. */
static int dial_index(server_t *srv, const dial_t *d) {
    const cfg_links_t *l = &srv->cfg.links;
    for (int i = 0; l->enabled && i < l->n_peers; i++)
        if (l->peers[i].host[0] && strcasecmp(l->peers[i].name, d->name) == 0) return i;
    return -1;
}

/* Starts the first attempt in the queue. One at a time, and none while a new link is still bursting: of two uplinks in the same
 * network, each would take us before it heard from the other that we are there already, and that loop can cost them the link
 * between them. (A peer that never ends its burst holds the others up for 10 seconds, not for good.) */
static void dial_next(server_t *srv) {
    dial_t *d = g_dials;
    const link_conn_t *bursting = srv->netjoin_lc;
    if (!d || d->started || (bursting && time(NULL) - bursting->connected_at < 10)) return;
    d->started = 1;
    if (dial_index(srv, d) < 0) snprintf(d->why, sizeof d->why, "'%s' was removed from [[links.peers]]", d->name);
    else if (netsync_find_name(srv, d->name)) snprintf(d->why, sizeof d->why, "'%s' is on the network already, through another server", d->name);
    if (!d->why[0]) {
        pthread_t th;
        pthread_attr_t attr;
        pthread_attr_init(&attr);
        pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
        pthread_attr_setstacksize(&attr, 512 * 1024); /* musl's default is 128K, little for a TLS handshake */
        int rc = pthread_create(&th, &attr, dial_main, d);
        pthread_attr_destroy(&attr);
        if (rc == 0) return;
        snprintf(d->why, sizeof d->why, "no thread to dial %s:%d with: %s", d->host, d->port, strerror(rc));
    }
    atomic_store(&d->done, 1);
    worker_wake();
}

/* Queues an attempt to reach `up` (a [[links.peers]] entry with `host`). Whatever goes wrong, link_dial_collect hears it. */
static int dial_queue(server_t *srv, const cfg_link_peer_t *up, uint64_t by) {
    dial_t *d = calloc(1, sizeof *d);
    link_conn_t *lc = calloc(1, sizeof *lc);
    if (!d || !lc) { free(d); free(lc); return 0; }
    lc->fd = -1;
    d->lc = lc;
    d->by = by;
    snprintf(d->name, sizeof d->name, "%s", up->name);
    snprintf(d->host, sizeof d->host, "%s", up->host);
    snprintf(d->fingerprint, sizeof d->fingerprint, "%s", up->fingerprint);
    d->port = up->port;
    d->ipv6 = srv->cfg.server.ipv6;
    char capab[200], me[512];
    netsync_capab_line(srv, capab, sizeof capab); /* asks for the state-sync protocol */
    const char *p[] = {srv->cfg.server.name, "1", srv->self_srv->sid};
    irc_build(me, sizeof me, NULL, 0, NULL, "SERVER", p, 3, srv->self_srv->desc);
    snprintf(d->hello, sizeof d->hello, "PASS %s\r\n%s\r\n%s\r\n", up->password[0] ? up->password : "*" /* fingerprint-only peer: nothing to send */, capab, me);
    dial_t **tail = &g_dials;
    while (*tail) tail = &(*tail)->next;
    *tail = d;

    if (srv->cfg.links.tls) {
        SSL_CTX *ctx = leaf_tls_ctx(srv);
        lc->ssl = ctx ? SSL_new(ctx) : NULL; /* holds the context, should a rehash drop it meanwhile */
        if (!lc->ssl) snprintf(d->why, sizeof d->why, "TLS setup failed dialing %s:%d", up->host, up->port);
        else {
            SSL_set_mode(lc->ssl, SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER | SSL_MODE_ENABLE_PARTIAL_WRITE); /* the sendq moves/grows between retries */
            char lit[64];
            if (irc_ip_normalize(up->host, lit, sizeof lit) != 0) SSL_set_tlsext_host_name(lc->ssl, up->host); /* SNI (never for an IP literal) */
            if (up->fingerprint[0]) {
                SSL_set_verify(lc->ssl, SSL_VERIFY_PEER, accept_any_cert); /* pinned: checked once connected, in dial_run */
            } else if (!srv->cfg.links.tls_insecure_skip_verify) {
                SSL_set_verify(lc->ssl, SSL_VERIFY_PEER, NULL);
                SSL_set1_host(lc->ssl, up->host); /* checked against the cert's SAN/CN, not just chain trust */
            }
        }
    }
    return 1;
}

/* The peer answered: makes the connection a link. 0, or -1 with the reason in d->why. */
static int dial_finish(server_t *srv, dial_t *d, const cfg_link_peer_t *up) {
    link_conn_t *lc = d->lc;
    irc_message_t msg;
    net_set_nonblocking(lc->fd);
    if (lc->ssl) log_info("link", "TLS established to %s:%d (%s/%s)", d->host, d->port, SSL_get_version(lc->ssl), SSL_get_cipher_name(lc->ssl));
    if (irc_parse_line(d->answer, &msg) != 0 || strcasecmp(msg.command, "SERVER") != 0 || msg.nparams < 1 || strcmp(msg.params[0], up->name) != 0) {
        snprintf(d->why, sizeof d->why, "peer handshake failed (bad reply or name mismatch)");
        return -1;
    }
    int server_link = lc->peer_capab[0] && msg.nparams >= 4;
    if (server_link) {
        const char *bye = NULL;
        if (!netsync_valid_sid(msg.params[2])) {
            snprintf(d->why, sizeof d->why, "peer '%s' sent a bad SID '%.20s'", up->name, msg.params[2]);
            bye = "ERROR :Bad SID\r\n";
        } else if (netsync_find_sid(srv, msg.params[2]) || netsync_find_name(srv, up->name)) { /* e.g. it came in through another server meanwhile */
            snprintf(d->why, sizeof d->why, "the name or SID (%s) of '%s' is already on the network", msg.params[2], up->name);
            bye = "ERROR :Server or SID already exists on this network\r\n";
        } else if (netsync_check_peer(srv, lc, up->name) != 0) {
            snprintf(d->why, sizeof d->why, "'%s' speaks another version of the link protocol", up->name);
            bye = "ERROR :Incompatible link protocol\r\n";
        }
        if (bye) { (void)link_io_write(lc, bye, strlen(bye)); return -1; }
    }

    d->lc = NULL; /* srv->links has it now */
    lc->authenticated = 1;
    snprintf(lc->peer_name, sizeof lc->peer_name, "%s", up->name);
    lc->created = lc->last_activity = lc->connected_at = time(NULL);
    lc->next = srv->links;
    srv->links = lc;
    log_info("link", "connected to '%s'%s%s", up->name, lc->ssl ? " (TLS)" : "", server_link ? " [state sync]" : "");
    char snote[200];
    snprintf(snote, sizeof snote, "Link with %s established", up->name);
    server_notify_opers(srv, snote);
    if (server_link) {
        char sid[8];
        snprintf(sid, sizeof sid, "%s", msg.params[2]);
        if (netsync_link_up(srv, lc, up->name, sid, msg.params[3]) != 0) { snprintf(d->why, sizeof d->why, "out of memory"); link_close(srv, lc); return -1; }
    }
    /* The handshake read a whole TLS record; whatever followed the peer's SERVER line (the start of its burst) now sits
     * decrypted inside OpenSSL where poll() can't see it -- without this it waited for the next PING. */
    if (lc->ssl && SSL_pending(lc->ssl) > 0) link_handle_readable(srv, lc);
    return 0;
}

/* A closing link counts until link_reap removes it: redialing before that is refused by our own "already on the network"
 * check, after the peer has already accepted -- one wasted link up/down on its side. */
static int peer_is_linked(server_t *srv, const cfg_link_peer_t *p) {
    for (link_conn_t *lc = srv->links; lc; lc = lc->next)
        if (lc->authenticated && strcasecmp(lc->peer_name, p->name) == 0) return 1;
    return 0;
}

void link_dial_collect(server_t *srv) {
    for (dial_t *d; (d = g_dials) != NULL && d->started && atomic_load(&d->done); dial_next(srv)) {
        g_dials = d->next;
        const cfg_links_t *l = &srv->cfg.links;
        int i = dial_index(srv, d), up = 0;
        if (i < 0) snprintf(d->why, sizeof d->why, "'%s' was removed from [[links.peers]]", d->name);
        else {
            up = !d->why[0] && dial_finish(srv, d, &l->peers[i]) == 0;
            double *backoff = &srv->dial[i].backoff;
            if (up || *backoff <= 0) *backoff = l->reconnect_delay;
            srv->dial[i].next = up ? 0 : time(NULL) + (time_t)*backoff;
            if (!up) *backoff = *backoff * 2 > l->reconnect_delay_max ? l->reconnect_delay_max : *backoff * 2;
        }
        if (!up) log_warn("link", "%s", d->why);
        client_t *cl = d->by ? server_find_by_conn_id(srv, d->by) : NULL;
        if (cl) {
            char m[700];
            if (up) snprintf(m, sizeof m, "Connected to %s", d->name);
            else snprintf(m, sizeof m, "Not connected to %s: %s", d->name, d->why);
            notice_self(srv, cl, m);
        }
        if (d->lc) { /* never became a link */
            SSL_free(d->lc->ssl);
            if (d->lc->fd >= 0) close(d->lc->fd);
            free(d->lc);
        }
        OPENSSL_cleanse(d->hello, sizeof d->hello);
        free(d);
    }
}

void link_dial_wait(server_t *srv, int ms) {
    struct pollfd pfd = {.fd = worker_wake_fd(), .events = POLLIN};
    while (g_dials && g_dials->started && poll(&pfd, 1, ms) > 0) { worker_drain_wake(); link_dial_collect(srv); }
}

int link_dial_peers(server_t *srv, int force, const char *only_name, uint64_t by) {
    if (!srv->cfg.links.enabled || strcmp(srv->cfg.links.mode, "hub") == 0) return 0;
    int n = 0;
    for (int i = 0; i < srv->cfg.links.n_peers; i++) {
        cfg_link_peer_t *p = &srv->cfg.links.peers[i];
        if (!p->host[0] || (only_name && strcasecmp(only_name, p->name) != 0) || peer_is_linked(srv, p)) continue;
        if (netsync_find_name(srv, p->name)) continue; /* reachable through another server: a second way there would be a loop */
        dial_t *d = g_dials;
        while (d && strcasecmp(d->name, p->name) != 0) d = d->next;
        if (d) { /* queued or under way: this oper hears how it ends */
            if (by) { d->by = by; n++; }
            continue;
        }
        if (force || time(NULL) >= srv->dial[i].next) n += dial_queue(srv, p, by);
    }
    dial_next(srv);
    return n;
}

void link_leaf_tick(server_t *srv) { if (srv->cfg.links.autoconnect) link_dial_peers(srv, 0, NULL, 0); else dial_next(srv); }

/* ponytail: fixed, not a config knob -- only pre-configured peers (n_peers,
 * checked at handshake time) are ever supposed to reach this listener, so a
 * couple of concurrent connections per IP (reconnect races) is plenty; more
 * than that from one address is noise or a flood, not a legitimate peer. */
#define LINK_MAX_UNAUTH_PER_IP 3
/* Per-IP alone left srv->links itself unbounded, and each link_conn_t is
 * ~8KB of fixed rbuf plus its sendq (link.h) -- an attacker with many source addresses
 * could allocate freely. Only pre-configured peers ever belong here, so a
 * couple of dozen is already far more than any real topology needs. */
#define LINK_MAX_TOTAL 64
/* Hard deadline on a handshake, independent of last_activity: the two-line
 * PASS/SERVER exchange takes milliseconds, and an idle-timeout alone lets an
 * unauthenticated peer hold its slot indefinitely by trickling bytes. */
#define LINK_HANDSHAKE_DEADLINE 30

/* Rate limit on the scrypt verify below (~30ms, run synchronously on the
 * event loop -- link connections are rare enough in practice that offloading
 * it to the worker pool the way client SASL/OPER logins are wasn't worth the
 * added complexity of deferring a link handshake across a job result). Only
 * a connection whose SERVER name matches a configured peer reaches the
 * verify at all, but LINK_MAX_UNAUTH_PER_IP bounds *concurrency*, not rate --
 * a connect/verify/disconnect loop from one IP can otherwise keep the single
 * event-loop thread pinned in scrypt close to 100% of the time. */
#define LINK_VERIFY_MAX    3
#define LINK_VERIFY_WINDOW 10
typedef struct { char ip[64]; time_t window_start; int count; } link_verify_track_t;
static link_verify_track_t g_link_verify_tracks[LINK_MAX_UNAUTH_PER_IP * 8];
#define LINK_VERIFY_SLOTS (int)(sizeof g_link_verify_tracks / sizeof g_link_verify_tracks[0])

static int link_verify_throttled(const char *ip) {
    time_t now = time(NULL);
    int slot = -1, oldest_i = 0;
    time_t oldest = now + 1;
    for (int i = 0; i < LINK_VERIFY_SLOTS; i++) {
        if (strcmp(g_link_verify_tracks[i].ip, ip) == 0) { slot = i; break; }
        time_t ws = g_link_verify_tracks[i].window_start;
        if (!g_link_verify_tracks[i].ip[0]) { oldest_i = i; oldest = 0; }
        else if (ws < oldest) { oldest = ws; oldest_i = i; }
    }
    if (slot < 0) slot = oldest_i;
    link_verify_track_t *t = &g_link_verify_tracks[slot];
    if (strcmp(t->ip, ip) != 0 || now - t->window_start > LINK_VERIFY_WINDOW) {
        snprintf(t->ip, sizeof t->ip, "%s", ip);
        t->window_start = now;
        t->count = 0;
    }
    return ++t->count > LINK_VERIFY_MAX;
}

/* 1 if `ip` matches one of the peer's allowed_ips globs (or it has none). */
static int peer_ip_allowed(const cfg_link_peer_t *p, const char *ip) {
    if (p->n_allowed_ips == 0) return 1;
    for (int j = 0; j < p->n_allowed_ips; j++)
        if (irc_ip_mask_match(p->allowed_ips[j], ip)) return 1;
    return 0;
}

void link_accept(server_t *srv, int listen_fd) {
    struct sockaddr_storage peer;
    socklen_t plen = sizeof peer;
    int fd = accept(listen_fd, (struct sockaddr *)&peer, &plen);
    if (fd < 0) {
        if (errno == EMFILE || errno == ENFILE) { /* listener stays readable -- don't spin poll() */
            log_error("link", "accept failed: %s -- pausing the listeners for 1s", strerror(errno));
            srv->accept_paused_until = time(NULL) + 1;
        }
        return;
    }

    char ipbuf[64];
    if (irc_sockaddr_ip((struct sockaddr *)&peer, ipbuf, sizeof ipbuf, NULL) != 0) { close(fd); return; }

    /* Same blocklist as the client listener -- a K-lined host shouldn't get
     * a free pass at the link port just because it's a different socket. */
    const char *kline_reason = server_kline_match(srv, ipbuf, NULL, ipbuf, 0, NULL);
    if (kline_reason) {
        close(fd);
        log_warn("link", "rejected inbound link from %s: %s", ipbuf, kline_reason);
        return;
    }

    /* Peer IP allowlist (like Unreal/InspIRCd's link{}/<link> host match):
     * if ANY configured peer sets allowed_ips, an incoming connection must
     * match at least one of them across all peers, checked before the
     * SERVER/PASS handshake even starts -- the peer name it'll claim to be
     * isn't known yet. No peer sets allowed_ips (the default) -> unchanged,
     * open behavior, same as before this existed. */
    int all_listed = srv->cfg.links.n_peers > 0, ip_allowed = 0;
    for (int i = 0; i < srv->cfg.links.n_peers; i++) {
        cfg_link_peer_t *p = &srv->cfg.links.peers[i];
        if (p->n_allowed_ips == 0) { all_listed = 0; continue; }
        if (peer_ip_allowed(p, ipbuf)) ip_allowed = 1;
    }
    /* A peer without a list stays reachable from anywhere (back-compat), so
     * the pre-handshake gate only closes when every peer is restricted and
     * none matches. The claimed peer's own list is enforced at SERVER time. */
    if (all_listed && !ip_allowed) {
        close(fd);
        log_warn("link", "rejected inbound link from %s: not in any peer's allowed_ips", ipbuf);
        return;
    }

    int count = 0, total = 0;
    for (link_conn_t *l = srv->links; l; l = l->next) {
        if (l->closing) continue;
        total++;
        if (strcmp(l->ip, ipbuf) == 0) count++;
    }
    if (total >= LINK_MAX_TOTAL) {
        close(fd);
        log_warn("link", "rejected inbound link from %s: already at %d concurrent links", ipbuf, LINK_MAX_TOTAL);
        return;
    }
    if (count >= LINK_MAX_UNAUTH_PER_IP) {
        close(fd);
        log_warn("link", "rejected inbound link from %s: too many concurrent connections from this host", ipbuf);
        return;
    }

    if (srv->cfg.links.tls && !srv->tls_ctx) {
        /* [tls] is required whenever [links] tls+mode=hub (config.c) --
         * reaching here means the cert failed to load at startup (see
         * net.c's tls_setup). Refuse rather than silently accepting the
         * link in cleartext. */
        log_error("link", "rejecting inbound link: [links] tls is enabled but the server's TLS context never initialized");
        close(fd);
        return;
    }

    net_set_nonblocking(fd);
    link_conn_t *lc = calloc(1, sizeof *lc);
    if (!lc) { close(fd); return; }
    lc->fd = fd;
    snprintf(lc->ip, sizeof lc->ip, "%s", ipbuf);
    lc->created = lc->last_activity = lc->connected_at = time(NULL);
    if (srv->cfg.links.tls) {
        lc->ssl = SSL_new(srv->tls_ctx);
        SSL_set_mode(lc->ssl, SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER | SSL_MODE_ENABLE_PARTIAL_WRITE);
        SSL_set_verify(lc->ssl, SSL_VERIFY_PEER, accept_any_cert); /* ask for (never require) the dialer's certificate, for pinning */
        SSL_set_fd(lc->ssl, fd);
        lc->tls_handshaking = 1;
        lc->tls_sniff = link_ip_is_loopback(ipbuf); /* services on this box may link in plain text (one on another machine must use TLS) */
    }
    lc->next = srv->links;
    srv->links = lc;
    log_info("link", "inbound link connection accepted from %s (fd=%d)%s", ipbuf, fd, lc->ssl ? " [TLS]" : "");
    if (lc->tls_handshaking) link_tls_try_handshake(srv, lc); /* often completes in the same event as accept() */
}

void link_forward_line(link_conn_t *lc, const char *line) {
    if (lc->closing) return;
    size_t len = strlen(line), need = lc->sbuf_len - lc->sbuf_off + len + 2;
    if (need > LINK_SENDQ_MAX) { /* dropping one line silently desyncs the network; dropping the link resyncs it */
        log_warn("link", "link '%s' sendq exceeded (%zu bytes), closing it", lc->peer_name, need);
        if (!lc->close_reason[0]) snprintf(lc->close_reason, sizeof lc->close_reason, "SendQ exceeded");
        lc->closing = 1;
        return;
    }
    if (lc->sbuf_len + len + 2 > lc->sbuf_cap) {
        if (lc->sbuf_off) { /* reclaim what the socket already took before growing */
            memmove(lc->sbuf, lc->sbuf + lc->sbuf_off, lc->sbuf_len - lc->sbuf_off);
            lc->sbuf_len -= lc->sbuf_off;
            lc->sbuf_off = 0;
        }
        if (lc->sbuf_len + len + 2 > lc->sbuf_cap) {
            size_t cap = lc->sbuf_cap ? lc->sbuf_cap : 16384;
            while (cap < lc->sbuf_len + len + 2) cap *= 2;
            char *nb = realloc(lc->sbuf, cap);
            if (!nb) { log_error("link", "link '%s': out of memory for the sendq, closing it", lc->peer_name); lc->closing = 1; return; }
            lc->sbuf = nb;
            lc->sbuf_cap = cap;
        }
    }
    memcpy(lc->sbuf + lc->sbuf_len, line, len);
    lc->msgs_out++;
    lc->sbuf_len += len;
    lc->sbuf[lc->sbuf_len++] = '\r';
    lc->sbuf[lc->sbuf_len++] = '\n';
}

void link_handle_writable(server_t *srv, link_conn_t *lc) {
    if (lc->sbuf_len == lc->sbuf_off || lc->closing) return;
    ssize_t n = link_io_write(lc, lc->sbuf + lc->sbuf_off, lc->sbuf_len - lc->sbuf_off);
    if (n > 0) {
        lc->bytes_out += (size_t)n;
        lc->sbuf_off += (size_t)n;
        if (lc->sbuf_off == lc->sbuf_len) { /* drained: give a burst-sized buffer back */
            lc->sbuf_off = lc->sbuf_len = 0;
            if (lc->sbuf_cap > 65536) { free(lc->sbuf); lc->sbuf = NULL; lc->sbuf_cap = 0; }
        }
    } else if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
        char why[96];
        snprintf(why, sizeof why, "Write error: %s", strerror(errno));
        link_close_why(srv, lc, why);
    }
}

void link_close(server_t *srv, link_conn_t *lc) {
    (void)srv;
    lc->closing = 1;
}

void link_close_why(server_t *srv, link_conn_t *lc, const char *why) {
    if (!lc->closing && !lc->close_reason[0]) snprintf(lc->close_reason, sizeof lc->close_reason, "%s", why); /* the first cause wins */
    link_close(srv, lc);
}

/* After a rehash: a link whose [[links.peers]] entry is gone -- or, on the accepting side, whose address the entry's
 * allowed_ips no longer lists -- would be refused if it connected now, so it is closed now instead of staying up until it
 * happens to drop. A changed password or fingerprint doesn't close it (they can't be checked again on an open link, and
 * rotating one shouldn't split the network): /SQUIT does that. Returns how many links were closed. */
int link_reconcile(server_t *srv) {
    int n = 0;
    for (link_conn_t *lc = srv->links; lc; lc = lc->next) {
        if (!lc->authenticated || lc->closing) continue;
        const cfg_link_peer_t *p = NULL;
        for (int i = 0; i < srv->cfg.links.n_peers && !p; i++)
            if (strcasecmp(srv->cfg.links.peers[i].name, lc->peer_name) == 0) p = &srv->cfg.links.peers[i];
        const char *why = NULL, *reason = NULL;
        if (!p) { why = "its [[links.peers]] entry was removed"; reason = "Link removed from the configuration"; }
        else if (!p->host[0] && lc->ip[0] && !peer_ip_allowed(p, lc->ip)) { /* an accepted link; a dialed one has no ip here */
            why = "its address is no longer in the entry's allowed_ips";
            reason = "Link no longer allowed by allowed_ips";
        }
        if (!why && p) {
            const char *bad = netsync_introduces_violation(srv, lc);
            if (bad) {
                static char buf[200];
                snprintf(buf, sizeof buf, "server %s behind it is no longer allowed by its introduces / leaf setting", bad);
                why = buf;
                reason = "Link no longer allowed by introduces";
            }
        }
        if (!why) continue;
        char m[300], line[200];
        snprintf(m, sizeof m, "Link with %s closed: %s", lc->peer_name, why);
        log_warn("link", "%s", m);
        server_notify_opers(srv, m);
        snprintf(line, sizeof line, "ERROR :Closing link: %s", why);
        link_forward_line(lc, line); /* link_reap sends it on the way out, so the peer's log says why */
        link_close_why(srv, lc, reason);
        n++;
    }
    return n;
}

void link_svc_stats(server_t *srv, const char *line) {
    for (link_conn_t *lc = srv->links; lc; lc = lc->next)
        if (lc->watch_stats && !lc->closing) link_forward_line(lc, line);
}

void link_svc_statev(server_t *srv, const char *verb, const char **p, int n, const char *trail) {
    int any = 0;
    for (link_conn_t *lc = srv->links; lc && !any; lc = lc->next) any = lc->watch_stats && !lc->closing;
    if (!any) return;
    char line[700];
    irc_build(line, sizeof line, NULL, 0, NULL, verb, p, n, trail && trail[0] ? trail : "-");
    link_svc_stats(srv, line);
}

/* SVCSTATS [<since>]: the network as the hub sees it, for the stats collector (stats/netstats.py via bin/services).
 *   SVCSTATNET <now> <users> <channels> <registered chans> <opers> <away> <tls> <logged in> <peak> <start time>
 *   SVCSTATSRV <name> <sid> <uplink|-> <hop> <users> <linked at> <synced> :<description>   (one per server, us included)
 *   SVCSTATEND
 * and from then on SVCSTATEV/SVCSTATLINE events (link_svc_stats). Service bots aren't users. */
static void send_svc_stats(server_t *srv, link_conn_t *lc) {
    int users = 0, opers = 0, away = 0, tls = 0, logged = 0, chans = 0, reg = 0, bots_here = 0;
    client_t *u, *ut;
    HASH_ITER(hh, srv->users, u, ut) {
        if (u->is_service) { bots_here += !u->remote; continue; } /* our services' bots count in our n_users */
        if (!u->registered) continue;
        users++;
        if (u->umodes & UMODE_O) opers++;
        if (u->away[0]) away++;
        if (u->umodes & UMODE_Z) tls++;
        if (u->account[0]) logged++;
    }
    channel_t *ch, *ct;
    HASH_ITER(hh, srv->channels, ch, ct) { chans++; if (ch->modes & CMODE_R) reg++; }
    char line[700], b[10][24];
    long v[10] = {(long)time(NULL), users, chans, reg, opers, away, tls, logged, srv->max_users_seen, (long)srv->start_time};
    const char *p[10];
    for (int i = 0; i < 10; i++) { snprintf(b[i], sizeof b[i], "%ld", v[i]); p[i] = b[i]; }
    irc_build(line, sizeof line, NULL, 0, NULL, "SVCSTATNET", p, 10, NULL);
    link_forward_line(lc, line);
    netserver_t *s, *st;
    HASH_ITER(hh, srv->servers, s, st) {
        char hop[12], nu[12], at[24], syn[4];
        snprintf(hop, sizeof hop, "%d", s->hop);
        snprintf(nu, sizeof nu, "%d", s == srv->self_srv && s->n_users >= bots_here ? s->n_users - bots_here : s->n_users);
        snprintf(at, sizeof at, "%ld", (long)(s == srv->self_srv ? srv->start_time : s->linked_at));
        snprintf(syn, sizeof syn, "%d", s == srv->self_srv || s->synced);
        const char *sp[] = {s->name, s->sid, s->uplink ? s->uplink->name : "-", hop, nu, at, syn};
        irc_build(line, sizeof line, NULL, 0, NULL, "SVCSTATSRV", sp, 7, s->desc[0] ? s->desc : "-");
        link_forward_line(lc, line);
    }
    link_forward_line(lc, "SVCSTATEND");
}

/* Close a services link now, its bots included: they're removed at once (so their nicks are free right away, e.g. for
 * the collision winner), and the ERROR tells the services daemon why. */
void link_drop_services(server_t *srv, link_conn_t *lc, const char *why) {
    char line[320], m[420];
    snprintf(line, sizeof line, "ERROR :%s", why);
    link_forward_line(lc, line);
    snprintf(m, sizeof m, "Services link %s dropped: %s -- run one services daemon per network, next to the hub", lc->peer_name, why);
    log_error("link", "%s", m);
    server_notify_opers(srv, m);
    for (int b = 0; b < lc->n_bots; b++) server_remove_client(srv, lc->bots[b], "Service disconnected");
    lc->n_bots = 0;
    if (lc->service) { srv->svc_gone_at = time(NULL); srv->svc_back_at = 0; lc->service = NULL; }
    link_close(srv, lc);
}

void link_reap(server_t *srv) {
    link_conn_t **pp = &srv->links;
    while (*pp) {
        link_conn_t *lc = *pp;
        if (!lc->closing) { pp = &lc->next; continue; }
        *pp = lc->next;
        srv->traffic.ln_in += lc->bytes_in; srv->traffic.ln_out += lc->bytes_out; /* STATS t keeps counting closed links */
        srv->traffic.ln_min += lc->msgs_in; srv->traffic.ln_mout += lc->msgs_out;
        if (lc->is_server) netsync_link_down(srv, lc, lc->close_reason[0] ? lc->close_reason : "Link closed");
        if (lc->service) { srv->svc_gone_at = time(NULL); srv->svc_back_at = 0; } /* channels made from now on go unwatched */
        for (int b = 0; b < lc->n_bots; b++) {
            log_info("link", "link '%s' lost -- removing service nick '%s'", lc->peer_name, lc->bots[b]->nick);
            server_remove_client(srv, lc->bots[b], "Service disconnected");
        }
        if (lc->sbuf_len > lc->sbuf_off && !lc->tls_handshaking) /* best effort: a parting ERROR tells the peer why */
            (void)link_io_write(lc, lc->sbuf + lc->sbuf_off, lc->sbuf_len - lc->sbuf_off);
        free(lc->sbuf);
        int was_tls = lc->ssl != NULL;
        tls_close(lc->ssl); /* before close(): the close_notify needs the fd */
        lc->ssl = NULL;
        if (lc->fd >= 0) {
            ev_forget(lc->fd, &lc->ev_mask);
            /* Unread input at close() makes the kernel send RST, which can destroy the parting ERROR before the peer
             * reads it: finish our side, then drain what it already sent (the fd is non-blocking; bounded). */
            if (!was_tls) {
                shutdown(lc->fd, SHUT_WR);
                char junk[4096];
                for (int i = 0; i < 16 && recv(lc->fd, junk, sizeof junk, 0) > 0; i++) {}
            }
            close(lc->fd);
        }
        if (lc->peer_name[0]) {
            log_info("link", "link '%s' closed", lc->peer_name);
            char snote[200];
            snprintf(snote, sizeof snote, "Link with %s lost", lc->peer_name);
            server_notify_opers(srv, snote);
        } else {
            log_info("link", "unauthenticated link from %s closed", lc->ip[0] ? lc->ip : "?");
        }
        free(lc);
    }
}

/* The bot a services line acts as: the one its ":nick!user@host" prefix names, else the first one introduced. */
static int link_bot_index(const link_conn_t *lc, const char *prefix) {
    size_t n = prefix ? strcspn(prefix, "!") : 0;
    for (int b = 0; n && b < lc->n_bots; b++)
        if (strlen(lc->bots[b]->nick) == n && strncasecmp(lc->bots[b]->nick, prefix, n) == 0) return b;
    return -1;
}
static client_t *link_bot(link_conn_t *lc, const char *prefix) {
    int b = link_bot_index(lc, prefix);
    return b >= 0 ? lc->bots[b] : lc->service;
}

static void send_svc_user(server_t *srv, link_conn_t *lc, client_t *u, int ev) {
    char line[700];
    if (ev == SVC_EV_USER || ev == SVC_EV_NEW) {
        const char *p[] = {u->uid, u->nick, u->user, u->realhost, u->ip, u->account[0] ? u->account : "*",
                           u->certfp[0] ? u->certfp : "*", netsync_server_name_of(srv, u), ev == SVC_EV_NEW ? "1" : "0"};
        irc_build(line, sizeof line, NULL, 0, NULL, "SVCUSER", p, 9, NULL);
    } else if (ev == SVC_EV_NICK) irc_build(line, sizeof line, NULL, 0, NULL, "SVCNICK", (const char *[]){u->uid, u->nick}, 2, NULL);
    else if (ev == SVC_EV_QUIT) irc_build(line, sizeof line, NULL, 0, NULL, "SVCQUIT", (const char *[]){u->uid}, 1, NULL);
    else irc_build(line, sizeof line, NULL, 0, NULL, "SVCACCOUNT", (const char *[]){u->uid, u->account[0] ? u->account : "*"}, 2, NULL);
    link_forward_line(lc, line);
}

void link_svc_user(server_t *srv, client_t *cl, int ev) {
    if (cl->is_service || !cl->uid[0] || !cl->registered) return;
    for (link_conn_t *lc = srv->links; lc; lc = lc->next)
        if (lc->watch_users && !lc->closing) send_svc_user(srv, lc, cl, ev);
}

void link_svc_rehash(server_t *srv) {
    for (link_conn_t *lc = srv->links; lc; lc = lc->next)
        if (lc->watch_users && !lc->closing) link_forward_line(lc, "SVCREHASH");
}

/* Turns away a peer whose credentials were good: logged, told to our opers and to the peer. It never was a link, so link_reap doesn't call it lost. */
static int refuse_link(server_t *srv, link_conn_t *lc, const char *why, const char *error) {
    char m[400];
    snprintf(m, sizeof m, "Link with %s refused: %s", lc->peer_name, why);
    log_warn("link", "%s", m);
    server_notify_opers(srv, m);
    link_forward_line(lc, error);
    lc->authenticated = 0;
    lc->peer_name[0] = '\0';
    link_close(srv, lc);
    return -1;
}

/* A service empties one of the channel's lists (`letter` b, e or I), a MODE line at a time. */
static void empty_masklist(server_t *srv, client_t *svc, channel_t *chan, masklist_t *list, char letter) {
    int total = list->n;
    /* snapshot first: each MODE below edits the list being walked */
    char (*masks)[256] = total ? calloc((size_t)total, sizeof *masks) : NULL;
    if (!masks) return;
    for (int i = 0; i < total; i++) snprintf(masks[i], sizeof masks[i], "%s", list->masks[i]);
    int step = srv->cfg.limits.modes_per_command; /* (at most 12) cmd_apply_channel_mode stops there: twelve at a time left half of them in place */
    for (int i = 0; i < total; i += step) {
        int k = total - i < step ? total - i : step;
        char lm[16] = "-";
        const char *la[12];
        for (int j = 0; j < k; j++) { lm[1 + j] = letter; la[j] = masks[i + j]; }
        lm[1 + k] = '\0';
        cmd_apply_channel_mode(srv, svc, chan, lm, la, k, 1);
    }
    free(masks);
}

/* Returns -1 if `lc` was closed while handling this line, so the caller
 * (link_handle_readable) stops processing further lines from it. */
static int link_process_line(server_t *srv, link_conn_t *lc, char *line) {
    irc_message_t msg;
    if (irc_parse_line(line, &msg) != 0) return 0;
    lc->msgs_in++;

    if (!lc->authenticated) {
        if (strcasecmp(msg.command, "PASS") == 0) {
            if (msg.nparams >= 1) snprintf(lc->pending_pass, sizeof lc->pending_pass, "%s", msg.params[0]);
            return 0;
        }
        if (strcasecmp(msg.command, "CAPAB") == 0) { /* CAPAB :SEKURNET -- the peer wants the state-sync protocol */
            if (msg.nparams >= 1 && strstr(msg.params[msg.nparams - 1], "SEKURNET")) {
                lc->peer_capab_sekurnet = 1;
                snprintf(lc->peer_capab, sizeof lc->peer_capab, "%s", msg.params[msg.nparams - 1]);
            }
            return 0;
        }
        if (strcasecmp(msg.command, "SERVER") == 0) {
            if (msg.nparams < 1) { link_close(srv, lc); return -1; }
            const char *name = msg.params[0];
            cfg_link_peer_t *matched = NULL;
            int known = 0; /* an entry for this name exists (so a refusal is about its password or certificate, not a missing entry) */
            for (int i = 0; i < srv->cfg.links.n_peers; i++) {
                cfg_link_peer_t *p = &srv->cfg.links.peers[i];
                if (p->host[0]) continue; /* leaf-role entries never accept inbound */
                if (strcmp(p->name, name) == 0) { matched = p; known = 1; break; }
            }
            int ok = 0;
            char why[400];
            if (matched && matched->fingerprint[0] && !fingerprint_ok(lc, name, matched->fingerprint, why, sizeof why)) {
                log_warn("link", "%s", why);
                matched = NULL;
            } else if (matched && matched->password_hash[0] && link_verify_throttled(lc->ip)) {
                log_warn("link", "rejected link handshake from '%s': too many recent password checks from %s", name, lc->ip);
            } else if (matched) {
                ok = matched->password_hash[0] ? crypto_verify_password(lc->pending_pass, matched->password_hash)
                   : matched->password[0]      ? crypto_secure_streq(lc->pending_pass, matched->password)
                                               : 1; /* fingerprint-only: the certificate was the credential */
            }
            if (ok && !peer_ip_allowed(matched, lc->ip)) {
                log_warn("link", "rejected link handshake from '%s': %s is not in that peer's allowed_ips", name, lc->ip);
                ok = 0;
            }
            /* Reject outright if this name is already linked -- matches the
             * Python original's "bad credentials or already linked" check.
             * Without this, a reconnect that races a not-yet-reaped stale
             * connection (dead peer, no FIN seen yet) authenticates a
             * second live link_conn_t for the same name, which then shows
             * up twice in /MAP until the stale one's ping_timeout expires. */
            if (ok) {
                for (link_conn_t *other = srv->links; other; other = other->next) {
                    if (other != lc && other->authenticated && !other->closing && strcasecmp(other->peer_name, name) == 0) {
                        ok = 0;
                        break;
                    }
                }
            }
            if (!ok) {
                log_warn("link", "rejected link handshake from '%s' (%s)", name,
                         known ? "bad password or certificate, not from an allowed address, or already linked"
                               : "no [[links.peers]] entry has that name");
                link_forward_line(lc, "ERROR :Link refused: no entry for this name, wrong password, certificate or address, or already linked (see the log there)");
                link_close(srv, lc);
                return -1;
            }
            snprintf(lc->peer_name, sizeof lc->peer_name, "%s", name);
            lc->authenticated = 1;
            if (lc->peer_capab_sekurnet && msg.nparams >= 4) { /* a server link: answer in kind, then burst */
                const char *sid = msg.params[2];
                if (!netsync_valid_sid(sid)) return refuse_link(srv, lc, "its SID is not a digit and two of 0-9 A-Z", "ERROR :Bad SID");
                if (netsync_find_sid(srv, sid) || netsync_find_name(srv, name)) { /* refuse before answering, or the dialer thinks it's up */
                    char why[100];
                    snprintf(why, sizeof why, "its name or SID (%s) is already on the network", sid);
                    return refuse_link(srv, lc, why, "ERROR :Server or SID already exists on this network");
                }
                if (netsync_check_peer(srv, lc, name) != 0) { /* told our opers why */
                    link_forward_line(lc, "ERROR :Incompatible link protocol");
                    lc->authenticated = 0; lc->peer_name[0] = '\0';
                    link_close(srv, lc);
                    return -1;
                }
                char capab[200];
                netsync_capab_line(srv, capab, sizeof capab);
                link_forward_line(lc, capab);
                char me[300];
                const char *mp[] = {srv->cfg.server.name, "1", srv->self_srv->sid};
                irc_build(me, sizeof me, NULL, 0, NULL, "SERVER", mp, 3, srv->self_srv->desc);
                link_forward_line(lc, me);
                log_info("link", "link '%s' authenticated [state sync]", name);
                char sn[200];
                snprintf(sn, sizeof sn, "Link with %s established", name);
                server_notify_opers(srv, sn);
                if (netsync_link_up(srv, lc, name, sid, msg.params[3]) != 0) { link_close(srv, lc); return -1; }
                return 0;
            }
            /* Anything else is a services link, which can do everything (SVSOPER, KILL, MODE): not with the password of a server whose opers are limited. */
            if (netsync_opers_limited(srv, lc))
                return refuse_link(srv, lc, "it linked as a services daemon, but its [[links.peers]] entry limits its opers (oper_scope, oper_deny)",
                                   "ERROR :This entry is for a server with limited opers, not for services");
            char resp[300];
            /* what services may use: bots that speak in channels and QUIT, up to LINK_MAX_BOTS; SVCMODES, SVCCLEAR and UNMUTE */
            const char *rp[] = {srv->cfg.server.name, "1", "BOTSERV", "CHANCMDS"};
            irc_build(resp, sizeof resp, NULL, 0, NULL, "SERVER", rp, 4, "sekurircd-c link");
            link_forward_line(lc, resp);
            log_info("link", "link '%s' authenticated", name);
            char snote[200];
            snprintf(snote, sizeof snote, "Link with %s established", name);
            server_notify_opers(srv, snote);
            return 0;
        }
        return 0; /* ignore anything else pre-auth */
    }

    if (lc->closing) return 0; /* e.g. a services link just refused: the rest of this read is moot */
    if (strcasecmp(msg.command, "ERROR") == 0) { /* the peer's parting words, e.g. "Closing link: its [[links.peers]] entry was removed" */
        log_warn("link", "'%s' is closing the link: %s", lc->peer_name, msg.nparams ? msg.params[msg.nparams - 1] : "no reason given");
        return 0;
    }
    if (lc->is_server) { /* state-sync link: keepalives here, everything else is netsync's (its NICK is a nick change, not a service intro) */
        if (strcasecmp(msg.command, "PING") == 0) { link_forward_line(lc, "PONG"); return 0; }
        if (strcasecmp(msg.command, "PONG") == 0) return 0;
        netsync_handle(srv, lc, &msg);
        return 0;
    }

    if (strcasecmp(msg.command, "NICK") == 0) {
        if (msg.nparams < 4) return 0;
        if (lc->n_bots >= LINK_MAX_BOTS) { log_warn("link", "link '%s' introduced too many service nicks -- ignored", lc->peer_name); return 0; }
        const char *nick = msg.params[0], *user = msg.params[1], *host = msg.params[2];
        const char *realname = msg.params[msg.nparams - 1];
        client_t *have = server_find_user(srv, nick);
        if (have && have->is_service && have->link_conn != lc) { /* one services daemon per network: refuse a second */
            char why[300];
            snprintf(why, sizeof why, "Services already running on %s", have->remote ? netsync_server_name_of(srv, have) : srv->cfg.server.name);
            link_drop_services(srv, lc, why);
            return 0;
        }
        if (have) {
            log_warn("link", "link '%s' introduced nick '%s' which already exists %s -- ignored",
                      lc->peer_name, nick, have->remote ? "on the network" : "locally");
            char inuse[200]; /* BotServ: the bot isn't on the network, so its channels stay with ChanServ until the nick is free */
            irc_build(inuse, sizeof inuse, NULL, 0, NULL, "433", (const char *[]){"*", nick}, 2, "Nickname is already in use");
            link_forward_line(lc, inuse);
            return 0;
        }
        client_t *svc = client_new(-1, srv);
        if (!svc) return 0;
        svc->link_conn = lc;
        svc->is_service = 1;
        svc->ident_confirmed = 1; /* a service's user part is its own, never "~"-marked */
        if (msg.nparams > 4 && strcmp(msg.params[3], "+B") == 0) svc->umodes |= UMODE_B; /* a BotServ bot: its messages carry the bot tag */
        svc->caps |= CAP_ACCOUNT_TAG; /* PRIVMSGs forwarded to the service carry the sender's account (@account=...) */
        svc->nick_ts = lc->n_bots ? lc->bots[0]->nick_ts : (long)time(NULL); /* one daemon, one TS: collisions keep or drop it whole */
        svc->registered = 1;
        svc->got_nick = svc->got_user = 1;
        svc->signon_time = svc->last_activity = time(NULL);
        snprintf(svc->nick, sizeof svc->nick, "%s", nick);
        irc_casefold(svc->casefold_nick, sizeof svc->casefold_nick, nick);
        snprintf(svc->user, sizeof svc->user, "%s", user);
        snprintf(svc->host, sizeof svc->host, "%s", host);
        snprintf(svc->realhost, sizeof svc->realhost, "%s", host);
        snprintf(svc->realname, sizeof svc->realname, "%s", realname);
        server_add_user(srv, svc);
        lc->bots[lc->n_bots++] = svc;
        /* The channel service: it asks for each registered channel's members itself (SVCMEMBERS ... SYNC). */
        if (!lc->service) {
            lc->service = svc;
            srv->svc_back_at = time(NULL);
            if (!lc->ssl && !link_ip_is_loopback(lc->ip)) { /* not refused: a services daemon that always linked this way keeps working */
                char m[300];
                snprintf(m, sizeof m, "Services link %s from %s is plain text: IDENTIFY and SASL passwords cross the network unencrypted "
                         "-- set tls = true in the daemon's [link] and [links] tls on this server", lc->peer_name, lc->ip);
                log_warn("link", "%s", m);
                server_notify_opers(srv, m);
            }
        }
        netsync_introduce_user(srv, svc); /* a service nick is a user to the rest of the network too */
        log_info("link", "link '%s' introduced service nick '%s'", lc->peer_name, nick);
        return 0;
    }
    if (strcasecmp(msg.command, "PING") == 0) { link_forward_line(lc, "PONG"); return 0; }
    if (strcasecmp(msg.command, "PONG") == 0) return 0;

    if (strcasecmp(msg.command, "QUIT") == 0) { /* one bot goes (BotServ BOT DEL/CHANGE); the first one goes with the link */
        int b = link_bot_index(lc, msg.prefix);
        if (b <= 0) return 0;
        client_t *bot = lc->bots[b];
        memmove(&lc->bots[b], &lc->bots[b + 1], (size_t)(lc->n_bots - b - 1) * sizeof lc->bots[0]);
        lc->n_bots--;
        log_info("link", "link '%s' removed service nick '%s'", lc->peer_name, bot->nick);
        server_remove_client(srv, bot, msg.nparams ? msg.params[msg.nparams - 1] : "Removed");
        return 0;
    }
    if (strcasecmp(msg.command, "PRIVMSG") == 0 || strcasecmp(msg.command, "NOTICE") == 0) {
        if (msg.nparams < 2) return 0;
        const char *target = msg.params[0];
        if (target[0] == '#') { /* a BotServ bot talks in its channel, as any client there would: modes, history, other servers */
            int b = link_bot_index(lc, msg.prefix);
            channel_t *chan = b >= 0 ? server_find_channel(srv, target) : NULL;
            if (!chan || !channel_find_member(chan, lc->bots[b])) return 0;
            if (msg.command[0] == 'P' || msg.command[0] == 'p') cmd_privmsg(srv, lc->bots[b], &msg);
            else cmd_notice(srv, lc->bots[b], &msg);
            return 0;
        }
        client_t *dst = server_find_user(srv, target);
        client_t *svc = link_bot(lc, msg.prefix);
        if (dst && dst->remote && !dst->is_service && svc) { /* a user on another server: relay as the service's own message */
            netsync_message(srv, svc, msg.command, target, dst, msg.params[msg.nparams - 1], NULL, 0);
            return 0;
        }
        if (!dst || dst->fd < 0) return 0; /* no such local user, or it's another service */

        char prefix[320];
        const char *from_nick = svc ? svc->nick : lc->peer_name;
        const char *from_user = svc ? svc->user : lc->peer_name;
        const char *from_host = svc ? svc->host : lc->peer_name;
        if (svc) client_prefix(svc, prefix, sizeof prefix); /* as its MODE/JOIN lines show it: a service's user has no "~" */
        else irc_prefix_for(prefix, sizeof prefix, from_nick, from_user, from_host);

        char out[700];
        const char *p[] = {target};
        irc_build(out, sizeof out, NULL, 0, prefix, msg.command, p, 1, msg.params[msg.nparams - 1]);
        client_send(dst, out);
        return 0;
    }
    /* From here down: only a link that has already introduced its service
     * identity (NICK) may act as that identity -- these are all "do this
     * AS my service bot" commands. */
    if (!lc->service) return 0;
    client_t *svc = link_bot(lc, msg.prefix);

    if (strcasecmp(msg.command, "SVCWATCH") == 0) { /* the user feed: everyone now, changes from here on */
        lc->watch_users = 1;
        char info[300];
        irc_build(info, sizeof info, NULL, 0, NULL, "SVCINFO", (const char *[]){srv->cfg.server.name}, 1, srv->cfg.server.network);
        link_forward_line(lc, info); /* the network name, for NickServ's mails */
        client_t *u, *tmp;
        HASH_ITER(hh, srv->users, u, tmp) if (u->registered) send_svc_user(srv, lc, u, SVC_EV_USER);
        return 0;
    }
    if (strcasecmp(msg.command, "SVCSTATS") == 0) { lc->watch_stats = 1; send_svc_stats(srv, lc); return 0; }
    if (strcasecmp(msg.command, "SVCGLOBAL") == 0) { /* SVCGLOBAL :<text> -- a network announcement (the stats panel's maintenance notices) */
        if (msg.nparams < 1 || !msg.params[msg.nparams - 1][0]) return 0;
        log_info("link", "network announcement from %s: %s", lc->peer_name, msg.params[msg.nparams - 1]);
        netsync_global_notice(srv, msg.params[msg.nparams - 1]);
        return 0;
    }
    if (!strcmp(msg.command, "SVSLOGIN") || !strcmp(msg.command, "SVSOPER") || !strcmp(msg.command, "SVSHOST") || !strcmp(msg.command, "SVSJOIN") || !strcmp(msg.command, "SVSNICK") || !strcmp(msg.command, "KILL") ||
        !strcmp(msg.command, "SVCSASL") || !strcmp(msg.command, "SVCREGRESULT")) {
        svc_command(srv, svc, &msg);
        return 0;
    }

    if (strcasecmp(msg.command, "JOIN") == 0) {
        if (msg.nparams < 1) return 0;
        cmd_force_join(srv, svc, msg.params[0]);
        channel_t *chan = server_find_channel(srv, msg.params[0]);
        member_t *m = chan ? channel_find_member(chan, svc) : NULL;
        if (m && !(m->rank & RANK_OP)) {
            /* GUARD always holds ops, even joining a channel that already
             * has other members (cmd_force_join only auto-ops the first
             * member into an empty/new channel). */
            m->rank |= RANK_OP;
            char prefix[320];
            client_prefix(svc, prefix, sizeof prefix);
            char modeline[300];
            const char *p[] = {chan->name, "+o", svc->nick};
            irc_build(modeline, sizeof modeline, NULL, 0, prefix, "MODE", p, 3, NULL);
            server_broadcast_channel(chan, modeline, svc);
            netsync_chan_mode(srv, chan, svc, "+o", (const char *[]){svc->nick}, 1); /* the rest of the network sees @ChanServ too */
        }
        return 0;
    }
    if (strcasecmp(msg.command, "PART") == 0) {
        if (msg.nparams < 1) return 0;
        channel_t *chan = server_find_channel(srv, msg.params[0]);
        if (chan && channel_find_member(chan, svc)) {
            char prefix[320];
            client_prefix(svc, prefix, sizeof prefix);
            char partline[300];
            const char *p[] = {chan->name}, *why = msg.nparams > 1 ? msg.params[msg.nparams - 1] : "Guard disabled";
            irc_build(partline, sizeof partline, NULL, 0, prefix, "PART", p, 1, why);
            server_broadcast_channel(chan, partline, NULL);
            netsync_chan_part(srv, chan, svc, why);
            channel_remove_member(chan, svc);
            server_detach_membership(svc, chan);
            server_maybe_drop_channel(srv, chan);
        }
        return 0;
    }
    if (strcasecmp(msg.command, "MODE") == 0) {
        /* Trusted: applied unconditionally, same as any other state-
         * mirroring wire command (see link.h's module doc). Used for
         * ACCESS/IDENTIFY op-grants. */
        if (msg.nparams < 2) return 0;
        channel_t *chan = server_find_channel(srv, msg.params[0]);
        if (!chan) return 0;
        const char *args[16];
        int nargs = 0;
        for (int i = 2; i < msg.nparams && nargs < 16; i++) args[nargs++] = msg.params[i];
        cmd_apply_channel_mode(srv, svc, chan, msg.params[1], args, nargs, 1);
        return 0;
    }
    if (strcasecmp(msg.command, "SVCRESET") == 0) {
        /* Anope's TS bounce: a registered channel ChanServ judged taken over (recreated while nobody vetted it) goes
         * back to the server's default modes with empty ban/exception/invite lists, so whatever the grabber set (+k,
         * +i, +b *!*@*, a redirect) is gone. Ranks are ChanServ's business (SVCSYNC); it puts +r and MLOCK back next. */
        if (msg.nparams < 1) return 0;
        channel_t *chan = server_find_channel(srv, msg.params[0]);
        if (!chan) return 0;
        char ms[48] = "-";
        const char *ka[] = {"*"};
        int nk = 0;
        for (const char *c = "imnpstzCTSVQNRMcDuGK"; *c; c++) /* never r (ChanServ's), P or O (oper-set) */
            if ((chan->modes & channel_flag_bit(*c)) && !strchr(srv->cfg.channels.default_modes, *c)) strncat(ms, ((char[]){*c, 0}), sizeof ms - strlen(ms) - 1);
        if (chan->modes & CMODE_K) { strncat(ms, "k", sizeof ms - strlen(ms) - 1); nk = 1; }
        if (chan->modes & CMODE_L) strncat(ms, "l", sizeof ms - strlen(ms) - 1);
        if (chan->modes & CMODE_FLOOD) strncat(ms, "f", sizeof ms - strlen(ms) - 1);
        if (chan->modes & CMODE_JTHROT) strncat(ms, "j", sizeof ms - strlen(ms) - 1);
        if (chan->modes & CMODE_REDIRECT) strncat(ms, "L", sizeof ms - strlen(ms) - 1);
        if (ms[1]) cmd_apply_channel_mode(srv, svc, chan, ms, ka, nk, 1);
        empty_masklist(srv, svc, chan, &chan->bans, 'b');
        empty_masklist(srv, svc, chan, &chan->exceptions, 'e');
        empty_masklist(srv, svc, chan, &chan->invex, 'I');
        return 0;
    }
    if (strcasecmp(msg.command, "SVCCLEAR") == 0) { /* SVCCLEAR <chan> BANS, or SVCCLEAR <chan> USERS <nick who stays> :<reason> */
        channel_t *chan = msg.nparams >= 2 ? server_find_channel(srv, msg.params[0]) : NULL;
        if (!chan) return 0;
        if (strcasecmp(msg.params[1], "BANS") == 0) empty_masklist(srv, svc, chan, &chan->bans, 'b');
        else if (strcasecmp(msg.params[1], "USERS") == 0 && msg.nparams >= 4) {
            client_t *stays = server_find_user(srv, msg.params[2]);
            member_t *m, *tmp;
            HASH_ITER(hh, chan->members, m, tmp)
                if (!m->client->is_service && m->client != stays) cmd_force_kick(srv, svc, chan, m->client, msg.params[msg.nparams - 1]);
            server_maybe_drop_channel(srv, chan);
        }
        return 0;
    }
    if (strcasecmp(msg.command, "SVCMODES") == 0) { /* SVCMODES <chan>: its modes with their arguments, the key too. No such channel: the name alone */
        channel_t *chan = msg.nparams >= 1 ? server_find_channel(srv, msg.params[0]) : NULL;
        if (msg.nparams < 1) return 0;
        char modes[360] = "", line[600];
        if (chan) channel_modes_string(chan, modes, sizeof modes);
        irc_build(line, sizeof line, NULL, 0, NULL, "SVCMODES", (const char *[]){chan ? chan->name : msg.params[0]}, 1, chan ? modes : NULL);
        link_forward_line(lc, line);
        return 0;
    }
    if (strcasecmp(msg.command, "TOPIC") == 0) {
        /* Trusted: used for TOPICLOCK restore. Was entirely unhandled --
         * chanserv had no way to actually set a channel's topic over the
         * link, only observe it (see process_line's TOPIC case). */
        if (msg.nparams < 1) return 0;
        channel_t *chan = server_find_channel(srv, msg.params[0]);
        if (!chan) return 0;
        const char *newtopic = msg.nparams > 1 ? msg.params[msg.nparams - 1] : "";
        snprintf(chan->topic, TOPIC_MAX_LEN + 1, "%s", newtopic); /* TOPICLEN, same cap as cmd_topic */
        client_prefix(svc, chan->topic_setter, sizeof chan->topic_setter);
        chan->topic_time = time(NULL);
        char prefix[320];
        client_prefix(svc, prefix, sizeof prefix);
        char line[600];
        const char *p[] = {chan->name};
        irc_build(line, sizeof line, NULL, 0, prefix, "TOPIC", p, 1, chan->topic);
        server_broadcast_channel(chan, line, NULL);
        netsync_chan_topic(srv, chan, svc, chan->topic);
        return 0;
    }
    if (strcasecmp(msg.command, "KICK") == 0) {
        /* Trusted: used for AKICK enforcement. */
        if (msg.nparams < 2) return 0;
        channel_t *chan = server_find_channel(srv, msg.params[0]);
        client_t *target = server_find_user(srv, msg.params[1]);
        if (!chan || !target || !channel_find_member(chan, target)) return 0;
        cmd_force_kick(srv, svc, chan, target, msg.nparams > 2 ? msg.params[msg.nparams - 1] : "Kicked");
        server_maybe_drop_channel(srv, chan);
        return 0;
    }
    if (strcasecmp(msg.command, "INVITE") == 0) {
        /* Trusted: ChanServ's INVITE command. Unlike a real client's
         * /INVITE (cmd_chan.c's cmd_invite), no membership/op check --
         * that's the whole point of routing it through the password- or
         * ACCESS-gated service command instead. */
        if (msg.nparams < 2) return 0;
        channel_t *chan = server_find_channel(srv, msg.params[0]);
        client_t *target = server_find_user(srv, msg.params[1]);
        if (!chan || !target) return 0;
        channel_invite_add(chan, client_invite_key(target));
        char prefix[320];
        client_prefix(svc, prefix, sizeof prefix);
        char line[300];
        const char *p[] = {target->nick};
        irc_build(line, sizeof line, NULL, 0, prefix, "INVITE", p, 1, chan->name);
        client_send(target, line);
        netsync_invite(srv, svc, target, chan);
        return 0;
    }
    int unmute = strcasecmp(msg.command, "UNMUTE") == 0;
    if (unmute || strcasecmp(msg.command, "UNBAN") == 0) {
        /* Trusted: removes every ban mask (structural +b, not a quiet m:/
         * ~m: -- see channel.c; UNMUTE: those and no others) currently matching
         * `nick`'s real identity (host, realhost, ip or account) from `chan`, one
         * MODE -b per removed mask (simplest correct framing; not a hot path). With VISIBLE (asked by somebody else than
         * `nick`) only by what everybody sees of them: else an op who adds masks and asks finds out their real address. */
        if (msg.nparams < 2) return 0;
        int all = msg.nparams < 3 || strcasecmp(msg.params[2], "VISIBLE") != 0;
        channel_t *chan = server_find_channel(srv, msg.params[0]);
        client_t *target = server_find_user(srv, msg.params[1]);
        if (!chan || !target) return 0;
        char prefix[320];
        client_prefix(svc, prefix, sizeof prefix);
        for (int i = chan->bans.n - 1; i >= 0; i--) {
            char mask[256];
            snprintf(mask, sizeof mask, "%s", chan->bans.masks[i]);
            channel_set_ban_extra(NULL); /* AKICK cleanup: no stale client context for ~r/~z/~j */
            int hit = unmute ? channel_mute_hit(mask, target->nick, target->user, target->host, all ? target->realhost : target->host, all ? target->ip : target->host, target->account, target->ident_confirmed) ||
                               (target->cloak[0] && channel_mute_hit(mask, target->nick, target->user, target->cloak, target->cloak, target->cloak, target->account, target->ident_confirmed)) :
                      channel_mask_hit(mask, target->nick, target->user, target->host, target->account, target->ident_confirmed) ||
                      (all && channel_mask_hit(mask, target->nick, target->user, target->realhost, target->account, target->ident_confirmed)) ||
                      (all && channel_mask_hit(mask, target->nick, target->user, target->ip, target->account, target->ident_confirmed)) ||
                      (target->cloak[0] && channel_mask_hit(mask, target->nick, target->user, target->cloak, target->account, target->ident_confirmed));
            if (!hit) continue;
            masklist_del(&chan->bans, mask);
            char line[400];
            const char *p[] = {chan->name, "-b", mask};
            irc_build(line, sizeof line, NULL, 0, prefix, "MODE", p, 3, NULL);
            server_broadcast_channel(chan, line, NULL);
            netsync_chan_mode(srv, chan, svc, "-b", (const char *[]){mask}, 1); /* lifted network-wide, not just here */
        }
        return 0;
    }
    if (strcasecmp(msg.command, "WHOISUSER") == 0) {
        /* Real (realhost/account/ident_confirmed) identity of a nick, for
         * SUCCESSOR CLAIM -- matching against the PRIVMSG prefix instead
         * (the cloaked display host under host_masking) meant a hostmask
         * successor could never claim, and an "=account" successor never
         * matched at all (it went through irc_mask_match, which doesn't
         * know about the "=" account syntax). "*" fields mean not found. */
        if (msg.nparams < 1) return 0;
        client_t *target = server_find_user(srv, msg.params[0]);
        char reply[400];
        if (target) {
            const char *rp[] = {msg.params[0], target->user, target->realhost,
                                 target->account[0] ? target->account : "*",
                                 target->ident_confirmed ? "1" : "0"};
            irc_build(reply, sizeof reply, NULL, 0, NULL, "WHOISUSERREPLY", rp, 5, NULL);
        } else {
            const char *rp[] = {msg.params[0], "*", "*", "*", "0"};
            irc_build(reply, sizeof reply, NULL, 0, NULL, "WHOISUSERREPLY", rp, 5, NULL);
        }
        link_forward_line(lc, reply);
        return 0;
    }
    if (strcasecmp(msg.command, "WHOISCHAN") == 0) {
        /* Synchronous-ish rank query -- lets chanserv check "is this nick
         * an op in that channel" (REGISTER's requirement) without needing
         * a full membership mirror. */
        if (msg.nparams < 2) return 0;
        channel_t *chan = server_find_channel(srv, msg.params[0]);
        client_t *target = chan ? server_find_user(srv, msg.params[1]) : NULL;
        member_t *m = target ? channel_find_member(chan, target) : NULL;
        const char *rank = "none";
        if (m) rank = (m->rank & RANK_OP) ? "o" : (m->rank & RANK_HALFOP) ? "h" : (m->rank & RANK_VOICE) ? "v" : "none";
        char reply[300], ts[24];
        snprintf(ts, sizeof ts, "%ld", chan ? (long)chan->created : 0L); /* REGISTER records the channel's TS */
        const char *rp[] = {msg.params[0], msg.params[1], rank, ts};
        irc_build(reply, sizeof reply, NULL, 0, NULL, "WHOISCHANREPLY", rp, 4, NULL);
        link_forward_line(lc, reply);
        return 0;
    }
    if (strcasecmp(msg.command, "SVCTOPIC") == 0) {
        /* SVCTOPIC <chan>: just the live topic, for ChanServ TOPICAPPEND/TOPICPREPEND/TOPICSWAP. No such channel:
         * the reply has no topic parameter at all (an empty topic is still " :"). */
        if (msg.nparams < 1) return 0;
        channel_t *chan = server_find_channel(srv, msg.params[0]);
        char tline[600];
        irc_build(tline, sizeof tline, NULL, 0, NULL, "SVCTOPIC", (const char *[]){chan ? chan->name : msg.params[0]}, 1,
                  chan ? chan->topic : NULL);
        link_forward_line(lc, tline);
        return 0;
    }
    if (strcasecmp(msg.command, "SVCMEMBERS") == 0) {
        /* SVCMEMBERS <chan> [<nick>|* [SYNC]] (or * <nick>, below): the live topic, then every current member's real identity + ranks, so
         * a ChanServ setting change (ACCESS, AKICK, RESTRICTED, SECUREOPS, FOUNDER, TOPICLOCK) takes effect without
         * anyone rejoining. A nick asks about that one member only (no topic): SECUREOPS checking a +o. SYNC is
         * ChanServ (re)linking: each line says whether the channel was created while it was away (a takeover to undo). */
        if (msg.nparams < 1) return 0;
        if (strcmp(msg.params[0], "*") == 0) { /* SVCMEMBERS * <nick>: that user in every +r channel they are in (just logged in) */
            client_t *u = msg.nparams >= 2 ? server_find_user(srv, msg.params[1]) : NULL;
            if (!u || u->is_service) return 0;
            for (chan_node_t *n = u->channels; n; n = n->next) {
                member_t *m = (n->chan->modes & CMODE_R) ? channel_find_member(n->chan, u) : NULL;
                if (m) send_member_line(lc, "SVCMEMBER", n->chan, u, m->rank, "0");
            }
            return 0;
        }
        channel_t *chan = server_find_channel(srv, msg.params[0]);
        const char *who = msg.nparams >= 2 && strcmp(msg.params[1], "*") != 0 ? msg.params[1] : NULL;
        if (who) {
            client_t *u = server_find_user(srv, who);
            member_t *m = chan && u && !u->is_service ? channel_find_member(chan, u) : NULL;
            if (m) send_member_line(lc, "SVCMEMBER", chan, u, m->rank, "0");
            else { /* "SVCMEMBER <chan> <nick>" alone: not in there */
                char no[300];
                irc_build(no, sizeof no, NULL, 0, NULL, "SVCMEMBER", (const char *[]){msg.params[0], who}, 2, NULL);
                link_forward_line(lc, no);
            }
            return 0;
        }
        if (!chan) return 0;
        int sync = msg.nparams >= 3 && strcasecmp(msg.params[2], "SYNC") == 0;
        int fresh = sync && chan->created >= srv->svc_gone_at && (!srv->svc_back_at || chan->created <= srv->svc_back_at);
        char tline[600], flag[32];
        /* SYNC: "<0|1>:<channel TS>" -- ChanServ compares the TS with the one it last vetted; the 0/1 hint is for a
         * channel it has no TS for yet. */
        if (sync) snprintf(flag, sizeof flag, "%d:%ld", fresh, (long)chan->created);
        else snprintf(flag, sizeof flag, "0");
        irc_build(tline, sizeof tline, NULL, 0, NULL, "SVCTOPIC", (const char *[]){chan->name}, 1, chan->topic);
        link_forward_line(lc, tline);
        member_t *m, *mtmp;
        HASH_ITER(hh, chan->members, m, mtmp)
            if (!m->client->is_service) send_member_line(lc, "SVCMEMBER", chan, m->client, m->rank, flag);
        return 0;
    }
    /* SQUIT or anything else unrecognized: ignored, same "log, never spam
     * back" policy as the client-facing dispatcher. */
    return 0;
}

/* <cmd> <chan> <nick> <user> <realhost> <account|*> <ident 0|1> <ranks qaohv, or "-" for none> [<flag> <shown host>]. SVCSYNC (ranked
 * members only, for ChanServ to vet; flag "merge" = a same-TS netsplit merge) and SVCMEMBER (answering SVCMEMBERS;
 * flag "1" = the channel was created while ChanServ was away) share this shape. */
static void send_member_line(link_conn_t *lc, const char *cmd, channel_t *chan, client_t *u, int rank, const char *flag) {
    char ranks[8] = "";
    if (rank & RANK_OWNER) strcat(ranks, "q");
    if (rank & RANK_ADMIN) strcat(ranks, "a");
    if (rank & RANK_OP) strcat(ranks, "o");
    if (rank & RANK_HALFOP) strcat(ranks, "h");
    if (rank & RANK_VOICE) strcat(ranks, "v");
    if (!ranks[0]) strcpy(ranks, "-");
    char line[500];
    const char *p[] = {chan->name, u->nick, u->user, u->realhost, u->account[0] ? u->account : "*", u->ident_confirmed ? "1" : "0", ranks, flag, u->host};
    irc_build(line, sizeof line, NULL, 0, NULL, cmd, p, flag ? 9 : 7, NULL);
    link_forward_line(lc, line);
}

static void send_svcsync(link_conn_t *lc, channel_t *chan, client_t *u, int rank, const char *flag) {
    if (rank & (RANK_OWNER | RANK_ADMIN | RANK_OP | RANK_HALFOP | RANK_VOICE)) send_member_line(lc, "SVCSYNC", chan, u, rank, flag);
}

void link_notify_merge_ranks(server_t *srv, channel_t *chan, client_t *u, int rank) {
    for (link_conn_t *lc = srv->links; lc; lc = lc->next)
        if (lc->service && !lc->closing && lc->authenticated) send_svcsync(lc, chan, u, rank, "merge");
}

/* A channel just appeared (created by a local JOIN, or by a remote SJOIN/JOIN, or renamed onto a new name): services
 * restore +r/MLOCK/GUARD on it. With no `creator`, every member already in it is vetted (RENAME brings its members). */
void link_notify_channel_new(server_t *srv, channel_t *chan, client_t *creator) {
    /* SVCNEW <chan> <TS> <hint>: ChanServ treats it as a takeover (resets it, takes back unvetted ops) when the TS is
     * newer than the incarnation it last vetted. Without a stored TS it goes by the hint: 1 = created since ChanServ
     * was last lost (or this ircd started) -- 0 for an old channel a relinking server brings back. */
    char line[300], ts[24];
    snprintf(ts, sizeof ts, "%ld", (long)chan->created);
    const char *p[] = {chan->name, ts, (creator || chan->created >= srv->svc_gone_at) ? "1" : "0"};
    irc_build(line, sizeof line, NULL, 0, NULL, "SVCNEW", p, 3, NULL);
    for (link_conn_t *lc = srv->links; lc; lc = lc->next) {
        if (!lc->service || lc->closing || !lc->authenticated) continue;
        link_forward_line(lc, line);
        if (creator) {
            member_t *m = channel_find_member(chan, creator);
            if (m) send_svcsync(lc, chan, creator, m->rank, NULL);
            continue;
        }
        member_t *m, *mtmp;
        HASH_ITER(hh, chan->members, m, mtmp)
            if (!m->client->is_service) send_svcsync(lc, chan, m->client, m->rank, NULL);
    }
}

void link_notify_channel_join(channel_t *chan, client_t *joiner) {
    if (!joiner->srv || joiner->is_service) return;
    if (channel_member_count(chan) == 1 && !joiner->remote) link_notify_channel_new(joiner->srv, chan, joiner);
    /* Every registered (+r) channel, not just the ones ChanServ sits in: ACCESS auto-modes and AKICK work everywhere,
     * as on any services package -- a takeover can't start by the AKICKed joining a channel ChanServ isn't guarding. */
    int registered = (chan->modes & CMODE_R) != 0;
    for (link_conn_t *lc = joiner->srv->links; lc; lc = lc->next) {
        if (!lc->service || lc->closing || !lc->authenticated) continue;
        if (!registered && !channel_find_member(chan, lc->service)) continue;
        char line[500];
        /* realhost, not the cloak: the services link is trusted, and a
         * random per-connection cloak could never match an ACCESS/AKICK mask. */
        /* The 6th field is ident_confirmed: without it ChanServ can't know
         * whether to tilde-prefix the ident when matching ACCESS/AKICK masks,
         * and silently mismatches every ident-confirmed user. */
        const char *p[] = {chan->name, joiner->nick, joiner->user, joiner->realhost,
                            joiner->account[0] ? joiner->account : "*",
                            joiner->ident_confirmed ? "1" : "0", joiner->host /* what a ban may show */};
        irc_build(line, sizeof line, NULL, 0, NULL, "SVCJOIN", p, 7, NULL);
        link_forward_line(lc, line);
    }
}

/* Returns 1 to keep going (caller should check SSL_pending again), 0 once
 * this pass genuinely has nothing left to read. */
static int link_handle_readable_once(server_t *srv, link_conn_t *lc) {
    char tmp[4096];
    ssize_t n = link_io_read(lc, tmp, sizeof tmp);
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) return 0;
    if (n <= 0) {
        char why[96];
        if (n == 0) snprintf(why, sizeof why, "Connection closed by peer");
        else snprintf(why, sizeof why, "Read error: %s", strerror(errno));
        link_close_why(srv, lc, why);
        return 0;
    }
    lc->last_activity = time(NULL);
    lc->bytes_in += (size_t)n;
    /* Enforces the *configured* links.max_line_length (validated at load
     * time to be <= LINK_BUF, see config.c), not just the raw buffer
     * capacity -- a smaller configured value now actually cuts lines
     * shorter instead of being silently ignored. */
    if (lc->rbuf_len + (size_t)n >= (size_t)LINK_BUF) { /* raw capacity; the per-line limit is checked below */
        log_warn("link", "link '%s' line too long, dropping connection", lc->peer_name);
        link_close(srv, lc);
        return 0;
    }
    memcpy(lc->rbuf + lc->rbuf_len, tmp, (size_t)n);
    lc->rbuf_len += (size_t)n;

    size_t start = 0;
    for (size_t i = 0; i < lc->rbuf_len; i++) {
        if (lc->rbuf[i] != '\n') continue;
        size_t end = i;
        if (end > start && lc->rbuf[end - 1] == '\r') end--;
        if (end - start >= (size_t)srv->cfg.links.max_line_length) { /* one line, not the whole read -- several short lines may arrive together */
            log_warn("link", "link '%s' line too long, dropping connection", lc->peer_name);
            link_close(srv, lc);
            return 0;
        }
        lc->rbuf[end] = '\0';
        if (link_process_line(srv, lc, lc->rbuf + start) < 0) return 0; /* closing -- drop the rest */
        start = i + 1;
    }
    memmove(lc->rbuf, lc->rbuf + start, lc->rbuf_len - start);
    lc->rbuf_len -= start;
    if (lc->rbuf_len >= (size_t)srv->cfg.links.max_line_length) { /* unterminated partial line already too long */
        log_warn("link", "link '%s' line too long, dropping connection", lc->peer_name);
        link_close(srv, lc);
        return 0;
    }
    return 1;
}

/* A TLS record can hold more plaintext than one read drains; the rest sits
 * decrypted inside OpenSSL where poll() can't see it (same reasoning as
 * net.c's read_client) -- keep reading while SSL_pending says so. */
void link_handle_readable(server_t *srv, link_conn_t *lc) {
    if (lc->closing) return;
    while (link_handle_readable_once(srv, lc) && lc->ssl && !lc->closing && SSL_pending(lc->ssl) > 0) {}
}

void link_tick(server_t *srv) {
    time_t now = time(NULL);
    for (link_conn_t *lc = srv->links; lc; lc = lc->next) {
        if (lc->closing) continue;
        double idle = difftime(now, lc->last_activity);
        if (!lc->authenticated) {
            /* A handshake is two lines; an idle unauthenticated socket is
             * just holding an fd open. The absolute deadline matters as much
             * as the idle one: trickling bytes keeps last_activity fresh
             * forever without ever completing the exchange. */
            if (idle > srv->cfg.links.ping_interval ||
                difftime(now, lc->created) > LINK_HANDSHAKE_DEADLINE) {
                log_warn("link", "unauthenticated link connection (fd=%d) timed out", lc->fd);
                link_close(srv, lc);
            }
        } else if (idle > srv->cfg.links.ping_timeout) {
            log_warn("link", "link '%s' timed out", lc->peer_name);
            char why[64];
            snprintf(why, sizeof why, "Ping timeout: %d seconds", (int)idle);
            link_close_why(srv, lc, why);
        } else if (idle > srv->cfg.links.ping_interval && difftime(now, lc->last_ping) >= srv->cfg.links.ping_interval) {
            lc->last_ping = now; /* one PING per interval, not one per tick */
            link_forward_line(lc, "PING");
        }
    }
}
