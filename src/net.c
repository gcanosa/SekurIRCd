/* poll() event loop. Ported (reduced scope for v1.0.1) from server.py's
 * _handle/_read_loop: accept, line-buffered read with the max_line_length/
 * max_params/flood-guard choke point, write-buffered send, and a 1-second
 * tick for PING/timeout, link keepalive, and rehash/shutdown signals.
 *
 * Single-threaded, non-blocking, no locking -- same reasoning as the
 * Python daemon's single asyncio event loop: only one thread ever touches
 * srv->users/srv->channels/srv->links.
 */
#include "metadata.h"
#include "net.h"
#include "xline.h"
#include "classes.h"
#include "cmd.h"
#include "config.h"
#include "crypto.h"
#include "ev.h"
#include "history.h"
#include "link.h"
#include "version.h"
#include "spam.h"
#include "log.h"
#include "server.h"
#include "worker.h"
#include "netsync.h"
#include "vendor/cJSON.h"
#include "ws.h"

#include <ctype.h>
#include <openssl/err.h>
#include <openssl/ssl.h>

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdint.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t g_term = 0;
static volatile sig_atomic_t g_hup = 0;

static void on_term(int sig) { (void)sig; g_term = 1; }
static void on_hup(int sig) { (void)sig; g_hup = 1; }

/* Reads RSS (KB) and %CPU for `pid` by shelling out to `ps` -- portable
 * across macOS/Linux, unlike parsing /proc (which macOS doesn't have).
 * Returns 0 on success, -1 if `pid` doesn't exist or ps didn't report it. */
int proc_stats(pid_t pid, double *cpu_pct, long *rss_kb) {
#ifdef __CYGWIN__
    {
        /* Cygwin's own ps has no -o. Its /proc has the resident size, and no per-process CPU, so that reads 0. */
        char path[48], line[128];
        long rss = -1;
        snprintf(path, sizeof path, "/proc/%d/status", (int)pid);
        FILE *f = fopen(path, "r");
        if (!f) return -1;
        while (fgets(line, sizeof line, f))
            if (sscanf(line, "VmRSS: %ld", &rss) == 1) break;
        fclose(f);
        if (rss < 0) return -1;
        *rss_kb = rss;
        *cpu_pct = 0;
        return 0;
    }
#endif
    char cmd[64];
    snprintf(cmd, sizeof cmd, "ps -o rss= -o %%cpu= -p %d 2>/dev/null", (int)pid);
    FILE *p = popen(cmd, "r");
    if (!p) return -1;
    long rss = 0;
    double cpu = 0;
    int got = fscanf(p, "%ld %lf", &rss, &cpu);
    pclose(p);
    if (got != 2) return -1;
    *rss_kb = rss;
    *cpu_pct = cpu;
    return 0;
}

/* Periodic "users/channels/connections + ircd & chanserv CPU/mem" snote,
 * gated by [debug_channel] stats_interval -- logged at INFO so it rides the
 * same log_hook relay into the debug channel as everything else (see
 * server_install_debug_log_hook). */
static void emit_stats_snote(server_t *srv) {
    int n_chans = 0, n_reg_chans = 0;
    channel_t *ch, *chtmp;
    HASH_ITER(hh, srv->channels, ch, chtmp) {
        n_chans++;
        if (ch->modes & CMODE_R) n_reg_chans++;
    }

    int n_klines = 0, n_glines = 0, n_zlines = 0, n_dnsbl_active = 0, n_scan_active = 0;
    for (kline_entry_t *k = srv->klines; k; k = k->next) {
        if (k->line_type[0] == 'K') n_klines++;
        else if (k->line_type[0] == 'Z') n_zlines++;
        else n_glines++;
        if (strcmp(k->set_by, "dnsbl") == 0) n_dnsbl_active++;
        else if (strcmp(k->set_by, "protection") == 0) n_scan_active++;
    }

    double ircd_cpu = 0;
    long ircd_rss = 0;
    proc_stats(getpid(), &ircd_cpu, &ircd_rss);

    char chanserv_part[160] = "";
    /* A leaf never runs services (the hub does), so there is nothing to look for: a chanserv_pidfile left in its config
     * (the installer fills it in) only produced a false "services: not running" in every stats line. */
    int is_leaf = srv->cfg.links.enabled && strcmp(srv->cfg.links.mode, "leaf") == 0;
    if (srv->cfg.debug_channel.chanserv_pidfile[0] && !is_leaf) {
        FILE *pf = NULL;
        const char *base = strrchr(srv->cfg.debug_channel.chanserv_pidfile, '/');
        if (strcmp(base ? base + 1 : srv->cfg.debug_channel.chanserv_pidfile, "chanserv.pid") == 0) {
            /* a config from before bin/chanserv became bin/services: the live pidfile is services.pid beside the old one.
             * Try it FIRST -- the old standalone ChanServ's chanserv.pid is often still lying there, stale, and reading
             * it reported a running services as "not running (stale pidfile)". */
            char alt[CFG_PATH];
            snprintf(alt, sizeof alt, "%.*sservices.pid", base ? (int)(base - srv->cfg.debug_channel.chanserv_pidfile + 1) : 0,
                     srv->cfg.debug_channel.chanserv_pidfile);
            pf = fopen(alt, "r");
        }
        if (!pf) pf = fopen(srv->cfg.debug_channel.chanserv_pidfile, "r");
        int cs_pid = 0;
        if (pf) {
            if (fscanf(pf, "%d", &cs_pid) != 1) cs_pid = 0;
            fclose(pf);
        } else {
            /* Most common cause: chanserv_pidfile is a relative path and this
             * process's cwd (its own WorkingDirectory, e.g. under systemd)
             * isn't chanserv's -- the two daemons can have different
             * WorkingDirectory= and the pidfile then never resolves. Use an
             * absolute path matching chanserv's actual --pidfile/PIDFile=. */
            snprintf(chanserv_part, sizeof chanserv_part,
                      " | services: not running (pidfile %s not found -- check for a relative path)",
                      srv->cfg.debug_channel.chanserv_pidfile);
        }
        if (cs_pid > 0) {
            double cs_cpu = 0;
            long cs_rss = 0;
            if (kill((pid_t)cs_pid, 0) == 0 && proc_stats((pid_t)cs_pid, &cs_cpu, &cs_rss) == 0) {
                snprintf(chanserv_part, sizeof chanserv_part, " | services %.1f%% cpu %ldMB", cs_cpu, cs_rss / 1024);
            } else if (errno == ESRCH) {
                snprintf(chanserv_part, sizeof chanserv_part, " | services: not running (stale pidfile, pid %d)", cs_pid);
            } else {
                snprintf(chanserv_part, sizeof chanserv_part, " | services: pid %d unreachable (%s)", cs_pid, strerror(errno));
            }
        } else if (!chanserv_part[0]) {
            snprintf(chanserv_part, sizeof chanserv_part, " | services: not running (empty/invalid pidfile)");
        }
    }

    char scan_part[160] = "";
    if (srv->cfg.protection.scan_enabled)
        snprintf(scan_part, sizeof scan_part, " | scanner %ld scanned, %ld proxies, %d in flight, %d cached",
                 srv->prot.scanned, srv->prot.hits, srv->prot.n_scans, protection_negcache_count(srv));
    int n_rules = spam_filter_count(srv);
    int n_local = 0, n_net = 0;
    client_t *u, *utmp;
    HASH_ITER(hh, srv->users, u, utmp) {
        if (u->is_service) continue;
        n_net++;
        if (!u->remote) n_local++;
    }
    /* users: here / network-wide (peak counts every nick we know, services included); the rest is this server's own */
    char line[900];
    snprintf(line, sizeof line, "users %d local, %d network (peak %d) | channels %d (%d registered) | connections %ld | "
             "bans K%d G%d Z%d (%d DNSBL, %d scanner) | DNSBL hits %ld%s | spam filter %ld actions, %d rules%s | ircd %.1f%% cpu %ldMB%s | sekurircd %s",
             n_local, n_net, srv->max_users_seen, n_chans, n_reg_chans, srv->total_connections,
             n_klines, n_glines, n_zlines, n_dnsbl_active, n_scan_active, srv->dnsbl_hits, scan_part,
             srv->spam_hits, n_rules, srv->cfg.spam.filters_enabled ? "" : " (filters off)",
             ircd_cpu, ircd_rss / 1024, chanserv_part, sekurircd_version);
    log_info("stats", "%s", line);
    link_svc_statev(srv, "SVCSTATLINE", (const char *[]){srv->cfg.server.name}, 1, line);
    netsync_snote(srv, 'd', line); /* every server's debug channel shows it as "[<this server>] ..." */
}

static void install_signal_handlers(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_term;
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);

    struct sigaction sh;
    memset(&sh, 0, sizeof sh);
    sh.sa_handler = on_hup;
    sigaction(SIGHUP, &sh, NULL);

    signal(SIGPIPE, SIG_IGN); /* a write() to a half-closed socket must not kill the daemon */
}

int net_set_nonblocking(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) return -1;
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

/* Room for a reconnect burst (restart, netsplit): at 128, ~100 simultaneous
 * connects overflowed it in load testing. The kernel clamps this to its own
 * limit (net.core.somaxconn / kern.ipc.somaxconn). */
#define LISTEN_BACKLOG 1024

int net_listen(const char *bind_addr, int port) {
    if (bind_addr && strchr(bind_addr, ':')) { /* IPv6, and only IPv6: the IPv4 side has its own socket */
        struct sockaddr_in6 a6;
        memset(&a6, 0, sizeof a6);
        a6.sin6_family = AF_INET6;
        a6.sin6_port = htons((uint16_t)port);
        if (inet_pton(AF_INET6, bind_addr, &a6.sin6_addr) != 1) return -1;
        int fd = socket(AF_INET6, SOCK_STREAM, 0);
        if (fd < 0) return -1;
        int one = 1;
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
        setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof one);
        if (bind(fd, (struct sockaddr *)&a6, sizeof a6) < 0 || listen(fd, LISTEN_BACKLOG) < 0) { close(fd); return -1; }
        net_set_nonblocking(fd);
        return fd;
    }
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof addr);
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    if (!bind_addr || strcmp(bind_addr, "0.0.0.0") == 0) {
        addr.sin_addr.s_addr = INADDR_ANY;
    } else if (inet_pton(AF_INET, bind_addr, &addr.sin_addr) != 1) {
        close(fd);
        return -1;
    }
    if (bind(fd, (struct sockaddr *)&addr, sizeof addr) < 0) { close(fd); return -1; }
    if (listen(fd, LISTEN_BACKLOG) < 0) { close(fd); return -1; }
    net_set_nonblocking(fd);
    return fd;
}

/* --- TLS ([tls], user mode +Z, channel mode +z) --------------------------- */

/* SASL EXTERNAL (cmd_reg.c) identifies a client by matching its certificate's
 * fingerprint against one bound to an account via /CERT ADD -- not by chain-
 * of-trust, so any certificate (self-signed, expired, whatever) is accepted
 * at the TLS layer; only /CERT ADD's account binding decides who it is. */
static int tls_accept_any_client_cert(int preverify_ok, X509_STORE_CTX *ctx) {
    (void)preverify_ok; (void)ctx;
    return 1;
}

static SSL_CTX *tls_setup(server_t *srv) {
    if (!srv->cfg.tls.enabled) return NULL;
    char cert[CFG_PATH], key[CFG_PATH];
    config_tls_cert_path(&srv->cfg, cert, sizeof cert);
    config_tls_key_path(&srv->cfg, key, sizeof key);

    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx) { log_error("tls", "SSL_CTX_new failed"); return NULL; }
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION); /* no SSLv3/TLS1.0/1.1 -- OpenSSL's own default floor is lower */
    if (SSL_CTX_use_certificate_chain_file(ctx, cert) != 1 ||
        SSL_CTX_use_PrivateKey_file(ctx, key, SSL_FILETYPE_PEM) != 1) {
        char errbuf[256];
        ERR_error_string_n(ERR_get_error(), errbuf, sizeof errbuf);
        log_error("tls", "could not load cert/key (%s / %s): %s", cert, key, errbuf);
        SSL_CTX_free(ctx);
        return NULL;
    }
    if (SSL_CTX_check_private_key(ctx) != 1) {
        log_error("tls", "certificate/private key mismatch (%s / %s)", cert, key);
        SSL_CTX_free(ctx);
        return NULL;
    }
    /* PARTIAL_WRITE + ACCEPT_MOVING_WRITE_BUFFER: write_client retries a
     * WANT_WRITE with a sendq that may have grown/been realloc'd since --
     * without these OpenSSL fails that retry ("bad write retry") and the
     * client is dropped with "Write error" under any backpressure.
     * RELEASE_BUFFERS: idle TLS connections don't pin ~34KB of I/O buffers. */
    SSL_CTX_set_mode(ctx, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER |
                          SSL_MODE_RELEASE_BUFFERS);
#ifdef SSL_OP_IGNORE_UNEXPECTED_EOF
    /* OpenSSL 3 reports a peer that just closes TCP without a close_notify
     * (most IRC clients, browsers, scanners) as a hard SSL error -> "Read
     * error". Treat it as the plain EOF it is. */
    SSL_CTX_set_options(ctx, SSL_OP_IGNORE_UNEXPECTED_EOF);
#endif
    /* SSL_VERIFY_PEER alone (no _FAIL_IF_NO_PEER_CERT) *requests* a client
     * certificate without requiring one -- a client with no cert still
     * connects normally, just can't use SASL EXTERNAL. */
    if (srv->cfg.tls.request_client_cert)
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, tls_accept_any_client_cert);
    return ctx;
}

static void refuse_now(client_t *cl);

/* Drives (or re-drives) SSL_accept() until it completes or genuinely needs
 * to wait for more I/O. On success, grants +Z (see client.h's UMODE_Z). */
static void tls_try_handshake(client_t *cl) {
    ERR_clear_error();
    int rc = SSL_accept(cl->ssl);
    if (rc == 1) {
        cl->tls_handshaking = 0;
        cl->tls_want_write = 0;
        cl->umodes |= UMODE_Z;
        log_debug("tls", "handshake complete for %s (%s)", cl->ip, SSL_get_version(cl->ssl));
        if (cl->refuse[0] && !cl->ws) refuse_now(cl);
        return;
    }
    int err = SSL_get_error(cl->ssl, rc);
    if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
        /* Ask poll() for POLLOUT only while OpenSSL actually said WANT_WRITE
         * -- otherwise a client that connects and sends nothing gets POLLOUT
         * requested (and returned immediately, every iteration) purely
         * because a client this age always has *something* queued in sbuf
         * (the AUTH banner), pinning a core until REGISTRATION_TIMEOUT. */
        cl->tls_want_write = (err == SSL_ERROR_WANT_WRITE);
        return;
    }
    /* Almost always a port scanner or an ancient client: DEBUG, not WARNING. */
    const char *why = ERR_reason_error_string(ERR_get_error());
    log_debug("tls", "handshake failed for %s: %s", cl->ip, why ? why : err == SSL_ERROR_SYSCALL ? "connection closed" : "unknown error");
    client_mark_quit(cl);
    snprintf(cl->quit_reason, sizeof cl->quit_reason, "TLS handshake failed");
}

/* Read/write that transparently go through OpenSSL for a TLS client, with
 * the same "-1 + errno=EAGAIN means try later" contract callers already
 * expect from a plain read(2)/write(2). */
static void count_in(client_t *cl, ssize_t n) { if (n > 0) { cl->bytes_in += (size_t)n; cl->srv->traffic.cl_in += (size_t)n; } }
static void count_out(client_t *cl, ssize_t n) { if (n > 0) { cl->bytes_out += (size_t)n; cl->srv->traffic.cl_out += (size_t)n; } }

static ssize_t io_read(client_t *cl, void *buf, size_t len) {
    if (!cl->ssl) { ssize_t r = read(cl->fd, buf, len); count_in(cl, r); return r; }
    ERR_clear_error();
    int n = SSL_read(cl->ssl, buf, (int)len);
    if (n > 0) { count_in(cl, n); return n; }
    int err = SSL_get_error(cl->ssl, n);
    if (err == SSL_ERROR_ZERO_RETURN) return 0;
    if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) { errno = EAGAIN; return -1; }
    SSL_set_quiet_shutdown(cl->ssl, 1); /* a failed session gets no close_notify (tls_close) */
    errno = EIO;
    return -1;
}

static ssize_t io_write(client_t *cl, const void *buf, size_t len) {
    if (!cl->ssl) { ssize_t w = write(cl->fd, buf, len); count_out(cl, w); return w; }
    ERR_clear_error();
    int n = SSL_write(cl->ssl, buf, (int)len);
    if (n > 0) { count_out(cl, n); return n; }
    int err = SSL_get_error(cl->ssl, n);
    if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) { errno = EAGAIN; return -1; }
    SSL_set_quiet_shutdown(cl->ssl, 1);
    errno = EIO;
    return -1;
}

#define WS_READ_CHUNK 4096 /* bytes asked of the transport per ws read; ws.h's WS_MAX_PAYLOAD stays below it */
#define SBUF_SHRINK_ABOVE 8192 /* a drained send queue larger than this goes back to SBUF_KEEP bytes */
#define SBUF_KEEP     4096

/* --- WebSocket transport ---------------------------------------------------
 * A ws client's bytes on the wire are HTTP + frames, but everything above
 * io_read/write_client still sees plain IRC lines: ws_read() turns frames into
 * "line\n" bytes, and write_client() turns queued lines into frames. */

static int ws_out_append(client_t *cl, const unsigned char *data, size_t len) {
    if (cl->ws_out_len + len > SENDQ_MAX) { /* a reader that never drains: same policy as sbuf */
        client_mark_quit(cl);
        cl->soft_quit = 1;
        snprintf(cl->quit_reason, sizeof cl->quit_reason, "SendQ exceeded");
        return -1;
    }
    if (cl->ws_out_len + len > cl->ws_out_cap) {
        size_t cap = cl->ws_out_cap ? cl->ws_out_cap : 1024;
        while (cap < cl->ws_out_len + len) cap *= 2;
        unsigned char *nb = realloc(cl->ws_out, cap);
        if (!nb) { client_mark_quit(cl); return -1; }
        cl->ws_out = nb;
        cl->ws_out_cap = cap;
    }
    memcpy(cl->ws_out + cl->ws_out_len, data, len);
    if (cl->ws_out_len == 0) client_mark_dirty(cl);
    cl->ws_out_len += len;
    return 0;
}

static void ws_send_frame(client_t *cl, int opcode, const unsigned char *payload, size_t len) {
    unsigned char hdr[10]; /* header and payload go straight into ws_out: no per-frame scratch allocation */
    size_t h = ws_frame_header(hdr, opcode, len);
    if (ws_out_append(cl, hdr, h) == 0 && len) ws_out_append(cl, payload, len);
}

static int ws_origin_ok(const server_t *srv, const char *origin) {
    if (srv->cfg.websocket.n_allowed_origins == 0) return 1;
    for (int i = 0; i < srv->cfg.websocket.n_allowed_origins; i++)
        if (irc_glob_match(srv->cfg.websocket.allowed_origins[i], origin)) return 1;
    return 0;
}

static void ws_reject(client_t *cl, const char *status) {
    char r[128];
    int n = snprintf(r, sizeof r, "HTTP/1.1 %s\r\nConnection: close\r\nContent-Length: 0\r\n\r\n", status);
    ws_out_append(cl, (const unsigned char *)r, (size_t)n);
    client_mark_quit(cl);
    snprintf(cl->quit_reason, sizeof cl->quit_reason, "WebSocket handshake refused");
}

/* Same contract as io_read: bytes of IRC text, 0 = closed, -1 + EAGAIN = nothing yet. */
static ssize_t ws_read(client_t *cl, void *buf, size_t len) {
    /* Read straight into the tail of ws_in; capacity doubles from 4 KiB, so a stream of small reads doesn't realloc each time. */
    if (cl->ws_in_len + WS_READ_CHUNK > cl->ws_in_cap) {
        size_t cap = cl->ws_in_cap ? cl->ws_in_cap : WS_READ_CHUNK;
        while (cap < cl->ws_in_len + WS_READ_CHUNK) cap *= 2;
        unsigned char *nb = realloc(cl->ws_in, cap);
        if (!nb) { errno = ENOMEM; return -1; }
        cl->ws_in = nb;
        cl->ws_in_cap = cap;
    }
    ssize_t n = io_read(cl, cl->ws_in + cl->ws_in_len, WS_READ_CHUNK);
    if (n == 0) return 0;
    if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) return -1;
    if (n > 0) {
        if (cl->ws_in_len + (size_t)n > 2 * WS_MAX_PAYLOAD) { errno = EIO; return -1; }
        cl->ws_in_len += (size_t)n;
    }
    server_t *srv = cl->srv;

    if (cl->ws == 1) { /* waiting for the HTTP upgrade request */
        unsigned char *end = NULL;
        for (size_t i = 0; i + 3 < cl->ws_in_len; i++)
            if (memcmp(cl->ws_in + i, "\r\n\r\n", 4) == 0) { end = cl->ws_in + i; break; }
        if (!end) {
            if (cl->ws_in_len > 8192) ws_reject(cl, "431 Request Header Fields Too Large");
            errno = EAGAIN;
            return -1;
        }
        size_t head = (size_t)(end - cl->ws_in);
        char *req = malloc(head + 1);
        if (!req) { errno = ENOMEM; return -1; }
        memcpy(req, cl->ws_in, head);
        req[head] = '\0';
        size_t used = head + 4;
        memmove(cl->ws_in, cl->ws_in + used, cl->ws_in_len - used);
        cl->ws_in_len -= used;
        ws_request_t wr;
        char resp[256];
        if (ws_parse_request(req, &wr) != 0) ws_reject(cl, "400 Bad Request");
        else if (!ws_origin_ok(srv, wr.origin)) ws_reject(cl, "403 Forbidden");
        else if (ws_build_response(wr.key, wr.proto, resp, sizeof resp) < 0) ws_reject(cl, "500 Internal Server Error");
        else {
            ws_out_append(cl, (const unsigned char *)resp, strlen(resp));
            cl->ws = 2;
            cl->ws_bin = wr.proto == WS_PROTO_BINARY;
            if (cl->refuse[0]) refuse_now(cl); /* in a frame, which the browser can read */
            /* Behind a trusted reverse proxy the socket peer is the proxy: believe its forwarded client address,
             * and that the browser reached it over TLS (+z, so +z channels and +Z users accept it). */
            for (int i = 0; i < srv->cfg.websocket.n_trusted_proxies; i++) {
                if (irc_ip_mask_match(srv->cfg.websocket.trusted_proxies[i], cl->ip)) {
                    if (wr.https) cl->umodes |= UMODE_Z;
                    char real[64];
                    if (wr.forwarded[0] && ws_forwarded_client(wr.forwarded, srv->cfg.websocket.trusted_proxies, srv->cfg.websocket.n_trusted_proxies, real, sizeof real) == 0)
                        client_apply_real_address(srv, cl, real, NULL);
                    break;
                }
            }
        }
        free(req);
        if (cl->quitting) { errno = EAGAIN; return -1; }
    }

    size_t out = 0;
    unsigned char *dst = buf;
    while (cl->ws == 2 && cl->ws_in_len > 0 && !cl->quitting) {
        int opcode, fin;
        unsigned char *payload;
        size_t plen, consumed;
        int r = ws_decode_frame(cl->ws_in, cl->ws_in_len, &opcode, &fin, &payload, &plen, &consumed);
        if (r < 0) { errno = EIO; return -1; }
        if (r == 0) break;
        if (opcode == 8) { /* close */
            ws_send_frame(cl, 8, payload, plen >= 2 ? 2 : 0);
            client_mark_quit(cl);
            cl->soft_quit = 1;
        snprintf(cl->quit_reason, sizeof cl->quit_reason, "WebSocket closed");
            break;
        }
        if (opcode == 9) ws_send_frame(cl, 10, payload, plen); /* ping -> pong */
        else if (opcode == 0 || opcode == 1 || opcode == 2) {
            if (out + plen + 1 > len) { /* not enough room: leave this frame for the next call -- masked again, since the
                                          * decode unmasked it in place and the next call will unmask it once more */
                for (size_t i = 0; i < plen; i++) payload[i] ^= payload[(ptrdiff_t)(i & 3) - 4];
                break;
            }
            memcpy(dst + out, payload, plen);
            out += plen;
            if (fin && (out == 0 || dst[out - 1] != '\n')) dst[out++] = '\n'; /* one IRC line per message, CRLF optional */
        }
        memmove(cl->ws_in, cl->ws_in + consumed, cl->ws_in_len - consumed);
        cl->ws_in_len -= consumed;
    }
    cl->ws_in = client_buf_shrink(cl->ws_in, cl->ws_in_len, &cl->ws_in_cap, WS_READ_CHUNK, 0); /* idle: hold no input buffer */
    if (out > 0) return (ssize_t)out;
    errno = EAGAIN;
    return -1;
}

/* Moves the complete lines queued in sbuf into ws_out as text frames (binary ones for binary.ircv3.net). */
static void ws_encode_pending(client_t *cl) {
    size_t pos = cl->sbuf_off;
    while (pos < cl->sbuf_len) {
        char *nl = memchr(cl->sbuf + pos, '\n', cl->sbuf_len - pos);
        if (!nl) break;
        size_t end = (size_t)(nl - cl->sbuf);
        size_t l = end - pos;
        if (l > 0 && cl->sbuf[end - 1] == '\r') l--;
        if (!cl->ws_bin) irc_utf8_scrub(cl->sbuf + pos, l); /* [messages] utf8_only = false, another server... */
        ws_send_frame(cl, cl->ws_bin ? 2 : 1, (const unsigned char *)cl->sbuf + pos, l);
        pos = end + 1;
    }
    cl->sbuf_off = pos;
    if (cl->sbuf_off == cl->sbuf_len) {
        cl->sbuf_off = cl->sbuf_len = 0;
        cl->sbuf = client_buf_shrink(cl->sbuf, 0, &cl->sbuf_cap, SBUF_SHRINK_ABOVE, SBUF_KEEP);
    }
}

/* --- accept ----------------------------------------------------------------- */

/* Per-IP connect-rate tracking: max_connections_per_ip only bounds
 * *concurrent* sockets, so a scanner that connects and resets in
 * milliseconds (TLS probes, port scanners) never trips it. Fixed slot
 * table, same eviction tradeoff as chanserv.c's fail_slot password-fail
 * table -- a full table evicts by hash instead of tracking every possible
 * IP forever. */
#define CONNECT_FLOOD_SLOTS 256
typedef struct { char ip[64]; time_t window_start; int count; } connect_track_t;
static connect_track_t g_connect_tracks[CONNECT_FLOOD_SLOTS];

/* Returns 1 once `ip` exceeds security.connect_flood_max connects within
 * security.connect_flood_window seconds. */
static int connect_flood_hit_n(int max, double window, const char *ip);

int net_connect_flood_hit(const cfg_security_t *sec, const char *ip) {
    return connect_flood_hit_n(sec->connect_flood_max, sec->connect_flood_window, ip);
}

static int connect_flood_hit_n(int max, double window, const char *ip) {
    if (max <= 0) return 0;
    time_t now = time(NULL);
    int slot = -1;
    for (int i = 0; i < CONNECT_FLOOD_SLOTS; i++) {
        if (strcmp(g_connect_tracks[i].ip, ip) == 0) { slot = i; break; }
    }
    if (slot < 0) {
        /* No existing slot for this IP: reuse the oldest/expired one instead
         * of `now % CONNECT_FLOOD_SLOTS` -- that hashed every IP seen in the
         * same second onto the same slot, so two+ IPs alternating connects
         * (or a botnet) each got counted as a fresh "count=1" every time and
         * never tripped the limit. */
        time_t oldest = now + 1;
        int oldest_i = 0;
        for (int i = 0; i < CONNECT_FLOOD_SLOTS; i++) {
            if (!g_connect_tracks[i].ip[0]) { oldest_i = i; oldest = 0; break; }
            if (g_connect_tracks[i].window_start < oldest) { oldest = g_connect_tracks[i].window_start; oldest_i = i; }
        }
        slot = oldest_i;
    }
    connect_track_t *t = &g_connect_tracks[slot];
    if (strcmp(t->ip, ip) != 0 || now < t->window_start || now - t->window_start > window) {
        snprintf(t->ip, sizeof t->ip, "%s", ip);
        t->window_start = now;
        t->count = 1;
        return 0;
    }
    t->count++;
    return t->count > max;
}

void net_connect_flood_reset(const char *key) {
    for (int i = 0; i < CONNECT_FLOOD_SLOTS; i++)
        if (strcasecmp(g_connect_tracks[i].ip, key) == 0) memset(&g_connect_tracks[i], 0, sizeof g_connect_tracks[i]);
}

/* errno from the last accept() that failed -- accept_clients needs to tell
 * "backlog drained" (EAGAIN) apart from "out of descriptors" (EMFILE), and
 * the work accept_common does after a successful accept would clobber it. */
static int g_accept_errno;

/* Sets cl->host to the configured cloak. `basis` keys the token (the client's
 * IP at accept time, or its resolved real hostname once rDNS lands) via
 * srv->cloak_secret, so the same real host/IP always gets the same cloak
 * (stable across reconnects and, with a shared host_masking_secret, across
 * linked servers) without being guessable from the outside.
 *
 * `resolved_host` is NULL until rDNS actually resolves something -- until
 * then (or if it never does) {suffix} falls back to "users.<network>",
 * revealing nothing about the real host. Once a real hostname is known and
 * host_masking_keep_labels > 0, {suffix} becomes that hostname's trailing
 * labels instead (e.g. "orange.es"), matching the opt-in "partial cloak"
 * documented in config/sekurircd.template.toml. */
static void cloak_for(server_t *srv, const client_t *cl, const char *basis, const char *resolved_host, char *out, size_t outsz) {
    char network[CFG_STR];
    irc_casefold(network, sizeof network, srv->cfg.server.network);
    for (char *p = network; *p; p++) if (*p == ' ') *p = '-';

    char suffix[CFG_STR] = "";
    if (resolved_host && srv->cfg.security.host_masking_keep_labels > 0)
        irc_host_tail(resolved_host, srv->cfg.security.host_masking_keep_labels, suffix, sizeof suffix);
    int from_host = suffix[0] != 0;
    if (!from_host) snprintf(suffix, sizeof suffix, "users.%s", network); /* also a one-label host's "" */

    /* An IPv6 address is cloaked by its /64 (ipv6_limit_prefix): the same subscriber keeps one cloak however the
     * address rotates inside it, so a channel ban on the cloak sticks. IPv4 addresses and hostnames are unchanged. */
    char key[64];
    server_ip_key(srv, basis, key, sizeof key);
    char token[200];
    crypto_hmac_hex(srv->cloak_secret, key, token, 80, srv->cfg.security.host_masking_token_bytes);
    /* host_masking_ip_ranges: with no real-host suffix, the IP's /24 and /16 (IPv6: /48, /32) follow as their own
     * shorter tokens, as UnrealIRCd does, so *!*@*.<r24>.<r16>.users.net bans a range without showing it */
    char r1[64], r2[64], h1[24], h2[24];
    if (srv->cfg.security.host_masking_ip_ranges && !from_host && cl->ip[0] &&
        irc_ip_prefix_key(cl->ip, 24, 48, r1, sizeof r1) == 0 && irc_ip_prefix_key(cl->ip, 16, 32, r2, sizeof r2) == 0) {
        server_ip_key(srv, cl->ip, key, sizeof key);
        crypto_hmac_hex(srv->cloak_secret, key, token, 80, srv->cfg.security.host_masking_token_bytes);
        crypto_hmac_hex(srv->cloak_secret, r1, h1, sizeof h1, 4); /* ponytail: 8 hex each: a range, not a person */
        crypto_hmac_hex(srv->cloak_secret, r2, h2, sizeof h2, 4);
        size_t l = strlen(token);
        snprintf(token + l, sizeof token - l, ".%s.%s", h1, h2);
    }

    if (config_format_cloak(srv->cfg.security.host_masking_format, token, network, suffix, out, outsz) != 0)
        snprintf(out, outsz, "%s.users.%s", token, network); /* template overflowed -- never leave a half-written/real host */
}

static void apply_masked_host(server_t *srv, client_t *cl, const char *basis, const char *resolved_host) {
    cloak_for(srv, cl, basis, resolved_host, cl->host, sizeof cl->host);
    snprintf(cl->cloak, sizeof cl->cloak, "%s", cl->host);
}

void net_set_cloak(server_t *srv, client_t *cl) {
    if (!srv->cfg.security.host_masking) return;
    int resolved = strcmp(cl->realhost, cl->ip) != 0;
    cloak_for(srv, cl, resolved ? cl->realhost : cl->ip, resolved ? cl->realhost : NULL, cl->cloak, sizeof cl->cloak);
}

int net_assign_class(server_t *srv, client_t *cl) {
    net_release_class(srv, cl);
    for (int i = 0; i < srv->n_class_tab; i++) {
        const cfg_class_t *cc = srv->class_tab[i];
        int hit = 0;
        for (int j = 0; j < cc->n_hosts && !hit; j++) hit = irc_ip_mask_match(cc->hosts[j], cl->ip);
        if (!hit) continue;
        if (cc->max_clients > 0 && srv->class_count[i] >= cc->max_clients) return -1;
        srv->class_count[i]++;
        cl->class_idx = i;
        cl->sendq_max = (size_t)cc->sendq_max;
        return 0;
    }
    cl->sendq_max = 0;
    return 0;
}

void net_release_class(server_t *srv, client_t *cl) {
    if (cl->class_idx >= 0 && cl->class_idx < SRV_MAX_CLASSES && srv->class_count[cl->class_idx] > 0)
        srv->class_count[cl->class_idx]--;
    cl->class_idx = -1;
    cl->sendq_max = 0;
}

void net_reclass_all(server_t *srv) {
    classes_rebuild(srv); /* the table's indexes are what clients carry: rebuilt, then every connection is placed again */
    memset(srv->class_count, 0, sizeof srv->class_count);
    for (client_t *c = srv->all_clients; c; c = c->all_next) {
        c->class_idx = -1;
        if (c->fd >= 0) net_assign_class(srv, c); /* a class that is now over its cap just stops admitting new ones */
    }
}

void net_reset_host(server_t *srv, client_t *cl) {
    if (!(cl->umodes & UMODE_X)) { /* -x (or host_masking off and never +x): the real host */ snprintf(cl->host, sizeof cl->host, "%s", cl->realhost); return; }
    int resolved = strcmp(cl->realhost, cl->ip) != 0;
    apply_masked_host(srv, cl, resolved ? cl->realhost : cl->ip, resolved ? cl->realhost : NULL);
}

/* A refusal goes out in what the listener speaks: an IRC line can't be read on a TLS port (the client wants a
 * handshake: it sees "wrong version number") or by a browser still waiting for its WebSocket upgrade. */
static void refuse_raw(int fd, int mode, const char *line) {
    char msg[400];
    if (mode == 0) snprintf(msg, sizeof msg, "%s\r\n", line);
    else if (mode == 2) snprintf(msg, sizeof msg, "HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
    else return; /* TLS: nothing; the reason needs a handshake first */
    if (write(fd, msg, strlen(msg)) < 0) { /* best effort; peer may already be gone */ }
}

/* The refusal accept_common held back (cl->refuse), now that the client can read it, as UnrealIRCd does it. */
static void refuse_now(client_t *cl) {
    client_send(cl, cl->refuse);
    client_mark_quit(cl);
    const char *why = strncmp(cl->refuse, "ERROR :", 7) == 0 ? cl->refuse + 7 : cl->refuse;
    snprintf(cl->quit_reason, sizeof cl->quit_reason, "%s", why);
}

/* One more connect from `key`: 1 when that is too many. */
static int connect_flooding(server_t *srv, const char *key) {
    int max = srv->cfg.security.connect_flood_max;
    double win = srv->cfg.security.connect_flood_window;
    if (server_defcon(srv) <= 4) { /* DEFCON 4: half the allowed connect rate, and a rate where there was none */
        if (win <= 0 || max <= 0) win = 10.0;
        max = max > 0 ? (max > 1 ? max / 2 : 1) : 3;
    }
    return connect_flood_hit_n(max, win, key);
}

static void connect_flood_ban(server_t *srv, const char *key) {
    const char *d = srv->cfg.security.connect_flood_kline_duration;
    long dur = d[0] ? irc_parse_duration(d) : 0;
    if (dur < 0) dur = 0;
    server_kline_add(srv, key, "Connecting too fast (connect flood protection)",
                      "connect-flood", "Z", dur); /* pure-IP pre-registration ban; itself calls server_notify_opers */
}

/* Simultaneous connections cl's address may hold; 0 = unlimited. */
static int ip_cap(server_t *srv, const client_t *cl) {
    int cap = srv->cfg.security.max_connections_per_ip;
    if (cl->class_idx >= 0 && srv->class_tab[cl->class_idx]->max_per_ip > 0) cap = srv->class_tab[cl->class_idx]->max_per_ip;
    if (server_defcon(srv) <= 4 && (cap <= 0 || cap > 2)) cap = 2; /* DEFCON 4: two connections per address */
    return cap;
}

/* Looks cl->ip up in the blacklists. Nothing more is read from cl, and it can't register, until the verdict. */
static void dnsbl_start(server_t *srv, client_t *cl) {
    const cfg_protection_t *prot = &srv->cfg.protection;
    if (!prot->bl_enabled || prot->n_blacklists <= 0) return;
    job_t j; memset(&j, 0, sizeof j);
    j.type = JOB_DNSBL;
    j.conn_id = cl->conn_id;
    snprintf(j.ip, sizeof j.ip, "%s", cl->ip);
    j.timeout = prot->bl_timeout;
    j.n_zones = prot->n_blacklists < WORKER_MAX_ZONES ? prot->n_blacklists : WORKER_MAX_ZONES;
    j.zones = malloc((size_t)j.n_zones * sizeof *j.zones);
    if (!j.zones) return;
    for (int i = 0; i < j.n_zones; i++) snprintf(j.zones[i], sizeof j.zones[0], "%s", prot->blacklists[i].zone);
    /* Queue full: proceed without the verdict rather than leaving POLLIN
     * withheld until the 30-second rescue tick. */
    cl->dnsbl_pending = worker_submit(&j) == 0;
}

/* What accept_common checks by address, for the one a trusted gateway just gave us (cl->ip). The connect and the slot
 * charged to the gateway at accept move to the user. Returns -1 when the connection is refused (and marked to quit). */
int net_recheck_address(server_t *srv, client_t *cl) {
    for (int i = 0; i < CONNECT_FLOOD_SLOTS; i++)
        if (strcmp(g_connect_tracks[i].ip, cl->count_key) == 0 && g_connect_tracks[i].count > 0) g_connect_tracks[i].count--;
    server_ip_recount(srv, cl);
    if (server_eline_ip(srv, cl->ip)) return 0;
    const char *why = NULL;
    int cap = ip_cap(srv, cl);
    if (connect_flooding(srv, cl->count_key)) {
        connect_flood_ban(srv, cl->count_key);
        why = "reconnecting too fast";
    } else if (cap > 0 && server_ip_count(srv, cl->ip) > cap) { /* the count includes cl itself by now */
        char snote[200];
        snprintf(snote, sizeof snote, "Rejected connection from %s: Too many connections from your host", cl->ip);
        server_notify_opers(srv, snote);
        why = "Too many connections from your host";
    }
    if (why) {
        srv->refused_connections++;
        snprintf(cl->quit_reason, sizeof cl->quit_reason, "%s", why);
        client_mark_quit(cl);
        return -1;
    }
    if (protection_exempt(&srv->cfg.protection, cl->ip)) return 0;
    cl->signon_time = time(NULL); /* tick()'s 30 s lookup rescue counts from here: a late WEBIRC can't skip the verdict */
    dnsbl_start(srv, cl);
    protection_scan_start(srv, cl->ip);
    return 0;
}

#define REFUSE_HOLD_MAX 64 /* refused connections past max_connections that may wait for their handshake */

/* mode: as accept_clients. Refusals a real user meets (server or class full, too many from the host, a K-line,
 * DEFCON 1) are told after the TLS handshake / WebSocket upgrade (cl->refuse); a connect flood is shut at once,
 * a handshake per attempt being the cost the throttle saves. */
static client_t *accept_common(server_t *srv, int listen_fd, int mode) {
    struct sockaddr_storage peer;
    socklen_t plen = sizeof peer;
    int fd = accept(listen_fd, (struct sockaddr *)&peer, &plen);
    if (fd < 0) { g_accept_errno = errno; return NULL; }
    g_accept_errno = 0;
    srv->total_connections++;

    char ipbuf[64];
    int peer_port = 0;
    if (irc_sockaddr_ip((struct sockaddr *)&peer, ipbuf, sizeof ipbuf, &peer_port) != 0) { close(fd); return NULL; }

    char refuse[350] = "";
    if (srv->cfg.security.max_connections > 0 && srv->n_clients >= srv->cfg.security.max_connections) {
        snprintf(refuse, sizeof refuse, "ERROR :Too many connections");
        srv->refused_connections++;
        char snote[200];
        snprintf(snote, sizeof snote, "Rejected connection from %s: Server is full", ipbuf);
        server_notify_opers(srv, snote);
    }
    net_set_nonblocking(fd);

    /* Accept time: no USER/ident/rDNS yet, so only the IP and the raw host
     * are known. A hostname K-line is re-checked once registration
     * completes -- see cmd_send_welcome_if_ready. */
    const char *kline_reason = refuse[0] ? NULL : server_kline_match(srv, ipbuf, NULL, ipbuf, 0, NULL);
    if (kline_reason) {
        snprintf(refuse, sizeof refuse, "ERROR :Closing Link: %s (%s)", ipbuf, kline_reason);
        srv->refused_connections++;
        log_warn("net", "refused %s: %s", ipbuf, kline_reason);
        char snote[400];
        snprintf(snote, sizeof snote, "Rejected connection from %s: %s", ipbuf, kline_reason);
        server_notify_opers(srv, snote);
    }

    /* A scan probe relays back to our own listener from the address being
     * scanned; that connection is ours, not a flood, and needs no second
     * DNSBL lookup or scan. */
    int scan_related = protection_ip_related(srv, ipbuf);
    int elined = server_eline_ip(srv, ipbuf); /* an ELINE on this address: no flood throttle, per-IP cap, DNSBL or scan (server_kline_match skips its lines) */
    int defcon = server_defcon(srv);
    if (!refuse[0] && defcon <= 1 && !elined) { /* DEFCON 1: lockdown */
        snprintf(refuse, sizeof refuse, "ERROR :Closing Link: this server is not taking new connections right now (DEFCON 1)");
        srv->refused_connections++;
    }

    char limit_key[64]; /* an IPv6 client counts as its whole /64 (ipv6_limit_prefix): rotating addresses in it doesn't help */
    server_ip_key(srv, ipbuf, limit_key, sizeof limit_key);
    if (!refuse[0] && !scan_related && !elined && connect_flooding(srv, limit_key)) {
        connect_flood_ban(srv, limit_key);
        refuse_raw(fd, mode, "ERROR :Closing Link: reconnecting too fast");
        close(fd);
        srv->refused_connections++;
        return NULL;
    }
    /* Full, K-lined or DEFCON 1 (the check above skipped them): the same rate, so an address that keeps coming back
     * gets no socket held open for its handshake -- just the cheap close it always had. Nor does anyone once a full
     * server holds REFUSE_HOLD_MAX of them, or many addresses together could use up its file descriptors. */
    int max = srv->cfg.security.max_connections;
    if (refuse[0] && ((max > 0 && srv->n_clients >= max + REFUSE_HOLD_MAX) ||
                      (!scan_related && !elined && connect_flooding(srv, limit_key)))) {
        refuse_raw(fd, mode, refuse);
        close(fd);
        return NULL; /* counted in refused_connections when refuse was set */
    }

    client_t *cl = client_new(fd, srv);
    if (!cl) { close(fd); return NULL; }
    snprintf(cl->ip, sizeof cl->ip, "%s", ipbuf);
    cl->port = peer_port;
    snprintf(cl->realhost, sizeof cl->realhost, "%s", ipbuf);

    cl->class_idx = -1;
    if (!refuse[0] && net_assign_class(srv, cl) != 0) {
        snprintf(refuse, sizeof refuse, "ERROR :Too many connections in your class");
        srv->refused_connections++;
        char snote[200];
        snprintf(snote, sizeof snote, "Rejected connection from %s: its connection class is full", ipbuf);
        server_notify_opers(srv, snote);
    }
    int per_ip_cap = ip_cap(srv, cl);
    if (!refuse[0] && !scan_related && !elined && per_ip_cap > 0) {
        /* O(1): server_add_connection/unlink_connection keep this exact.
         * Walking all_clients here cost O(connections) on every accept(),
         * times ACCEPT_BURST per poll wakeup, exactly when under a flood. */
        int count = server_ip_count(srv, cl->ip);
        if (count >= per_ip_cap) {
            snprintf(refuse, sizeof refuse, "ERROR :Too many connections from your host");
            srv->refused_connections++;
            char snote[200];
            snprintf(snote, sizeof snote, "Rejected connection from %s: Too many connections from your host", ipbuf);
            server_notify_opers(srv, snote);
        }
    }
    if (refuse[0]) { /* kept only to say why: no lookups, scan or banner; tick() closes it 10 s on if its handshake stalls */
        snprintf(cl->host, sizeof cl->host, "%s", ipbuf);
        snprintf(cl->refuse, sizeof cl->refuse, "%s", refuse);
        cl->conn_id = ++srv->next_conn_id;
        server_add_connection(srv, cl);
        return cl;
    }

    if (srv->cfg.security.host_masking) {
        cl->umodes |= UMODE_X; /* cloaked: the user can drop it with -x, as on UnrealIRCd */
        apply_masked_host(srv, cl, ipbuf, NULL); /* rDNS hasn't run yet -- IP-keyed token, network-only suffix */
    } else {
        snprintf(cl->host, sizeof cl->host, "%s", ipbuf);
    }

    for (int i = 0; i < srv->cfg.server.n_proxy_hosts; i++)
        if (irc_ip_mask_match(srv->cfg.server.proxy_hosts[i], ipbuf)) { cl->expect_proxy = 1; break; }

    cl->conn_id = ++srv->next_conn_id;
    crypto_random_hex(cl->your_id, sizeof cl->your_id, 8);

    const cfg_protection_t *prot = &srv->cfg.protection;
    int exempt = elined || protection_exempt(prot, ipbuf);
    if (!exempt && !scan_related) dnsbl_start(srv, cl);
    if (srv->cfg.security.rdns_enabled) {
        /* Runs under masking too now: cl->realhost must be the real resolved
         * name -- it's what K/G-lines, ChanServ and channel bans match
         * against, and what WHOIS's oper-only 378 line reveals to opers (see
         * cmd_user.c) -- and, if host_masking_keep_labels > 0, it's also the
         * source for the cloak's {suffix}. See drain_worker_results. */
        job_t j; memset(&j, 0, sizeof j);
        j.type = JOB_RDNS;
        j.conn_id = cl->conn_id;
        snprintf(j.ip, sizeof j.ip, "%s", ipbuf);
        j.timeout = srv->cfg.security.rdns_timeout;
        cl->rdns_pending = 1;
        if (worker_submit(&j) != 0) cl->rdns_pending = 0;
    }
    if (srv->cfg.security.ident_enabled) {
        struct sockaddr_storage local;
        socklen_t llen = sizeof local;
        int lport = 0;
        job_t j; memset(&j, 0, sizeof j);
        j.type = JOB_IDENT;
        j.conn_id = cl->conn_id;
        snprintf(j.ip, sizeof j.ip, "%s", ipbuf);
        j.remote_port = cl->port;
        if (getsockname(fd, (struct sockaddr *)&local, &llen) == 0) irc_sockaddr_ip((struct sockaddr *)&local, j.local_ip, sizeof j.local_ip, &lport);
        j.local_port = lport;
        j.timeout = srv->cfg.security.ident_timeout;
        cl->ident_pending = 1;
        if (worker_submit(&j) != 0) cl->ident_pending = 0;
    }

    server_add_connection(srv, cl);

    /* The standard first line every ircd sends. Besides being what clients
     * expect, it is the default string the proxy scanner watches for coming
     * back through a relay (protection.template.toml [scanner.target]). */
    char banner[300];
    const char *bp[] = {"AUTH"};
    irc_build(banner, sizeof banner, NULL, 0, srv->cfg.server.name, "NOTICE", bp, 1, "*** Looking up your hostname");
    client_send(cl, banner);

    if (!scan_related && !exempt) protection_scan_start(srv, ipbuf);
    return cl;
}

/* Drains the listener's backlog (bounded per tick so a connect flood can't
 * starve existing clients) instead of taking one connection per poll(). */
#define ACCEPT_BURST 64

/* mode: 0 plain IRC, 1 TLS, 2 WebSocket, 3 WebSocket over TLS (wss). */
static void accept_clients(server_t *srv, int listen_fd, int mode) {
    int tls = (mode == 1 || mode == 3);
    for (int i = 0; i < ACCEPT_BURST; i++) {
        long before = srv->total_connections;
        client_t *cl = accept_common(srv, listen_fd, mode);
        if (!cl) {
            if (srv->total_connections == before) {
                /* accept() itself failed. EAGAIN just means the backlog is
                 * drained. EMFILE/ENFILE means we're out of descriptors --
                 * and the listener stays readable, so simply returning would
                 * make poll() fire again immediately, forever, pegging a core
                 * until a client happened to disconnect. Stop polling the
                 * listeners for a moment instead. */
                if (g_accept_errno == EMFILE || g_accept_errno == ENFILE) {
                    log_error("net", "accept failed: %s -- pausing the listeners for 1s",
                              strerror(g_accept_errno));
                    srv->accept_paused_until = time(NULL) + 1;
                }
                return;
            }
            continue; /* refused (limit/K-line) -- keep draining */
        }
        if (mode >= 2) cl->ws = 1;
        if (!tls) {
            log_debug("net", "connection from %s:%d (fd=%d)", cl->ip, cl->port, cl->fd);
            if (cl->refuse[0] && !cl->ws) refuse_now(cl); /* a WebSocket hears it after its upgrade (ws_read) */
            continue;
        }
        cl->ssl = SSL_new(srv->tls_ctx);
        if (!cl->ssl || SSL_set_fd(cl->ssl, cl->fd) != 1) {
            client_mark_quit(cl);
            snprintf(cl->quit_reason, sizeof cl->quit_reason, "TLS setup failed");
            continue;
        }
        /* wss shares tls_ctx, which may ask for a client certificate ([tls] request_client_cert);
         * Chrome fails a WebSocket that is asked, so the WebSocket port asks only when told to. */
        if (cl->ws && !srv->cfg.websocket.request_client_cert) SSL_set_verify(cl->ssl, SSL_VERIFY_NONE, NULL);
        cl->tls_handshaking = 1;
        log_debug("net", "TLS connection from %s:%d (fd=%d)", cl->ip, cl->port, cl->fd);
        tls_try_handshake(cl); /* often completes (or fails) in the same event as accept() */
    }
}

static void write_client(client_t *cl);

/* ev udata: the owner's pointer with its kind in the low two bits (every owner is at least 4-byte aligned). */
enum { EVK_CLIENT = 0, EVK_LINK = 1, EVK_SCAN = 2, EVK_SLOT = 3 };
#define EV_TAG(p, k) ((void *)((uintptr_t)(p) | (uintptr_t)(k)))
#define EV_TAG_SLOT(i) ((void *)(((uintptr_t)(i) << 2) | EVK_SLOT))

/* What a client's fd should wait for now: no reading while a DNSBL verdict is pending (nothing it sends is
 * dispatched until then), and writability only while something is queued (or OpenSSL said WANT_WRITE mid-handshake). */
static void ev_update_client(client_t *cl) {
    if (cl->fd < 0) return;
    int want_w = cl->tls_handshaking ? cl->tls_want_write : (client_sendq_len(cl) > 0 || cl->ws_out_len > 0);
    ev_set(cl->fd, EV_TAG(cl, EVK_CLIENT), !cl->dnsbl_pending, want_w, &cl->ev_mask);
}

static void close_client(server_t *srv, client_t *cl) {
    /* Unregistered clients are almost always scanners/health-checks that
     * connect and reset before sending NICK/USER -- routine noise, not worth
     * a #server-debug notice. A client that made it to a nick is real, but
     * opers already see it as a "Client exiting" snote, so the "conn" tag
     * keeps it in the log file only (see debug_log_hook). */
    log_write(cl->nick[0] ? LOG_INFO : LOG_DEBUG, "conn", "disconnecting %s (%s): %s",
              cl->nick[0] ? cl->nick : "*", cl->ip, cl->quit_reason);
    int fd = cl->fd;
    int soft = cl->soft_quit; /* before the last write: its failure must not turn a KILL into a detach */
    /* Why, as other ircds tell it ("ERROR :Closing Link: host (Quit: bye)"), unless an ERROR already went (a refusal,
     * DEFCON, X-line, takeover). Not to a WebSocket still before its upgrade: it reads HTTP. */
    if (fd >= 0 && !cl->tls_handshaking && !cl->error_sent && cl->ws != 1) {
        char err[512];
        snprintf(err, sizeof err, "ERROR :Closing Link: %s (%s)", cl->host[0] ? cl->host : cl->ip,
                 cl->quit_reason[0] ? cl->quit_reason : "Client Quit");
        client_send_closing(cl, err);
    }
    if (fd >= 0 && !cl->tls_handshaking) write_client(cl); /* best effort: ERROR/flood notice etc. */
    if (soft && fd >= 0 && cl->always_on && cl->account[0] && cl->registered && !cl->is_service) {
        net_detach_client(srv, cl, cl->quit_reason, 0);
        return;
    }
    server_remove_client(srv, cl, cl->quit_reason[0] ? cl->quit_reason : "Client Quit");
    if (fd >= 0) close(fd);
}

/* --- always-on ------------------------------------------------------------------------------------------------- */

/* Drop cl's connection but keep the client on the network: same nick, uid, channels and modes, nothing sent to anyone
 * but an away status (unless `quiet`: a takeover that reattaches it right away). The caller has already forgotten the
 * fd in the event loop and flushed what it could. Opers lose oper: it was a password, not the account, that gave it. */
void net_detach_client(server_t *srv, client_t *cl, const char *why, int quiet) {
    log_info("conn", "detaching %s (%s): %s", cl->nick, cl->ip, why);
    if (cl->conn_id) worker_cancel(cl->conn_id);
    server_unlink_connection(srv, cl); /* needs fd >= 0 */
    net_release_class(srv, cl);
    tls_close(cl->ssl);
    cl->ssl = NULL;
    if (cl->fd >= 0) close(cl->fd);
    cl->fd = -1;
    cl->tls_handshaking = cl->tls_want_write = 0;
    cl->ws = 0;
    free(cl->ws_in); free(cl->ws_out);
    cl->ws_in = cl->ws_out = NULL;
    cl->ws_in_len = cl->ws_in_cap = cl->ws_out_len = cl->ws_out_cap = 0;
    cl->rbuf_len = 0;
    cl->sbuf_off = cl->sbuf_len = 0;
    /* a ghost can live for days: don't let it pin a big send/receive buffer from its last moments online */
    cl->sbuf = client_buf_shrink(cl->sbuf, 0, &cl->sbuf_cap, SBUF_KEEP, SBUF_KEEP);
    cl->rbuf = client_buf_shrink(cl->rbuf, 0, &cl->rbuf_cap, RBUF_START, RBUF_START);
    cl->label_capture = cl->label_defer = 0;
    cl->label_len = cl->label_lines = 0;
    free(cl->label_buf); cl->label_buf = NULL; cl->label_cap = 0;
    cl->label_pending[0] = '\0';
    free(cl->ml); cl->ml = NULL;
    cl->conn_id = 0;
    cl->quitting = cl->soft_quit = 0;
    cl->error_sent = 0; /* the next connection it gets is told why it closes too */
    cl->dead_q = 0; /* already off the dead list (net_run pops before close_client) */
    cl->quit_reason[0] = '\0';
    cl->ping_sent = 0;
    /* MONITOR/WATCH notify a connection; nobody is there to notify */
    server_watch_index_drop(srv, cl);
    if (cl->is_watcher) { srv->n_watchers--; cl->is_watcher = 0; }
    free(cl->monitor); free(cl->watch);
    cl->monitor = cl->watch = NULL;
    cl->n_monitor = cl->n_watch = 0;
    cl->detached_at = time(NULL);
    srv->n_ghosts++;
    unsigned before = cl->umodes;
    if (cl->umodes & UMODE_O) {
        cl->umodes &= ~(UMODE_O | UMODE_OPERONLY);
        cl->oper_name[0] = '\0';
        cl->oper_privs = 0;
        cl->oper_svc = 0;
        cl->oper_svc_privs = 0;
    }
    if (cl->umodes != before) netsync_user_modes(srv, cl);
    if (quiet) return;
    netsync_user_detach(srv, cl); /* other servers may now resume it too */
    if (!cl->is_away) {
        cl->is_away = cl->auto_away = 1;
        snprintf(cl->away, sizeof cl->away, "Detached (always-on)");
        cmd_away_changed(srv, cl);
    }
    char snote[400];
    snprintf(snote, sizeof snote, "Client detached (always-on): %s (%s@%s) [%s] [%s]", cl->nick, cl->user, cl->realhost, why, cl->ip);
    server_notify_opers(srv, snote);
}

/* The account's other session on this server that `cl` should take over: a detached one, or (if cl itself is
 * always-on) a live one. ponytail: walks every user once per always-on login; an account index if that ever shows up. */
static client_t *takeover_target(server_t *srv, client_t *cl) {
    client_t *u, *tmp;
    HASH_ITER(hh, srv->users, u, tmp)
        if (u != cl && !u->remote && !u->is_service && u->registered && !u->quitting && u->account[0] &&
            !strcasecmp(u->account, cl->account) && (u->detached_at || (cl->always_on && u->always_on)))
            return u;
    return NULL;
}

/* --- resuming a session detached on another server ---
 * Its server is asked to drop the ghost (it quits there with "Session resumed on <us>"); meanwhile cl's registration
 * waits. Once the ghost is gone cl registers normally under its nick, and net_resume_rejoin puts it back in the
 * ghost's channels with the same ranks. Unlike a local takeover the channels see a QUIT and a JOIN: the uid can't
 * move between servers. Gives up after RESUME_WAIT seconds (that server unreachable) and just registers. */
#define RESUME_WAIT 10

static client_t *remote_ghost(server_t *srv, const client_t *cl) {
    client_t *u, *tmp;
    HASH_ITER(hh, srv->users, u, tmp)
        if (u->remote && u->remote_detached && u->account[0] && !strcasecmp(u->account, cl->account)) return u;
    return NULL;
}

static int resume_remote_start(server_t *srv, client_t *cl) {
    client_t *r = remote_ghost(srv, cl);
    if (!r) return 0;
    int n = 0;
    for (chan_node_t *c = r->channels; c; c = c->next) n++;
    free(cl->resume_chans);
    cl->resume_chans = n ? calloc((size_t)n, sizeof *cl->resume_chans) : NULL;
    cl->n_resume_chans = 0;
    for (chan_node_t *c = r->channels; c && cl->resume_chans; c = c->next) {
        member_t *m = channel_find_member(c->chan, r);
        snprintf(cl->resume_chans[cl->n_resume_chans].name, sizeof cl->resume_chans[0].name, "%s", c->chan->name);
        cl->resume_chans[cl->n_resume_chans++].rank = m ? m->rank : 0;
    }
    snprintf(cl->resume_uid, sizeof cl->resume_uid, "%s", r->uid);
    snprintf(cl->resume_nick, sizeof cl->resume_nick, "%s", r->nick);
    cl->resume_until = time(NULL) + RESUME_WAIT;
    log_info("conn", "%s (%s) resuming %s's always-on session from %s", cl->nick, cl->ip, r->nick,
             r->nserver ? r->nserver->name : "?");
    netsync_resume_kill(srv, r);
    return 1;
}

static int resume_remote_wait(server_t *srv, client_t *cl) {
    int gone = !netsync_find_uid(srv, cl->resume_uid);
    if (!gone && time(NULL) < cl->resume_until) return 1; /* tick() asks again every second */
    cl->resume_uid[0] = '\0';
    if (!gone) { /* never answered: a normal login, no channels */
        log_warn("conn", "%s: the always-on session to resume never went away -- registering without it", cl->ip);
        free(cl->resume_chans); cl->resume_chans = NULL; cl->n_resume_chans = 0;
        return 0;
    }
    client_t *holder = server_find_user(srv, cl->resume_nick);
    if (!holder || holder == cl) { /* the ghost's nick, unless someone grabbed it in the meantime */
        client_t *mine;
        HASH_FIND_STR(srv->users, cl->casefold_nick, mine); /* out from under its pre-registration nick first */
        if (mine == cl) HASH_DEL(srv->users, cl);
        snprintf(cl->nick, sizeof cl->nick, "%s", cl->resume_nick);
        irc_casefold(cl->casefold_nick, sizeof cl->casefold_nick, cl->nick);
        server_add_user(srv, cl);
    }
    return 0; /* registration goes on; cmd_send_welcome_if_ready calls net_resume_rejoin at its end */
}

void net_resume_rejoin(server_t *srv, client_t *cl) {
    if (!cl->resume_chans) return;
    static const int bits[5] = {RANK_OWNER, RANK_ADMIN, RANK_OP, RANK_HALFOP, RANK_VOICE};
    static const char ltr[5] = {'q', 'a', 'o', 'h', 'v'};
    int n = cl->n_resume_chans;
    for (int i = 0; i < n; i++) {
        const struct resume_chan *rc = &cl->resume_chans[i];
        cmd_force_join(srv, cl, rc->name);
        channel_t *chan = server_find_channel(srv, rc->name);
        member_t *m = chan ? channel_find_member(chan, cl) : NULL;
        if (!m) continue;
        char letters[6] = "+";
        const char *args[5];
        int k = 0;
        for (int b = 0; b < 5; b++)
            if ((rc->rank & bits[b]) && !(m->rank & bits[b])) { letters[1 + k] = ltr[b]; args[k++] = cl->nick; }
        if (!k) continue;
        letters[1 + k] = '\0';
        m->rank |= rc->rank;
        netsync_broadcast_rank_modes(chan, srv->cfg.server.name, '+', letters + 1, args, k);
        netsync_chan_mode(srv, chan, NULL, letters, args, k);
    }
    free(cl->resume_chans);
    cl->resume_chans = NULL;
    cl->n_resume_chans = 0;
    char msg[200];
    snprintf(msg, sizeof msg, "Resumed your always-on session (%d channel%s)", n, n == 1 ? "" : "s");
    notice_self(srv, cl, msg);
}

/* `cl` finished registering (SASL'd in) and the account has a session here to resume: cl becomes that client -- its
 * nick, uid, channels, modes and visible user@host -- and the old client_t goes away without a QUIT. Only cl's own
 * connection state (socket, TLS, caps, IP) stays. 1 if it happened (cl is then registered and welcomed). */
int net_takeover(server_t *srv, client_t *cl) {
    if (!cl->account[0]) return 0;
    if (cl->resume_uid[0]) return resume_remote_wait(srv, cl);
    client_t *g = takeover_target(srv, cl);
    if (!g) return resume_remote_start(srv, cl);
    if (g->fd >= 0) { /* live: its connection is closed, as if it had dropped */
        client_send(g, "ERROR :Closing Link: Session taken over by a new connection");
        if (!g->tls_handshaking) write_client(g);
        client_unmark_dirty(g);
        ev_forget(g->fd, &g->ev_mask);
        net_detach_client(srv, g, "Session taken over", 1);
    }
    unsigned old_modes = g->umodes;
    int was_away = g->is_away, was_detached = g->detached_at != 0;
    char old_fp[sizeof g->certfp];
    snprintf(old_fp, sizeof old_fp, "%s", g->certfp);

    client_t *found;
    if (cl->casefold_nick[0]) { HASH_FIND_STR(srv->users, cl->casefold_nick, found); if (found == cl) HASH_DEL(srv->users, cl); }
    HASH_DEL(srv->users, g);
    HASH_DELETE(hh_uid, srv->by_uid, g);
    snprintf(cl->nick, sizeof cl->nick, "%s", g->nick);
    snprintf(cl->casefold_nick, sizeof cl->casefold_nick, "%s", g->casefold_nick);
    /* An identd answered for this connection and none did for the old one: that's news, or the "~" would stay for as long
     * as the session does, whatever the user sets up. A confirmed ident (an oper's CHGIDENT too) stays. */
    int new_ident = cl->ident_confirmed && !g->ident_confirmed;
    char old_prefix[320];
    client_prefix(g, old_prefix, sizeof old_prefix);
    if (!new_ident) {
        snprintf(cl->user, sizeof cl->user, "%s", g->user);
        cl->ident_confirmed = g->ident_confirmed;
    }
    snprintf(cl->host, sizeof cl->host, "%s", g->host); /* what everyone already sees: no CHGHOST */
    snprintf(cl->realname, sizeof cl->realname, "%s", g->realname);
    snprintf(cl->uid, sizeof cl->uid, "%s", g->uid);
    cl->nserver = g->nserver;
    cl->nick_ts = g->nick_ts;
    cl->last_msg = g->last_msg; /* idle is the user's, not the connection's */
    cl->umodes = (g->umodes & ~UMODE_Z) | (cl->umodes & UMODE_Z); /* +Z follows this connection's TLS */
    cl->acct_created = g->acct_created;
    snprintf(cl->acct_created_for, sizeof cl->acct_created_for, "%s", g->acct_created_for);
    if (!g->auto_away && g->is_away) { cl->is_away = 1; snprintf(cl->away, sizeof cl->away, "%s", g->away); }
    /* per-nick preferences move; per-connection ones (MONITOR, caps) are cl's own */
    cl->silence = g->silence; cl->n_silence = g->n_silence; g->silence = NULL; g->n_silence = 0;
    cl->accept = g->accept; cl->n_accept = g->n_accept; g->accept = NULL; g->n_accept = 0;
    cl->avatar = g->avatar; cl->avatar_at = g->avatar_at; g->avatar = NULL;
    cl->channels = g->channels;
    g->channels = NULL;
    int nchan = 0;
    for (chan_node_t *n = cl->channels; n; n = n->next, nchan++) {
        member_t *m = channel_find_member(n->chan, g);
        if (!m) continue;
        HASH_DEL(n->chan->members, m);
        m->client = cl;
        m->cache_valid = 0;
        HASH_ADD_PTR(n->chan->members, client, m);
    }
    HASH_ADD(hh_uid, srv->by_uid, uid, strlen(cl->uid), cl);
    server_add_user(srv, cl);
    /* g is now an empty husk. Not freed here: this pass may still hold an event for the socket it just lost, so it
     * goes through the deferred teardown (quitting, nothing left to announce: no uid, nick or channels). */
    g->registered = 0;
    g->uid[0] = g->nick[0] = g->casefold_nick[0] = '\0';
    g->account[0] = '\0';
    client_mark_quit(g);

    cl->registered = 1;
    if (!cl->certfp[0]) client_cert_fingerprint(cl, cl->certfp, sizeof cl->certfp);
    /* The uid is the old session's, so the network and services still had the old connection's certificate (or none):
     * services saw "no certificate" after one was added, and could keep a certfp-bound [[opers]] grant for a connection
     * that never showed it. Say what this connection presents; services re-check the oper grant on it. */
    if (strcmp(old_fp, cl->certfp) != 0) {
        netsync_user_certfp(srv, cl);
        link_svc_user(srv, cl, SVC_EV_USER);
    }
    char snote[400];
    snprintf(snote, sizeof snote, "Client reattached (always-on): %s (%s@%s) [%s]", cl->nick, cl->user, cl->realhost, cl->ip);
    server_notify_opers(srv, snote);
    log_info("conn", "%s (%s) resumed its always-on session", cl->nick, cl->ip);
    server_send_welcome(srv, cl);
    if (new_ident) broadcast_chghost(srv, cl, old_prefix);
    if (cl->umodes != old_modes) netsync_user_modes(srv, cl);
    if (was_away != cl->is_away) cmd_away_changed(srv, cl);
    if (was_detached) netsync_user_detach(srv, cl);
    for (chan_node_t *n = cl->channels; n; n = n->next) cmd_replay_join(cl, n->chan);
    char msg[200];
    snprintf(msg, sizeof msg, "Resumed your always-on session (%d channel%s)", nchan, nchan == 1 ? "" : "s");
    notice_self(srv, cl, msg);
    return 1;
}

/* Detached clients past their always_on time quit for real. Checked every 30s: they're kept for days. */
static void expire_detached(server_t *srv, time_t now) {
    static time_t last;
    if (!srv->n_ghosts || now - last < 30) return;
    last = now;
    client_t *u, *tmp;
    HASH_ITER(hh, srv->users, u, tmp)
        if (u->detached_at && !u->quitting && u->always_on > 0 && now - u->detached_at >= u->always_on) {
            snprintf(u->quit_reason, sizeof u->quit_reason, "Always-on session expired");
            client_mark_quit(u);
        }
}

/* Always-on sessions survive a restart: every local always-on user (detached or still connected) is written to
 * alwayson.json, and the next start brings each back detached. A connected one counts as detached from the moment it
 * was saved; a detached one keeps its original detach time, so the expiry clock runs through restarts and downtime. */
static int alwayson_wanted(const client_t *u) {
    return !u->remote && !u->is_service && u->registered && !u->quitting && u->account[0] && u->always_on && u->uid[0];
}

static void str_item(cJSON *o, const char *k, const char *v) { cJSON_AddStringToObject(o, k, v); }
static const char *get_str(const cJSON *o, const char *k) {
    const cJSON *v = cJSON_GetObjectItemCaseSensitive(o, k);
    return cJSON_IsString(v) ? v->valuestring : "";
}
static double get_num(const cJSON *o, const char *k) {
    const cJSON *v = cJSON_GetObjectItemCaseSensitive(o, k);
    return cJSON_IsNumber(v) ? v->valuedouble : 0;
}

/* ponytail: rewrites the whole (small) file every 60s while anyone is always-on; crash loses at most that much. */
static void alwayson_save(server_t *srv, int force) {
    static time_t last;
    static int had; /* the last write had entries: an empty one must still replace it */
    time_t now = time(NULL);
    if (!force && now - last < 60) return;
    last = now;
    cJSON *arr = cJSON_CreateArray();
    int n = 0;
    client_t *u, *tmp;
    HASH_ITER(hh, srv->users, u, tmp) {
        if (!alwayson_wanted(u)) continue;
        cJSON *o = cJSON_CreateObject();
        str_item(o, "nick", u->nick); str_item(o, "user", u->user); str_item(o, "host", u->host);
        str_item(o, "realhost", u->realhost); str_item(o, "ip", u->ip); str_item(o, "realname", u->realname);
        str_item(o, "account", u->account); str_item(o, "acct_created_for", u->acct_created_for);
        if (u->is_away && !u->auto_away) str_item(o, "away", u->away);
        if (u->avatar) str_item(o, "avatar", u->avatar);
        cJSON_AddNumberToObject(o, "acct_created", (double)u->acct_created);
        cJSON_AddNumberToObject(o, "nick_ts", (double)u->nick_ts);
        cJSON_AddNumberToObject(o, "umodes", (double)(u->umodes & ~(UMODE_O | UMODE_OPERONLY)));
        cJSON_AddNumberToObject(o, "ident_confirmed", u->ident_confirmed);
        cJSON_AddNumberToObject(o, "always_on", (double)u->always_on);
        cJSON_AddNumberToObject(o, "detached_at", (double)(u->detached_at ? u->detached_at : now));
        cJSON *chans = cJSON_AddArrayToObject(o, "channels");
        for (chan_node_t *c = u->channels; c; c = c->next) {
            member_t *m = channel_find_member(c->chan, u);
            cJSON *e = cJSON_CreateArray();
            cJSON_AddItemToArray(e, cJSON_CreateString(c->chan->name));
            cJSON_AddItemToArray(e, cJSON_CreateNumber(m ? m->rank : 0));
            cJSON_AddItemToArray(chans, e);
        }
        cJSON_AddItemToArray(arr, o);
        n++;
    }
    /* The channels those users are in keep their modes, topic and lists too (a registered one gets them back from
     * ChanServ anyway; an unregistered one would come back bare). So does a +P channel, users or not. */
    cJSON *chans = cJSON_CreateArray();
    channel_t *ch, *ctmp;
    HASH_ITER(hh, srv->channels, ch, ctmp) {
        int keep = (ch->modes & CMODE_PERM) != 0;
        member_t *m, *mt;
        HASH_ITER(hh, ch->members, m, mt) if (!keep && alwayson_wanted(m->client)) keep = 1;
        if (!keep) continue;
        cJSON *o = cJSON_CreateObject();
        char modes[400];
        channel_modes_string(ch, modes, sizeof modes);
        str_item(o, "name", ch->name); str_item(o, "modes", modes);
        str_item(o, "topic", ch->topic); str_item(o, "topic_setter", ch->topic_setter);
        cJSON_AddNumberToObject(o, "topic_time", (double)ch->topic_time);
        cJSON_AddNumberToObject(o, "created", (double)ch->created);
        const masklist_t *lists[3] = {&ch->bans, &ch->exceptions, &ch->invex};
        static const char *const keys[3] = {"b", "e", "I"};
        for (int li = 0; li < 3; li++) {
            if (!lists[li]->n) continue;
            cJSON *a = cJSON_AddArrayToObject(o, keys[li]);
            for (int i = 0; i < lists[li]->n; i++) {
                cJSON *e = cJSON_CreateArray();
                cJSON_AddItemToArray(e, cJSON_CreateString(lists[li]->masks[i]));
                cJSON_AddItemToArray(e, cJSON_CreateString(lists[li]->set_by[i]));
                cJSON_AddItemToArray(e, cJSON_CreateNumber((double)lists[li]->set_at[i]));
                cJSON_AddItemToArray(a, e);
            }
        }
        cJSON_AddItemToArray(chans, o);
        n++;
    }
    cJSON *root = cJSON_CreateObject();
    cJSON_AddItemToObject(root, "users", arr);
    cJSON_AddItemToObject(root, "channels", chans);
    if (n || had || force) {
        char path[CFG_PATH], tmpath[CFG_PATH + 8];
        config_alwayson_path(&srv->cfg, path, sizeof path);
        snprintf(tmpath, sizeof tmpath, "%s.tmp", path);
        char *txt = cJSON_PrintUnformatted(root);
        int fd = open(tmpath, O_WRONLY | O_CREAT | O_TRUNC, 0600); /* IPs and real hosts */
        int ok = fd >= 0 && txt && write(fd, txt, strlen(txt)) == (ssize_t)strlen(txt) && fsync(fd) == 0;
        if (fd >= 0 && close(fd) != 0) ok = 0;
        if (ok && rename(tmpath, path) == 0) had = n;
        else { unlink(tmpath); log_error("conn", "could not write %s -- always-on sessions may not survive a restart", path); }
        free(txt);
    }
    cJSON_Delete(root);
}

static void restore_channel(server_t *srv, const cJSON *o) {
    const char *name = get_str(o, "name"), *modes = get_str(o, "modes");
    if (!irc_valid_channel(name, 50)) return;
    channel_t *chan = server_find_channel(srv, name);
    if (!chan && !strchr(modes, 'P')) return; /* nobody came back to it, and it isn't permanent */
    if (!chan && !(chan = server_get_or_create_channel(srv, name))) return;
    char copy[400];
    snprintf(copy, sizeof copy, "%s", modes);
    const char *args[16];
    int na = 0;
    char *save = NULL, *flags = strtok_r(copy, " ", &save);
    for (char *t; na < 16 && (t = strtok_r(NULL, " ", &save));) args[na++] = t;
    if (flags) netsync_set_state_modes(chan, flags, args, na, 1);
    if (get_num(o, "created") > 0) chan->created = (time_t)get_num(o, "created");
    snprintf(chan->topic, sizeof chan->topic, "%s", get_str(o, "topic"));
    snprintf(chan->topic_setter, sizeof chan->topic_setter, "%s", get_str(o, "topic_setter"));
    chan->topic_time = (time_t)get_num(o, "topic_time");
    masklist_t *lists[3] = {&chan->bans, &chan->exceptions, &chan->invex};
    static const char *const keys[3] = {"b", "e", "I"};
    for (int li = 0; li < 3; li++) {
        const cJSON *e;
        cJSON_ArrayForEach(e, cJSON_GetObjectItemCaseSensitive(o, keys[li])) {
            const cJSON *mk = cJSON_GetArrayItem(e, 0), *by = cJSON_GetArrayItem(e, 1), *at = cJSON_GetArrayItem(e, 2);
            if (!cJSON_IsString(mk) || masklist_add(lists[li], mk->valuestring) != 0) continue;
            int i = lists[li]->n - 1;
            if (cJSON_IsString(by)) snprintf(lists[li]->set_by[i], sizeof lists[li]->set_by[0], "%s", by->valuestring);
            if (cJSON_IsNumber(at)) lists[li]->set_at[i] = (time_t)at->valuedouble;
        }
    }
}

static void alwayson_restore(server_t *srv) {
    char path[CFG_PATH];
    config_alwayson_path(&srv->cfg, path, sizeof path);
    FILE *fp = fopen(path, "rb");
    if (!fp) return;
    char *buf = NULL;
    long len = fseek(fp, 0, SEEK_END) == 0 ? ftell(fp) : -1;
    if (len > 0 && len < (16L << 20) && fseek(fp, 0, SEEK_SET) == 0 && (buf = malloc((size_t)len + 1))) buf[fread(buf, 1, (size_t)len, fp)] = '\0';
    fclose(fp);
    cJSON *root = buf ? cJSON_Parse(buf) : NULL;
    free(buf);
    /* the first version of the file was just the users array */
    cJSON *arr = cJSON_IsArray(root) ? root : cJSON_GetObjectItemCaseSensitive(root, "users");
    time_t now = time(NULL);
    int restored = 0, expired = 0;
    cJSON *o;
    cJSON_ArrayForEach(o, arr) {
        const char *nick = get_str(o, "nick"), *account = get_str(o, "account");
        long always_on = (long)get_num(o, "always_on");
        time_t detached_at = (time_t)get_num(o, "detached_at");
        if (!account[0] || !always_on || !detached_at || !irc_valid_nick(nick, NICKLEN - 1) || server_find_user(srv, nick)) continue;
        if (always_on > 0 && now - detached_at >= always_on) { expired++; continue; } /* ran out while we were down */
        client_t *cl = client_new(-1, srv);
        if (!cl) break;
        snprintf(cl->nick, sizeof cl->nick, "%s", nick);
        irc_casefold(cl->casefold_nick, sizeof cl->casefold_nick, nick);
        snprintf(cl->user, sizeof cl->user, "%s", get_str(o, "user"));
        snprintf(cl->host, sizeof cl->host, "%s", get_str(o, "host"));
        snprintf(cl->realhost, sizeof cl->realhost, "%s", get_str(o, "realhost"));
        snprintf(cl->ip, sizeof cl->ip, "%s", get_str(o, "ip"));
        net_set_cloak(srv, cl);
        snprintf(cl->realname, sizeof cl->realname, "%s", get_str(o, "realname"));
        snprintf(cl->account, sizeof cl->account, "%s", account);
        snprintf(cl->acct_created_for, sizeof cl->acct_created_for, "%s", get_str(o, "acct_created_for"));
        cl->acct_created = (long)get_num(o, "acct_created");
        cl->nick_ts = (long)get_num(o, "nick_ts");
        cl->umodes = (unsigned)get_num(o, "umodes") | UMODE_R;
        cl->ident_confirmed = (int)get_num(o, "ident_confirmed");
        cl->always_on = always_on;
        cl->detached_at = detached_at;
        cl->got_nick = cl->got_user = cl->registered = 1;
        const char *avatar = get_str(o, "avatar");
        if (srv->cfg.metadata.enabled && metadata_avatar_ok(avatar) && metadata_ext_ok(&srv->cfg.metadata, avatar)) cl->avatar = strdup(avatar);
        const char *away = get_str(o, "away");
        cl->is_away = 1;
        cl->auto_away = !away[0];
        snprintf(cl->away, sizeof cl->away, "%s", away[0] ? away : "Detached (always-on)");
        server_add_user(srv, cl);
        netsync_assign_uid(srv, cl); /* no links yet: the first burst introduces it */
        srv->n_ghosts++;
        cJSON *e;
        cJSON_ArrayForEach(e, cJSON_GetObjectItemCaseSensitive(o, "channels")) {
            const char *name = cJSON_IsString(cJSON_GetArrayItem(e, 0)) ? cJSON_GetArrayItem(e, 0)->valuestring : "";
            if (!irc_valid_channel(name, 50)) continue;
            channel_t *chan = server_get_or_create_channel(srv, name);
            if (!chan || channel_find_member(chan, cl)) continue;
            member_t *m = channel_add_member(chan, cl);
            if (!m) { server_maybe_drop_channel(srv, chan); continue; }
            m->rank = cJSON_IsNumber(cJSON_GetArrayItem(e, 1)) ? cJSON_GetArrayItem(e, 1)->valueint : 0; /* the status it had */
            if (server_attach_membership(cl, chan) != 0) { channel_remove_member(chan, cl); server_maybe_drop_channel(srv, chan); }
        }
        restored++;
    }
    cJSON *ch;
    cJSON_ArrayForEach(ch, cJSON_GetObjectItemCaseSensitive(root, "channels")) restore_channel(srv, ch);
    cJSON_Delete(root);
    if (restored || expired) log_info("conn", "always-on: restored %d detached session(s) from %s%s", restored, path,
                                      expired ? " (some had expired while the server was down)" : "");
}

/* Reads from `cl`, splits complete lines, and dispatches each through the
 * max_line_length/max_params/flood-guard choke point -- the C equivalent of
 * server._read_loop's per-line validation before commands.handle. */
static int read_client_once(server_t *srv, client_t *cl) {
    char tmp[4096];
    ssize_t n = cl->ws ? ws_read(cl, tmp, sizeof tmp) : io_read(cl, tmp, sizeof tmp);
    if (n == 0) { client_mark_quit(cl); cl->soft_quit = 1; snprintf(cl->quit_reason, sizeof cl->quit_reason, "Remote host closed the connection"); return 0; }
    if (n < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) return 0;
        client_mark_quit(cl);
        cl->soft_quit = 1;
        snprintf(cl->quit_reason, sizeof cl->quit_reason, "Read error");
        return 0;
    }
    cl->last_activity = time(NULL);
    cl->ping_sent = 0;

    size_t maxlen = srv->cfg.security.max_line_length > 2 ? (size_t)srv->cfg.security.max_line_length - 2 : 0; /* limit includes the CRLF; linelen doesn't */
    if (cl->rbuf_len + (size_t)n + 1 > cl->rbuf_cap) {
        size_t newcap = cl->rbuf_cap;
        while (newcap < cl->rbuf_len + (size_t)n + 1) newcap *= 2;
        if (newcap > RECVQ_MAX) {
            client_mark_quit(cl);
            snprintf(cl->quit_reason, sizeof cl->quit_reason, "Input line too long");
            return 0;
        }
        char *nb = realloc(cl->rbuf, newcap);
        if (!nb) { client_mark_quit(cl); return 0; }
        cl->rbuf = nb;
        cl->rbuf_cap = newcap;
    }
    memcpy(cl->rbuf + cl->rbuf_len, tmp, (size_t)n);
    cl->rbuf_len += (size_t)n;

    if (cl->expect_proxy && cl->rbuf_len > 0 && cl->rbuf[0] == '\r') { /* PROXY protocol v2: a binary header, no newline to find */
        char pip[64];
        int pport = 0;
        size_t used = 0;
        int r = irc_proxy_v2_parse((const unsigned char *)cl->rbuf, cl->rbuf_len, pip, sizeof pip, &pport, &used);
        if (r == 0) return 1; /* header not complete yet */
        if (r > 0 && pip[0] && client_apply_real_address(srv, cl, pip, NULL) != 0) return 0; /* banned or over a limit: the reason is set */
        if (r < 0) {
            log_warn("net", "%s is a proxy_protocol_hosts peer but sent no valid PROXY header -- dropping", cl->ip);
            client_mark_quit(cl);
            snprintf(cl->quit_reason, sizeof cl->quit_reason, "PROXY protocol required");
            return 0;
        }
        if (pport > 0) cl->port = pport;
        cl->expect_proxy = 0;
        memmove(cl->rbuf, cl->rbuf + used, cl->rbuf_len - used);
        cl->rbuf_len -= used;
        if (cl->rbuf_len == 0) return 1;
    }

    size_t start = 0;
    for (size_t i = 0; i < cl->rbuf_len; i++) {
        if (cl->rbuf[i] != '\n') continue;
        size_t end = i;
        if (end > start && cl->rbuf[end - 1] == '\r') end--;
        size_t linelen = end - start;
        cl->rbuf[end] = '\0';
        char *line = cl->rbuf + start;
        start = i + 1;

        if (cl->quitting) continue; /* a prior line this same read already ended the connection */
        if (cl->expect_proxy) { /* PROXY protocol v1: the very first line, before anything the client says */
            cl->expect_proxy = 0;
            char *tok[6];
            int nt = 0;
            char *sv = NULL;
            if (strncmp(line, "PROXY ", 6) == 0 && linelen <= 107) {
                for (char *t = strtok_r(line, " ", &sv); t && nt < 6; t = strtok_r(NULL, " ", &sv)) tok[nt++] = t;
                if (nt == 6 && (strcmp(tok[1], "TCP4") == 0 || strcmp(tok[1], "TCP6") == 0)) {
                    if (client_apply_real_address(srv, cl, tok[2], NULL) == 0) {
                        int port = atoi(tok[4]);
                        if (port > 0 && port < 65536) cl->port = port;
                    }
                    continue;
                }
                if (nt >= 2 && strcmp(tok[1], "UNKNOWN") == 0) continue; /* LB health check / unknown family: keep the peer address */
            }
            log_warn("net", "%s is a proxy_protocol_hosts peer but sent no valid PROXY line -- dropping", cl->ip);
            client_mark_quit(cl);
            snprintf(cl->quit_reason, sizeof cl->quit_reason, "PROXY protocol required");
            continue;
        }
        /* IRCv3 message-tags: the "@tags " section has its own 8191-byte budget and
         * doesn't count against the 512-byte limit on the rest of the line. */
        if (line[0] == '@') {
            char *sp = memchr(line, ' ', linelen);
            size_t tagsec = sp ? (size_t)(sp - line) + 1 : linelen;
            if (tagsec > 8191 + 1) { client_reply(cl, N_INPUTTOOLONG, NULL, 0, "Input line was too long"); continue; }
            linelen -= tagsec;
        }
        if (linelen > maxlen) {
            client_reply(cl, N_INPUTTOOLONG, NULL, 0, "Input line was too long");
            continue;
        }
        if (!net_flood_charge(srv, cl, line)) continue;
        int bad_utf8 = srv->cfg.messages.utf8_only && !irc_utf8_valid(line); /* checked before the parse cuts the line up */
        irc_message_t msg;
        if (irc_parse_line(line, &msg) != 0) continue;
        if (msg.nparams > srv->cfg.security.max_params) irc_join_params(&msg, srv->cfg.security.max_params - 1); /* the last one is the rest of the line */
        if (bad_utf8) { /* UTF8ONLY: never relayed; told once per line, like the spec's example */
            char fl[300];
            const char *fp[] = {msg.command, "INVALID_UTF8"};
            irc_build(fl, sizeof fl, NULL, 0, srv->cfg.server.name, "FAIL", fp, 2, "Message rejected, your IRC software MUST use UTF-8 encoding on this network");
            client_send(cl, fl);
            continue;
        }
        cl->msgs_in++;
        srv->traffic.cl_min++;
        cmd_dispatch(srv, cl, &msg);
    }
    if (start > 0) {
        memmove(cl->rbuf, cl->rbuf + start, cl->rbuf_len - start);
        cl->rbuf_len -= start;
    }
    cl->rbuf = client_buf_shrink(cl->rbuf, cl->rbuf_len, &cl->rbuf_cap, RBUF_START, RBUF_START); /* one long line doesn't pin its buffer */
    return 1;
}

/* The command word of a raw line, for the log: past its tags and prefix, letters and digits only, never what follows it. */
static void line_command(const char *line, char *out, size_t outsz) {
    while (*line == '@' || *line == ':') { /* "@tags " and ":prefix " */
        line += strcspn(line, " ");
        line += strspn(line, " ");
    }
    size_t n = 0;
    while (n + 1 < outsz && isalnum((unsigned char)line[n])) { out[n] = (char)toupper((unsigned char)line[n]); n++; }
    out[n] = '\0';
}

/* One line's worth of the flood guard (also charged per extra PRIVMSG target); `line` is the raw line, or just its command.
 * Returns 0 once the client is marked to quit for flooding. */
int net_flood_charge(server_t *srv, client_t *cl, const char *line) {
    int fl_msgs = srv->cfg.security.flood_max_msgs;
    double fl_win = srv->cfg.security.flood_window;
    const char *cls = "none";
    if (cl->class_idx >= 0 && cl->class_idx < srv->n_class_tab) { /* a class may tighten or relax the flood guard */
        const cfg_class_t *cc = srv->class_tab[cl->class_idx];
        cls = cc->name;
        if (cc->flood_max_msgs > 0) fl_msgs = cc->flood_max_msgs;
        if (cc->flood_window > 0) fl_win = cc->flood_window;
    }
    if (client_flood_ok(cl, fl_msgs, fl_win)) return 1;
    char cmd[24];
    line_command(line, cmd, sizeof cmd);
    /* tag and level as close_client's "disconnecting" line, which follows it: the log file only */
    log_write(cl->nick[0] ? LOG_INFO : LOG_DEBUG, "conn", "flood from %s (%s): %d lines in %.0fs, limit %d in %gs, class %s, last command %s",
              cl->nick[0] ? cl->nick : "*", cl->ip, cl->flood_count, difftime(time(NULL), cl->flood_window_start), fl_msgs, fl_win, cls,
              cmd[0] ? cmd : "(none)");
    client_reply(cl, N_UNKNOWNERROR, NULL, 0, "flood; disconnecting");
    client_mark_quit(cl);
    snprintf(cl->quit_reason, sizeof cl->quit_reason, "Excess Flood");
    return 0;
}

/* A TLS record can hold more plaintext than one read takes; the rest sits
 * decrypted inside OpenSSL where poll() can't see it, so keep reading while
 * SSL_pending says so -- otherwise those lines stall until the peer happens
 * to send more bytes. */
static void read_client(server_t *srv, client_t *cl) {
    while (read_client_once(srv, cl) && !cl->quitting && !cl->dnsbl_pending &&
           ((cl->ssl && SSL_pending(cl->ssl) > 0) || (cl->ws == 2 && cl->ws_in_len > 0))) {}
}

static void write_client(client_t *cl) {
    if (cl->ws) { /* WebSocket: lines -> frames, then push the frame buffer (handshake reply included) */
        if (cl->ws == 2) ws_encode_pending(cl);
        if (cl->ws_out_len == 0) return;
        ssize_t w = io_write(cl, cl->ws_out, cl->ws_out_len);
        if (w > 0) {
            memmove(cl->ws_out, cl->ws_out + w, cl->ws_out_len - (size_t)w);
            cl->ws_out_len -= (size_t)w;
            cl->ws_out = client_buf_shrink(cl->ws_out, cl->ws_out_len, &cl->ws_out_cap, SBUF_SHRINK_ABOVE, 0);
        } else if (w < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
            client_mark_quit(cl);
            cl->soft_quit = 1;
        snprintf(cl->quit_reason, sizeof cl->quit_reason, "Write error");
        }
        return;
    }
    size_t pending = client_sendq_len(cl);
    if (pending == 0) return;
    ssize_t n = io_write(cl, cl->sbuf + cl->sbuf_off, pending);
    if (n > 0) {
        /* Advance past what was sent rather than shifting the rest down: on the common path one write() takes
         * everything, and a slow reader's backlog (bounded by SENDQ_MAX) no longer costs a memmove per partial
         * write. client_send reclaims the sent prefix when it needs room. */
        cl->sbuf_off += (size_t)n;
        if (cl->sbuf_off == cl->sbuf_len) {
            cl->sbuf_off = cl->sbuf_len = 0;
            /* A burst (a large WHO/NAMES reply, or backpressure while one was queued) can grow sbuf_cap well past
             * what a client needs in steady state: once fully drained, shrink back to the default. realloc failure
             * just keeps the oversized buffer -- never fatal. */
            cl->sbuf = client_buf_shrink(cl->sbuf, 0, &cl->sbuf_cap, SBUF_SHRINK_ABOVE, SBUF_KEEP);
        }
    } else if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
        client_mark_quit(cl);
        cl->soft_quit = 1;
        snprintf(cl->quit_reason, sizeof cl->quit_reason, "Write error");
    }
}

static client_t *find_by_conn_id(server_t *srv, uint64_t conn_id) {
    /* O(1) via server->by_conn_id instead of walking every client -- a
     * connect burst (each connection generates up to 3 worker jobs: rDNS,
     * ident, DNSBL) made the old walk O(n^2) across a burst. Returns NULL
     * if the connection is already gone -- the caller drops the result. */
    return server_find_by_conn_id(srv, conn_id);
}

/* Drains worker.c's completed rDNS/ident/DNSBL jobs and applies each to the
 * client it belongs to (if still connected). Called every loop iteration,
 * not just on the 1-second tick, so a DNSBL verdict doesn't sit around
 * withholding POLLIN longer than the lookup itself took. */
static void drain_worker_results(server_t *srv) {
    job_result_t results[32];
    int n;
    worker_drain_wake();
    while ((n = worker_poll_results(results, 32)) > 0) {
        for (int i = 0; i < n; i++) {
            job_result_t *r = &results[i];
            client_t *cl = find_by_conn_id(srv, r->conn_id);
            if (!cl) continue;
            client_mark_dirty(cl); /* a DNSBL verdict gives back POLLIN; a reply may now be queued */

            /* A lookup that outlived the 30s rescue (or a registered client):
             * dropping it keeps a late result from silently swapping the host
             * after 001 -- no CHGHOST, no K-line re-check, clobbering opers' cloaks. */
            if (r->type == JOB_RDNS && (cl->registered || !cl->rdns_pending)) continue;
            if (r->type == JOB_IDENT && (cl->registered || !cl->ident_pending)) continue;
            if (r->type == JOB_DNSBL && strcmp(r->ip, cl->ip) != 0) continue; /* looked up the gateway's address, not the client's */

            if (r->type == JOB_RDNS) {
                cl->rdns_pending = 0;
                if (r->success) {
                    /* realhost is what K/G-lines, ChanServ's SVCJOIN and
                     * channel bans match against, and what WHOIS's oper-only
                     * 378 line reveals -- always update it to the resolved
                     * name (see cl->realhost's comment in client.h), even
                     * under masking now that this job runs either way. The
                     * *displayed* host only follows it verbatim when masking
                     * is off; under masking, recloak from the real hostname
                     * instead of the accept-time IP-keyed fallback. */
                    snprintf(cl->realhost, sizeof cl->realhost, "%s", r->text);
                    if (cl->umodes & UMODE_X) apply_masked_host(srv, cl, r->text, r->text);
                    else snprintf(cl->host, sizeof cl->host, "%s", r->text);
                }
                cmd_send_welcome_if_ready(srv, cl);
            } else if (r->type == JOB_IDENT) {
                cl->ident_pending = 0;
                if (r->success) {
                    cl->ident_confirmed = 1;
                    snprintf(cl->user, sizeof cl->user, "%s", r->text);
                }
                cmd_send_welcome_if_ready(srv, cl);
            } else if (r->type == JOB_DNSBL) {
                cl->dnsbl_pending = 0;
                char replytext[CFG_STR];
                int bi = r->success ? protection_bl_match(&srv->cfg.protection, r->zone_code, WORKER_MAX_ZONES,
                                                          replytext, sizeof replytext) : -1;
                if (bi >= 0) {
                    const cfg_protection_t *pp = &srv->cfg.protection;
                    const cfg_blacklist_t *z = &pp->blacklists[bi];
                    srv->dnsbl_hits++;
                    char reason[350], key[64];
                    server_ip_key(srv, cl->ip, key, sizeof key); /* IPv6: the whole ipv6_limit_prefix, as a connect flood */
                    protection_expand(z->reason, cl->ip, z->zone, replytext, reason, sizeof reason);
                    int reject = strcmp(pp->bl_action, "reject") == 0;
                    const char *line = strcmp(pp->bl_action, "kline") == 0 ? "K" : "Z";
                    if (!reject) {
                        long dur = pp->bl_ban_duration[0] ? irc_parse_duration(pp->bl_ban_duration) : 0;
                        if (dur < 0) dur = 0;
                        server_kline_add(srv, key, reason, "dnsbl", line, dur); /* IP-only ban; itself calls server_notify_opers */
                    } else {
                        char snote[400];
                        snprintf(snote, sizeof snote, "Rejected connection from %s: %s", cl->ip, reason);
                        server_notify_opers(srv, snote);
                    }
                    /* Everyone else already connected from this address goes too. */
                    char quit[400];
                    if (reject) snprintf(quit, sizeof quit, "%s", reason);
                    else snprintf(quit, sizeof quit, "%s-Lined: %s", line, reason);
                    server_kline_enforce(srv, reject ? cl->ip : key, "Z", quit, cl);
                    snprintf(cl->quit_reason, sizeof cl->quit_reason, "%s", reason);
                    client_mark_quit(cl);
                    log_warn("dnsbl", "%s listed in %s (%s) -- %s%s", cl->ip, z->zone, replytext, reject ? "rejected" : line, reject ? "" : "-lined");
                }
                else if (cl->webirc) { /* asked about mid-connection: its NICK/USER may be in already, or wait in the TLS/WebSocket buffer */
                    cmd_send_welcome_if_ready(srv, cl);
                    read_client(srv, cl);
                }
                /* otherwise POLLIN resumes next poll() build, nothing else to do */
            } else if (r->type == JOB_SASL || r->type == JOB_HASH) {
                /* A second OPER/DIE/RESTART attempt on the same
                 * connection before this job's scrypt finished bumped
                 * cl->auth_gen when it submitted its own job -- this result
                 * belongs to the superseded attempt (possibly a different
                 * account/password) and must not be applied to whatever
                 * pending_account/auth_started the newer one set. */
                if (r->gen != cl->auth_gen) continue;
                cmd_finish_privileged_auth(srv, cl, r->purpose, r->success);
                cmd_send_welcome_if_ready(srv, cl); /* held back while auth_pending */
            }
        }
    }
}

/* Unregistered connections get [limits] registration_timeout seconds (60) to finish NICK/USER(/CAP/SASL)
 * -- otherwise an idle socket holds an fd for the full ping_timeout. */
#define REGISTRATION_TIMEOUT srv->cfg.limits.registration_timeout

/* PING/timeout for client connections + the link keepalive tick. */
static void tick(server_t *srv) {
    time_t now = time(NULL);
    cmd_services_tick(srv, now);
    cmd_channels_tick(srv, now);
    for (client_t *cl = srv->all_clients; cl; cl = cl->all_next) {
        /* Safety net for the event loop's lists: a quit set without client_mark_quit, or output queued some way
         * that skipped client_send, is picked up here within a second instead of never. */
        if (cl->fd >= 0 && cl->quitting && !cl->dead_q) client_mark_quit(cl);
        if (cl->fd >= 0 && !cl->quitting && (client_sendq_len(cl) > 0 || cl->ws_out_len > 0)) client_mark_dirty(cl);
        if (cl->fd < 0 || cl->quitting) continue; /* service pseudo-clients have no timeout of their own */
        if (cl->resume_uid[0] && !cl->registered) cmd_send_welcome_if_ready(srv, cl); /* waiting on a remote resume */
        double age = difftime(now, cl->signon_time);
        if (cl->refuse[0] && age > 10) { /* refused, and its TLS handshake / WebSocket upgrade never finished */
            client_mark_quit(cl);
            snprintf(cl->quit_reason, sizeof cl->quit_reason, "Refused (handshake not finished)");
            continue;
        }
        /* Worker results can be lost (full result ring) or stuck on a hung
         * resolver: never let a pending lookup gate a client forever. */
        if ((cl->rdns_pending || cl->ident_pending || cl->dnsbl_pending) && age > 30) {
            log_warn("net", "lookup for %s never finished -- continuing without it", cl->ip);
            cl->rdns_pending = cl->ident_pending = cl->dnsbl_pending = 0;
            client_mark_dirty(cl);
            cmd_send_welcome_if_ready(srv, cl);
        }
        /* Same rescue for a scrypt job whose result was lost (full result
         * ring). Without it auth_pending stays set for the rest of the
         * connection's life and every later SASL/REGISTER/OPER/DIE/RESTART
         * short-circuits on it -- the connection can never authenticate
         * again. Timed from when the job was submitted, not from signon:
         * an /OPER can happen hours in. */
        if (cl->auth_pending && difftime(now, cl->auth_started) > 30) {
            log_warn("net", "auth job for %s never finished -- releasing the connection", cl->ip);
            cl->auth_pending = 0;
            cl->auth_gen++; /* the late result must not log in / oper-up a user told it failed */
            notice_self(srv, cl, "Your login timed out on the server side -- please try again.");
        }
        double idle = difftime(now, cl->last_activity);
        if (!cl->registered && age > REGISTRATION_TIMEOUT) {
            client_mark_quit(cl);
            snprintf(cl->quit_reason, sizeof cl->quit_reason, "Registration timeout");
        } else if (idle > srv->cfg.security.ping_timeout) {
            client_mark_quit(cl);
            cl->soft_quit = 1;
            snprintf(cl->quit_reason, sizeof cl->quit_reason, "Ping timeout: %d seconds", (int)idle);
        } else if (!cl->ping_sent && idle > srv->cfg.security.ping_interval) {
            char line[200];
            snprintf(line, sizeof line, "PING :%s", srv->cfg.server.name);
            client_send(cl, line);
            cl->ping_sent = 1;
        }
    }
    expire_detached(srv, now);
    alwayson_save(srv, 0);
    link_tick(srv);
    link_leaf_tick(srv);
    protection_tick(srv);
    server_kline_prune_expired(srv);
    server_kline_flush(srv); /* batched: see server_kline_flush */
    xline_flush(srv);
    history_maybe_save(srv, 0);

    if (srv->cfg.debug_channel.stats_interval > 0) {
        static time_t last_stats = 0;
        if (last_stats == 0 || difftime(now, last_stats) >= srv->cfg.debug_channel.stats_interval) {
            emit_stats_snote(srv);
            last_stats = now;
        }
    }
}

/* One listener: bring `*fd` in line with (want, bind, port). Returns 1 if it changed, 0 if not, -1 on a failed bind (old kept). */
static int rebind_one(server_t *srv, const char *what, int *fd, char *cur_bind, size_t cur_bind_sz, int *cur_port, int want, const char *bind, int port) {
    if (!want) {
        if (*fd < 0) return 0;
        close(*fd);
        *fd = -1;
        *cur_port = 0;
        log_info("net", "%s listener closed (disabled by rehash)", what);
        server_rehash_note(srv, "%s listener closed", what);
        return 1;
    }
    if (*fd >= 0 && *cur_port == port && strcmp(cur_bind, bind) == 0) return 0;
    int nfd = net_listen(bind, port);
    if (nfd < 0) {
        log_error("net", "rehash: could not bind %s listener to %s:%d -- keeping %s", what, bind, port,
                  *fd >= 0 ? "the old one" : "it disabled");
        server_rehash_note(srv, "%s listener: could not bind %s:%d -- keeping %s", what, bind, port,
                           *fd >= 0 ? "the old one" : "it disabled");
        return -1;
    }
    if (*fd >= 0) close(*fd);
    *fd = nfd;
    snprintf(cur_bind, cur_bind_sz, "%s", bind);
    *cur_port = port;
    log_info("net", "%s listener now on %s:%d", what, bind, port);
    server_rehash_note(srv, "%s listener now on %s:%d", what, bind, port);
    return 1;
}

/* The IPv6 twins ([server] ipv6), each wanted exactly when its IPv4 listener is up. At start and on every rehash. */
static void apply_v6_listeners(server_t *srv) {
    const config_t *c = &srv->cfg;
    static const char *what[] = {"client (IPv6)", "TLS (IPv6)", "WebSocket (IPv6)", "link (IPv6)"};
    int want[] = {srv->listen_fd >= 0, srv->tls_listen_fd >= 0, srv->ws_listen_fd >= 0, srv->link_listen_fd >= 0};
    int port[] = {c->server.port, c->tls.port, c->websocket.port, c->links.port};
    for (int i = 0; i < 4; i++)
        rebind_one(srv, what[i], &srv->l6[i].fd, srv->l6[i].bind, sizeof srv->l6[i].bind, &srv->l6[i].port,
                   c->server.ipv6 && want[i], i == L6_LINK ? c->links.bind6 : c->server.bind6, port[i]);
}

/* Extra client ports: close the ones the config no longer lists, open the new ones (kept as they are when unchanged, so a
 * rehash never drops a connected listener's backlog). A port that won't bind is logged and skipped, never fatal: the main
 * listener is what the server needs to run. TLS ports need the TLS context, like the main TLS listener. */
static void apply_extra_listeners(server_t *srv, int rehash) {
    const config_t *c = &srv->cfg;
    struct xl_want { int tls, port; const char *bind; int done; } want[MAX_XL];
    int nw = 0;
    for (int tls = 0; tls < 2; tls++) {
        int n = tls ? (c->tls.enabled && srv->tls_ctx ? c->tls.n_extra_ports : 0) : c->server.n_extra_ports;
        for (int i = 0; i < n; i++) {
            int port = tls ? c->tls.extra_ports[i] : c->server.extra_ports[i];
            want[nw++] = (struct xl_want){tls, port, c->server.bind, 0};
            if (c->server.ipv6) want[nw++] = (struct xl_want){tls, port, c->server.bind6, 0};
        }
    }
    for (int i = 0; i < MAX_XL; i++) {
        if (srv->xl[i].fd < 0) continue;
        int keep = 0;
        for (int j = 0; j < nw && !keep; j++)
            if (!want[j].done && want[j].tls == srv->xl[i].tls && want[j].port == srv->xl[i].port && strcmp(want[j].bind, srv->xl[i].bind) == 0)
                keep = want[j].done = 1;
        if (keep) continue;
        close(srv->xl[i].fd);
        srv->xl[i].fd = -1;
        srv->xl_dirty = 1;
        log_info("net", "extra %s listener on %s:%d closed", srv->xl[i].tls ? "TLS" : "client", srv->xl[i].bind, srv->xl[i].port);
        if (rehash) server_rehash_note(srv, "extra %s port %d closed", srv->xl[i].tls ? "TLS" : "client", srv->xl[i].port);
    }
    for (int j = 0; j < nw; j++) {
        if (want[j].done) continue;
        int slot = 0;
        while (slot < MAX_XL && srv->xl[slot].fd >= 0) slot++;
        if (slot == MAX_XL) break; /* unreachable: MAX_XL covers every combination the config can ask for */
        int fd = net_listen(want[j].bind, want[j].port);
        if (fd < 0) {
            log_error("net", "could not bind extra %s port %s:%d -- skipped", want[j].tls ? "TLS" : "client", want[j].bind, want[j].port);
            if (rehash) server_rehash_note(srv, "extra %s port %s:%d: could not bind -- skipped", want[j].tls ? "TLS" : "client", want[j].bind, want[j].port);
            continue;
        }
        srv->xl[slot].fd = fd;
        srv->xl[slot].tls = want[j].tls;
        srv->xl[slot].port = want[j].port;
        snprintf(srv->xl[slot].bind, sizeof srv->xl[slot].bind, "%s", want[j].bind);
        log_info("net", "extra %s listener on %s:%d", want[j].tls ? "TLS" : "client", want[j].bind, want[j].port);
        if (rehash) server_rehash_note(srv, "extra %s port %d opened", want[j].tls ? "TLS" : "client", want[j].port);
    }
}

void net_apply_listeners(server_t *srv) {
    const config_t *c = &srv->cfg;
    rebind_one(srv, "client", &srv->listen_fd, srv->bound_main.bind, sizeof srv->bound_main.bind, &srv->bound_main.port,
               1, c->server.bind, c->server.port);

    /* TLS: reload the certificate on every rehash (renewals), keeping the old context if the new one won't load. */
    if (c->tls.enabled) {
        SSL_CTX *nc = tls_setup(srv);
        if (nc) { if (srv->tls_ctx) SSL_CTX_free(srv->tls_ctx); srv->tls_ctx = nc; log_info("tls", "certificate reloaded"); server_rehash_note(srv, "TLS certificate: reloaded"); }
        else { log_error("tls", "rehash: new certificate/key did not load -- keeping the old one"); server_rehash_note(srv, "TLS certificate: new one did not load -- keeping the old one"); }
    } else if (srv->tls_ctx) {
        SSL_CTX_free(srv->tls_ctx); /* live TLS connections hold their own reference */
        srv->tls_ctx = NULL;
    }
    rebind_one(srv, "TLS", &srv->tls_listen_fd, srv->bound_tls.bind, sizeof srv->bound_tls.bind, &srv->bound_tls.port,
               c->tls.enabled && srv->tls_ctx != NULL, c->server.bind, c->tls.port);
    rebind_one(srv, "WebSocket", &srv->ws_listen_fd, srv->bound_ws.bind, sizeof srv->bound_ws.bind, &srv->bound_ws.port,
               c->websocket.enabled && (!c->websocket.tls || srv->tls_ctx), c->server.bind, c->websocket.port);
    rebind_one(srv, "link", &srv->link_listen_fd, srv->bound_link.bind, sizeof srv->bound_link.bind, &srv->bound_link.port,
               c->links.enabled && strcmp(c->links.mode, "leaf") != 0, c->links.bind, c->links.port);
    apply_v6_listeners(srv);
    apply_extra_listeners(srv, 1);
}

void (*net_ready_hook)(void) = NULL;

int net_run(server_t *srv) {
    install_signal_handlers();
    worker_pool_start();

    srv->listen_fd = net_listen(srv->cfg.server.bind, srv->cfg.server.port);
    if (srv->listen_fd < 0) {
        log_error("net", "could not bind %s:%d", srv->cfg.server.bind, srv->cfg.server.port);
        return -1;
    }
    log_info("net", "listening on %s:%d", srv->cfg.server.bind, srv->cfg.server.port);

    if (srv->cfg.tls.enabled) {
        srv->tls_ctx = tls_setup(srv);
        if (srv->tls_ctx) {
            srv->tls_listen_fd = net_listen(srv->cfg.server.bind, srv->cfg.tls.port);
            if (srv->tls_listen_fd < 0) {
                log_error("tls", "could not bind %s:%d -- TLS listener disabled",
                           srv->cfg.server.bind, srv->cfg.tls.port);
                SSL_CTX_free(srv->tls_ctx);
                srv->tls_ctx = NULL;
            } else {
                log_info("tls", "listening on %s:%d", srv->cfg.server.bind, srv->cfg.tls.port);
            }
        }
    }
    if (srv->cfg.websocket.enabled && (!srv->cfg.websocket.tls || srv->tls_ctx)) {
        srv->ws_listen_fd = net_listen(srv->cfg.server.bind, srv->cfg.websocket.port);
        if (srv->ws_listen_fd < 0)
            log_error("net", "could not bind %s:%d -- WebSocket listener disabled", srv->cfg.server.bind, srv->cfg.websocket.port);
        else
            log_info("net", "WebSocket%s listening on %s:%d", srv->cfg.websocket.tls ? " (wss)" : "", srv->cfg.server.bind, srv->cfg.websocket.port);
    }
    snprintf(srv->bound_main.bind, sizeof srv->bound_main.bind, "%s", srv->cfg.server.bind);
    srv->bound_main.port = srv->cfg.server.port;
    if (srv->tls_listen_fd >= 0) { snprintf(srv->bound_tls.bind, sizeof srv->bound_tls.bind, "%s", srv->cfg.server.bind); srv->bound_tls.port = srv->cfg.tls.port; }
    if (srv->ws_listen_fd >= 0) { snprintf(srv->bound_ws.bind, sizeof srv->bound_ws.bind, "%s", srv->cfg.server.bind); srv->bound_ws.port = srv->cfg.websocket.port; }
    link_start_hub(srv);
    if (srv->link_listen_fd >= 0) { snprintf(srv->bound_link.bind, sizeof srv->bound_link.bind, "%s", srv->cfg.links.bind); srv->bound_link.port = srv->cfg.links.port; }
    apply_v6_listeners(srv);
    apply_extra_listeners(srv, 0);
    /* Restore first: a link sends our burst as it comes up, so a leaf that dialed first introduced none of its restored
     * sessions to the hub (it said "No such nick" for them until the next relink). */
    alwayson_restore(srv);
    if (srv->cfg.links.autoconnect && link_dial_peers(srv, 1, NULL, 0)) link_dial_wait(srv, 2000); /* every dial-out peer, now (later attempts back off per peer in link_leaf_tick) */
    server_install_debug_log_hook(srv);
    if (net_ready_hook) net_ready_hook();
    time_t last_tick = time(NULL);

    /* Readiness comes from kqueue/epoll (ev.c). Each fd's interest is registered once and changed only when it
     * changes, so a wakeup costs O(ready fds), not O(connections): the poll() loop this replaced rebuilt and scanned
     * a pollfd for every connection on every pass. What used to fall out of that full walk now has its own list:
     * clients with output to flush (srv->dirty_head, fed by client_send) and clients to tear down (srv->dead_head,
     * fed by client_mark_quit). Links and proxy-scan probes are few, so they are still walked each pass. */
    if (ev_init() != 0) { log_critical("net", "event backend (%s) failed to start: %s", ev_backend(), strerror(errno)); return 1; }
    log_info("net", "event backend: %s", ev_backend());
    enum { SL_MAIN, SL_WAKE, SL_LINK, SL_WS, SL_TLS, SL_V6, SL_X = SL_V6 + 4, N_SLOTS = SL_X + MAX_XL };
    struct { int fd; unsigned char mask; } slot[N_SLOTS];
    for (int i = 0; i < N_SLOTS; i++) { slot[i].fd = -1; slot[i].mask = 0; }
    ev_event_t evs[256];

    while (!srv->shutdown_requested) {
        if (g_term) { srv->shutdown_requested = 1; break; }
        if (g_hup) {
            g_hup = 0;
            char err[256];
            int ok = server_rehash(srv, err, sizeof err) == 0;
            if (ok) log_info("net", "rehashed config");
            else log_error("net", "rehash failed: %s", err);
            server_rehash_announce(srv, "The server (SIGHUP)", ok, err); /* e.g. acme.sh's reload after a renewal */
        }

        /* Listeners + the worker wake fd: a rehash can reopen a listener, and an EMFILE pause (see accept_clients)
         * takes them out of the read set for a moment so an un-acceptable connection can't spin the loop. */
        int paused = srv->accept_paused_until > time(NULL);
        int want_fd[N_SLOTS] = {srv->listen_fd, worker_wake_fd(), srv->link_listen_fd, srv->ws_listen_fd, srv->tls_listen_fd,
                                srv->l6[0].fd, srv->l6[1].fd, srv->l6[2].fd, srv->l6[3].fd};
        for (int i = 0; i < MAX_XL; i++) want_fd[SL_X + i] = srv->xl[i].fd; /* the rest of the initializer above is 0, not -1 */
        if (srv->xl_dirty) { /* close() dropped the old registration: a new listener reusing the same fd number must be added again */
            srv->xl_dirty = 0;
            for (int i = 0; i < MAX_XL; i++) slot[SL_X + i].mask = 0;
        }
        for (int i = 0; i < N_SLOTS; i++) {
            if (slot[i].fd != want_fd[i]) { /* the old fd (if any) is already closed, which unregistered it */
                if (slot[i].fd >= 0) ev_forget(slot[i].fd, &slot[i].mask);
                slot[i].fd = want_fd[i];
                slot[i].mask = 0;
            }
            if (slot[i].fd >= 0) ev_set(slot[i].fd, EV_TAG_SLOT(i), i == SL_WAKE || !paused, 0, &slot[i].mask);
        }

        /* Clients with queued output (or changed state): flush now -- most replies fit the socket buffer at once --
         * and ask for writability only for what is still pending. */
        client_t *dirty = srv->dirty_head; /* a snapshot: anything queued while flushing waits for the next pass */
        srv->dirty_head = NULL;
        while (dirty) {
            client_t *cl = dirty;
            dirty = cl->dirty_next;
            cl->dirty_next = cl->dirty_prev = NULL;
            cl->dirty_q = 0;
            if (cl->quitting) continue;
            if ((client_sendq_len(cl) > 0 || cl->ws_out_len > 0) && !cl->tls_handshaking) write_client(cl);
            if (!cl->quitting) ev_update_client(cl);
        }
        for (link_conn_t *lc = srv->links; lc; lc = lc->next) {
            if (lc->closing) continue;
            if (lc->sbuf_len > 0 && !lc->tls_handshaking) link_handle_writable(srv, lc);
            if (lc->closing) continue;
            ev_set(lc->fd, EV_TAG(lc, EVK_LINK), 1, lc->tls_handshaking ? lc->tls_want_write : lc->sbuf_len > 0, &lc->ev_mask);
        }
        protection_ev_sync(srv);

        /* Anything already marked for teardown (e.g. a write error in the flush above) shouldn't wait out a full timeout. */
        int timeout = srv->dead_head ? 0 : 1000;
        for (link_conn_t *lc = srv->links; lc && timeout; lc = lc->next)
            if (lc->closing) timeout = 0;

        int rc = ev_wait(evs, (int)(sizeof evs / sizeof evs[0]), timeout);
        if (rc < 0) {
            log_error("net", "event wait failed: %s", strerror(errno));
            break;
        }
        int woke = 0;
        for (int i = 0; i < rc; i++) {
            ev_event_t *e = &evs[i];
            uintptr_t tag = (uintptr_t)e->udata;
            switch (tag & 3u) {
            case EVK_SLOT: {
                int sl = (int)(tag >> 2);
                if (sl == SL_WAKE) { woke = 1; break; }
                if (!e->r || paused) break;
                if (sl == SL_MAIN) accept_clients(srv, srv->listen_fd, 0);
                else if (sl == SL_LINK) link_accept(srv, srv->link_listen_fd);
                else if (sl == SL_TLS) accept_clients(srv, srv->tls_listen_fd, 1);
                else if (sl == SL_WS) accept_clients(srv, srv->ws_listen_fd, srv->cfg.websocket.tls ? 3 : 2);
                else if (sl >= SL_X) accept_clients(srv, srv->xl[sl - SL_X].fd, srv->xl[sl - SL_X].tls);
                else {
                    int k = sl - SL_V6;
                    if (k == L6_LINK) link_accept(srv, srv->l6[k].fd);
                    else accept_clients(srv, srv->l6[k].fd, k == L6_MAIN ? 0 : k == L6_TLS ? 1 : srv->cfg.websocket.tls ? 3 : 2);
                }
                break;
            }
            case EVK_CLIENT: {
                client_t *cl = (client_t *)(tag & ~(uintptr_t)3u); /* teardown is deferred to the end of the pass, so this is still alive */
                if (cl->quitting) break;
                if (e->hup && !e->r) {
                    if (!cl->quit_reason[0]) { cl->soft_quit = 1; snprintf(cl->quit_reason, sizeof cl->quit_reason, "Connection reset"); }
                    client_mark_quit(cl);
                    break;
                }
                if (cl->tls_handshaking) tls_try_handshake(cl);
                else {
                    if (e->r) read_client(srv, cl);
                    if (!cl->quitting && e->w) write_client(cl);
                }
                if (!cl->quitting) ev_update_client(cl);
                break;
            }
            case EVK_SCAN: {
                /* A hit frees every probe for that address (protection.c), so a later event may name one that's gone. */
                protection_scan_t *sc = (protection_scan_t *)(tag & ~(uintptr_t)3u);
                if (protection_scan_live(srv, sc))
                    protection_handle(srv, sc, (short)((e->r ? POLLIN : 0) | (e->w ? POLLOUT : 0) | (e->hup ? POLLHUP : 0)));
                break;
            }
            case EVK_LINK: {
                link_conn_t *lc = (link_conn_t *)(tag & ~(uintptr_t)3u);
                if (lc->closing) break;
                if (e->hup && !e->r) { link_close(srv, lc); break; }
                if (lc->tls_handshaking) { link_tls_try_handshake(srv, lc); break; }
                if (e->r) link_handle_readable(srv, lc);
                if (e->w && !lc->closing) link_handle_writable(srv, lc);
                break;
            }
            }
        }

        if (slot[SL_WAKE].fd < 0 || rc == 0 || woke) { drain_worker_results(srv); link_dial_collect(srv); }

        time_t now = time(NULL);
        if (now != last_tick) { tick(srv); last_tick = now; }

        /* Deferred teardown: only now, after every event of this pass has been serviced, do we actually free a
         * closing link or close/free a quitting client -- see client.h's comment on why no handler ever frees one
         * inline. Closing one can make others quit (a QUIT that overflows a sendq), so this drains until empty. */
        link_reap(srv);
        while (srv->dead_head) {
            client_t *cl = srv->dead_head;
            srv->dead_head = cl->dead_next; /* dead_q stays set: close_client's last write may fail and must not requeue it */
            client_unmark_dirty(cl);
            if (cl->fd >= 0) ev_forget(cl->fd, &cl->ev_mask);
            close_client(srv, cl);
        }
    }
    ev_shutdown();
    log_set_hook(NULL);

    log_info("net", "shutting down");
    /* uthash keeps its own bucket-array bookkeeping behind the head entry, so HASH_CLEAR dereferences that head: it has to
     * run while the clients are still alive (it frees only the table, never the entries). Done after the sweep below it
     * read a freed client -- invisible normally, a crash with scribbled free memory. */
    alwayson_save(srv, 1); /* every always-on user, connected or not, comes back detached on the next start */
    HASH_CLEAR(hh_uid, srv->by_uid);
    { /* detached always-on clients and other servers' users aren't in all_clients */
        client_t *u, *tmp;
        HASH_ITER(hh, srv->users, u, tmp) if (u->detached_at || u->remote) { HASH_DEL(srv->users, u); client_free(u); }
    }
    HASH_CLEAR(hh, srv->users);
    HASH_CLEAR(hh_conn, srv->by_conn_id);
    client_t *cl = srv->all_clients;
    while (cl) {
        client_t *next = cl->all_next;
        if (cl->fd >= 0) {
            /* Flush whatever's already queued first -- e.g. a DIE/RESTART
             * snotice queued this same loop iteration, after which the
             * `while (!shutdown_requested)` loop exits without ever
             * reaching the normal per-iteration flush. */
            if (!cl->tls_handshaking) write_client(cl);
            const char *msg = "ERROR :Server shutting down\r\n";
            io_write(cl, msg, strlen(msg));
            tls_close(cl->ssl); /* while the fd is open */
            cl->ssl = NULL;
            close(cl->fd);
        }
        client_free(cl);
        cl = next;
    }
    srv->all_clients = NULL;

    channel_t *chan, *chan_tmp;
    HASH_ITER(hh, srv->channels, chan, chan_tmp) {
        HASH_DEL(srv->channels, chan);
        channel_free(chan);
    }

    /* A service pseudo-client (fd == -1) is deliberately never linked into
     * all_clients (see unlink_connection's comment), so the sweep above
     * never frees one -- free it here, reachable via its owning link_conn_t. */
    link_conn_t *lc = srv->links;
    while (lc) {
        link_conn_t *next = lc->next;
        for (int b = 0; b < lc->n_bots; b++) client_free(lc->bots[b]);
        tls_close(lc->ssl);
        if (lc->fd >= 0) close(lc->fd);
        free(lc->sbuf);
        free(lc);
        lc = next;
    }
    srv->links = NULL;
    server_free_tables(srv);

    if (srv->listen_fd >= 0) close(srv->listen_fd);
    if (srv->link_listen_fd >= 0) close(srv->link_listen_fd);
    if (srv->tls_listen_fd >= 0) close(srv->tls_listen_fd);
    if (srv->ws_listen_fd >= 0) close(srv->ws_listen_fd);
    for (int i = 0; i < 4; i++) if (srv->l6[i].fd >= 0) close(srv->l6[i].fd);
    for (int i = 0; i < MAX_XL; i++) if (srv->xl[i].fd >= 0) close(srv->xl[i].fd);
    if (srv->tls_ctx) SSL_CTX_free(srv->tls_ctx);
    link_tls_cleanup();
    config_free(&srv->cfg);
    worker_pool_stop();
    return 0;
}
