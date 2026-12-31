#include "client.h"
#include "link.h"
#include "netsync.h"
#include "proto.h"
#include "server.h"

#include <openssl/err.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

struct auth_tmp { char v[AUTHTMP_N][256]; };

void client_mark_dirty(client_t *cl) {
    if (cl->dirty_q || cl->quitting || cl->fd < 0 || !cl->srv) return;
    cl->dirty_q = 1;
    cl->dirty_prev = NULL;
    cl->dirty_next = cl->srv->dirty_head;
    if (cl->dirty_next) cl->dirty_next->dirty_prev = cl;
    cl->srv->dirty_head = cl;
}

void client_unmark_dirty(client_t *cl) {
    if (!cl->dirty_q) return;
    if (cl->dirty_prev) cl->dirty_prev->dirty_next = cl->dirty_next; else cl->srv->dirty_head = cl->dirty_next;
    if (cl->dirty_next) cl->dirty_next->dirty_prev = cl->dirty_prev;
    cl->dirty_next = cl->dirty_prev = NULL;
    cl->dirty_q = 0;
}

void client_mark_quit(client_t *cl) {
    cl->quitting = 1;
    if (cl->dead_q || (cl->fd < 0 && !cl->detached_at) || !cl->srv) return; /* a detached always-on client is torn down like a connection */
    cl->dead_q = 1;
    cl->dead_next = cl->srv->dead_head;
    cl->srv->dead_head = cl;
}

client_t *client_new(int fd, struct server *srv) {
    client_t *cl = calloc(1, sizeof *cl);
    if (!cl) return NULL;
    cl->fd = fd;
    cl->srv = srv;
    cl->class_idx = -1; /* calloc's 0 would mean "class 0" */
    cl->signon_time = cl->last_activity = cl->last_msg = time(NULL);
    cl->sbuf_cap = 4096;
    cl->sbuf = malloc(cl->sbuf_cap);
    cl->rbuf_cap = RBUF_START;
    cl->rbuf = malloc(cl->rbuf_cap);
    if (!cl->sbuf || !cl->rbuf) { free(cl->sbuf); free(cl->rbuf); free(cl); return NULL; }
    return cl;
}

/* Ends a TLS session with one close_notify, so the peer sees a clean close and not OpenSSL 3's "unexpected eof",
 * then frees it. Not waited for: the socket is non-blocking and about to close. Nothing is sent when the handshake
 * never finished or the connection already failed (the I/O wrappers set quiet shutdown on a fatal error). The fd
 * must still be open. */
void tls_close(SSL *ssl) {
    if (!ssl) return;
    if (SSL_is_init_finished(ssl)) {
        ERR_clear_error();
        (void)SSL_shutdown(ssl);
        ERR_clear_error();
    }
    SSL_free(ssl);
}

void client_free(client_t *cl) {
    if (!cl) return;
    chan_node_t *n = cl->channels;
    while (n) { chan_node_t *next = n->next; free(n); n = next; }
    tls_close(cl->ssl);
    free(cl->sbuf);
    free(cl->rbuf);
    free(cl->ml);
    free(cl->label_buf);
    if (cl->srv && (cl->n_monitor || cl->n_watch)) server_watch_index_drop(cl->srv, cl); /* a path that skipped server_remove_client */
    free(cl->monitor); free(cl->watch); free(cl->silence); free(cl->accept);
    if (cl->auth_tmp) { OPENSSL_cleanse(cl->auth_tmp, sizeof *cl->auth_tmp); free(cl->auth_tmp); } /* e.g. a PASS never tried (gone before registering) */
    free(cl->ws_in);
    free(cl->ws_out);
    free(cl->resume_chans);
    free(cl->avatar);
    free(cl->meta_subs);
    free(cl);
}

static const size_t AUTHTMP_MAX[AUTHTMP_N] = {255}; /* less the NUL */

const char *client_auth_get(const client_t *cl, int field) {
    return cl->auth_tmp ? cl->auth_tmp->v[field] : "";
}

void client_auth_clear(client_t *cl, int field) {
    struct auth_tmp *a = cl->auth_tmp;
    if (!a) return;
    OPENSSL_cleanse(a->v[field], sizeof a->v[field]);
    for (int i = 0; i < AUTHTMP_N; i++) if (a->v[i][0]) return;
    free(a); /* every field empty (and wiped) */
    cl->auth_tmp = NULL;
}

void client_auth_set(client_t *cl, int field, const char *value) {
    if (!value[0]) { client_auth_clear(cl, field); return; }
    if (!cl->auth_tmp) {
        cl->auth_tmp = calloc(1, sizeof *cl->auth_tmp);
        if (!cl->auth_tmp) return;
    }
    snprintf(cl->auth_tmp->v[field], AUTHTMP_MAX[field] + 1, "%s", value);
}

void *client_list_grow(void *list, int n, size_t elem) {
    if (list && (n < 4 || (n & (n - 1)))) return list; /* room left: capacity is 4, then the next power of two */
    return realloc(list, elem * (size_t)(n < 4 ? 4 : n * 2));
}

void *client_buf_shrink(void *buf, size_t len, size_t *cap, size_t above, size_t keep) {
    if (len > 0 || *cap <= above) return buf;
    if (keep == 0) { free(buf); *cap = 0; return NULL; }
    void *nb = realloc(buf, keep);
    if (!nb) return buf;
    *cap = keep;
    return nb;
}

void *client_list_idle(void *list, int n) {
    if (n > 0) return list;
    free(list);
    return NULL;
}

unsigned client_umode_bit(char c) {
    switch (c) {
        case 'i': return UMODE_I;        case 'w': return UMODE_W;          case 'd': return UMODE_DEAF;
        case 'T': return UMODE_D;        case 's': return UMODE_S;          case 'Z': return UMODE_SECUREONLY;
        case 'p': return UMODE_P;        case 'I': return UMODE_HIDEIDLE;   case 'R': return UMODE_REGONLY;
        case 'D': return UMODE_NOPM;     case 'B': return UMODE_B;          case 'g': return UMODE_G;
        case 'H': return UMODE_H;        case 'q': return UMODE_Q;          case 'W': return UMODE_WHOISNOTE;
        case 'F': return UMODE_FARCONN;
        default:  return 0;
    }
}

void client_mode_string(const client_t *cl, char *out, size_t outsz) {
    char modestr[32] = "+";
    size_t p = 1;
    if (cl->umodes & UMODE_I) modestr[p++] = 'i';
    if (cl->umodes & UMODE_W) modestr[p++] = 'w';
    if (cl->umodes & UMODE_DEAF) modestr[p++] = 'd';
    if (cl->umodes & UMODE_D) modestr[p++] = 'T';
    if (cl->umodes & UMODE_S) modestr[p++] = 's';
    if (cl->umodes & UMODE_O) modestr[p++] = 'o';
    if (cl->umodes & UMODE_Z) modestr[p++] = 'z';
    if (cl->umodes & UMODE_SECUREONLY) modestr[p++] = 'Z';
    if (cl->umodes & UMODE_X) modestr[p++] = 'x';
    if (cl->umodes & UMODE_WHOISNOTE) modestr[p++] = 'W';
    if (cl->umodes & UMODE_FARCONN) modestr[p++] = 'F';
    if (cl->umodes & UMODE_R) modestr[p++] = 'r';
    if (cl->umodes & UMODE_P) modestr[p++] = 'p';
    if (cl->umodes & UMODE_HIDEIDLE) modestr[p++] = 'I';
    if (cl->umodes & UMODE_H) modestr[p++] = 'H';
    if (cl->umodes & UMODE_Q) modestr[p++] = 'q';
    if (cl->umodes & UMODE_REGONLY) modestr[p++] = 'R';
    if (cl->umodes & UMODE_NOPM) modestr[p++] = 'D';
    if (cl->umodes & UMODE_B) modestr[p++] = 'B';
    if (cl->umodes & UMODE_G) modestr[p++] = 'g';
    modestr[p] = '\0';
    snprintf(out, outsz, "%s", modestr);
}

void client_prefix(const client_t *cl, char *out, size_t outsz) {
    const char *nick = cl->nick[0] ? cl->nick : "*";
    const char *host = cl->host[0] ? cl->host : "*";
    if (cl->ident_confirmed) {
        /* A real identd answered -- cl->user is authoritative, no "~"
         * self-provided-ident marker (matches every other ircd's ident
         * convention: the tilde means "unconfirmed", not "confirmed"). */
        snprintf(out, outsz, "%s!%s@%s", nick, cl->user, host);
    } else {
        irc_prefix_for(out, outsz, nick, cl->user, host);
    }
}

const char *client_ident(const client_t *cl) {
    static char buf[4][USERLEN + 2];
    static unsigned k;
    char *b = buf[k++ & 3];
    irc_ident_for(b, sizeof buf[0], cl->user, cl->ident_confirmed);
    return b;
}

void client_send(client_t *cl, const char *line) {
    if (cl->quitting) return;
    if (strncmp(line, "ERROR ", 6) == 0) cl->error_sent = 1;
    if (cl->fd < 0) {
        /* service pseudo-client (see link.h): no real socket, forward the
         * already-built line (its sender prefix is already in it) to the
         * link peer verbatim -- no separate wire encoding needed. */
        if (cl->link_conn) link_forward_line(cl->link_conn, line);
        return;
    }
    if (cl->label_capture) { /* held until client_label_end decides how to label it */
        size_t l = strlen(line);
        if (cl->label_len + l + 1 > 65536) { /* absurd reply volume: stop labeling, release what we hold unlabeled */
            cl->label_capture = 0;
            if (cl->label_buf) {
                char *p = cl->label_buf, *end = cl->label_buf + cl->label_len;
                while (p < end) { char *nl = memchr(p, '\n', (size_t)(end - p)); if (!nl) break; *nl = '\0'; client_send(cl, p); p = nl + 1; }
            }
            cl->label_len = 0; cl->label_lines = 0;
            cl->label_buf = client_buf_shrink(cl->label_buf, 0, &cl->label_cap, 8192, 0);
        } else {
            if (cl->label_len + l + 1 > cl->label_cap) {
                size_t cap = cl->label_cap ? cl->label_cap : 1024;
                while (cap < cl->label_len + l + 1) cap *= 2;
                char *nb = realloc(cl->label_buf, cap);
                if (!nb) { client_mark_quit(cl); return; }
                cl->label_buf = nb; cl->label_cap = cap;
            }
            memcpy(cl->label_buf + cl->label_len, line, l);
            cl->label_len += l;
            cl->label_buf[cl->label_len++] = '\n';
            cl->label_lines++;
            return;
        }
    }
    /* IRCv3 server-time: every outgoing line gets a time= tag once negotiated -- same single choke point as
     * Client.send in the Python daemon. The tag is spliced in while copying into the send queue (no scratch
     * copy of the line per recipient: a channel message hits this once per member). */
    char tag[48];
    size_t at = 0, tl = 0, len = strlen(line);
    if (len >= IRC_LINE_SZ) { /* LINELEN: 512 bytes with CR LF, tags aside. A client that keeps to it would take the rest for a line of its own */
        const char *sp = line[0] == '@' ? strchr(line, ' ') : NULL;
        size_t tags = sp ? (size_t)(sp + 1 - line) : 0;
        len = tags + (size_t)irc_cut(line + tags, IRC_LINE_SZ - 1);
    }
    if (cl->caps & CAP_SERVER_TIME) tl = irc_time_tag_insert(line, tag, sizeof tag, &at);

    size_t total = len + tl + 2, pending = client_sendq_len(cl);
    if (pending + total > (cl->sendq_max ? cl->sendq_max : (size_t)SENDQ_MAX)) {
        client_mark_quit(cl);
        cl->soft_quit = 1;
        snprintf(cl->quit_reason, sizeof cl->quit_reason, "SendQ exceeded");
        return;
    }
    cl->msgs_out++;
    if (cl->srv) cl->srv->traffic.cl_mout++;
    if (cl->sbuf_len + total > cl->sbuf_cap) {
        if (cl->sbuf_off) { /* reclaim what the socket already took before growing */
            memmove(cl->sbuf, cl->sbuf + cl->sbuf_off, pending);
            cl->sbuf_len = pending;
            cl->sbuf_off = 0;
        }
        if (cl->sbuf_len + total > cl->sbuf_cap) {
            size_t newcap = cl->sbuf_cap * 2;
            while (newcap < cl->sbuf_len + total) newcap *= 2;
            char *nb = realloc(cl->sbuf, newcap);
            if (!nb) { client_mark_quit(cl); return; }
            cl->sbuf = nb;
            cl->sbuf_cap = newcap;
        }
    }
    char *d = cl->sbuf + cl->sbuf_len;
    memcpy(d, line, at);
    memcpy(d + at, tag, tl);
    memcpy(d + at + tl, line + at, len - at);
    d += len + tl;
    *d++ = '\r';
    *d = '\n';
    if (pending == 0) client_mark_dirty(cl);
    cl->sbuf_len += total;
}

/* The parting ERROR of a connection being closed: client_send drops lines for a quitting client. Not marked dirty
 * (close_client writes it at once, then frees the client); a failed append can't requeue it, dead_q stays set. */
void client_send_closing(client_t *cl, const char *line) {
    int q = cl->quitting;
    cl->quitting = 0;
    client_send(cl, line);
    cl->quitting = q;
    client_unmark_dirty(cl);
}

void client_reply(client_t *cl, const char *code, const char **params, int nparams, const char *trailing) {
    const char *target = cl->nick[0] ? cl->nick : "*";
    const char *allparams[IRC_MAX_PARAMS];
    allparams[0] = target;
    int n = 1;
    for (int i = 0; i < nparams && n < IRC_MAX_PARAMS; i++) allparams[n++] = params[i];

    char out[1024];
    const char *srvname = (cl->srv && cl->srv->cfg.server.name[0]) ? cl->srv->cfg.server.name : "server";
    irc_build(out, sizeof out, NULL, 0, srvname, code, allparams, n, trailing);
    if (cl->remote) netsync_push(cl->srv, cl, out); /* a user on another server (KNOCK, a remote WHOIS/VERSION...): over the link */
    else client_send(cl, out);
}

/* At most max_msgs lines per window. A client that started a multiline message may finish it: we advertise ML_MAX_LINES, more than the
 * default limit, and clients send them at once. Its lines count like any other, and those over the limit are carried into the next
 * windows, so one message's worth is all it ever gains: over time the limit is the same for everyone. */
int client_flood_ok(client_t *cl, int max_msgs, double window_seconds) {
    time_t now = time(NULL);
    double dt = difftime(now, cl->flood_window_start);
    if (dt < 0) dt = window_seconds; /* the clock was set back: this window would never end */
    if (cl->flood_window_start == 0 || dt >= window_seconds) {
        for (double w = window_seconds; cl->flood_count > 0 && w <= dt; w += window_seconds) cl->flood_count -= max_msgs;
        if (cl->flood_count < 0) cl->flood_count = 0;
        cl->flood_window_start = now;
        if (!cl->flood_count && !cl->ml) cl->flood_ml = 0; /* all paid back */
    }
    cl->flood_count++;
    return cl->flood_count <= max_msgs + (cl->flood_ml ? ML_MAX_LINES + 2 : 0); /* 2: BATCH + and BATCH - */
}

const char *client_invite_key(client_t *cl) {
    if (!cl->invite_key[0]) snprintf(cl->invite_key, sizeof cl->invite_key, "c%llu", (unsigned long long)cl->conn_id);
    return cl->invite_key;
}

void client_label_begin(client_t *cl, const char *label) {
    snprintf(cl->label, sizeof cl->label, "%s", label);
    cl->label_capture = 1;
    cl->label_len = 0;
    cl->label_lines = 0;
}

/* Prefixes `line` with one extra message tag ("k=v"), merging into any existing tag section. */
static void line_add_tag(const char *tag, const char *line, char *out, size_t outsz) {
    if (line[0] == '@') snprintf(out, outsz, "@%s;%s", tag, line + 1);
    else snprintf(out, outsz, "@%s %s", tag, line);
}

static int has_batch_tag(const char *line) {
    if (line[0] != '@') return 0;
    const char *sp = strchr(line, ' '), *b = strstr(line, ";batch=");
    return strncmp(line, "@batch=", 7) == 0 || (b && sp && b < sp);
}

void client_label_end(client_t *cl) {
    if (!cl->label_capture) return; /* overflowed and already released (and shrunk) */
    cl->label_capture = 0;
    if (cl->label_defer) { /* answered later, under label_pending */
        cl->label_defer = 0;
        if (cl->label_lines == 0) return;
    }
    const char *srvname = (cl->srv && cl->srv->cfg.server.name[0]) ? cl->srv->cfg.server.name : "server";
    /* Render "label=<escaped>" once, using irc_build's tag escaping. */
    irc_tag_t lt = {"label", cl->label};
    char tmp[200];
    irc_build(tmp, sizeof tmp, &lt, 1, NULL, "X", NULL, 0, NULL);
    char *sp = strchr(tmp, ' ');
    if (sp) *sp = '\0';
    const char *labeltag = tmp + 1; /* skip '@' */
    char out[1700];
    if (cl->label_lines == 0) {
        const char *p[1] = {NULL};
        char bare[200];
        irc_build(bare, sizeof bare, NULL, 0, srvname, "ACK", p, 0, NULL);
        line_add_tag(labeltag, bare, out, sizeof out);
        client_send(cl, out);
    } else if (cl->label_lines == 1) {
        char *nl = memchr(cl->label_buf, '\n', cl->label_len);
        if (nl) *nl = '\0';
        line_add_tag(labeltag, cl->label_buf, out, sizeof out);
        client_send(cl, out);
    } else {
        static unsigned long seq = 0;
        char bid[24], tagb[40], start[300];
        snprintf(bid, sizeof bid, "lr%lu", ++seq);
        const char *bp[] = {"+", "labeled-response"};
        char plus[40];
        snprintf(plus, sizeof plus, "+%s", bid);
        bp[0] = plus;
        irc_build(start, sizeof start, NULL, 0, srvname, "BATCH", bp, 2, NULL);
        line_add_tag(labeltag, start, out, sizeof out);
        client_send(cl, out);
        snprintf(tagb, sizeof tagb, "batch=%s", bid);
        char *p = cl->label_buf, *end = cl->label_buf + cl->label_len;
        while (p < end) {
            char *nl = memchr(p, '\n', (size_t)(end - p));
            if (!nl) break;
            *nl = '\0';
            /* A line inside a nested batch (CHATHISTORY, multiline echo) keeps only its own batch tag -- that batch's
             * opening BATCH line is the one that joins this labeled-response batch. */
            if (has_batch_tag(p)) client_send(cl, p);
            else { line_add_tag(tagb, p, out, sizeof out); client_send(cl, out); }
            p = nl + 1;
        }
        char minus[40], endl[300];
        snprintf(minus, sizeof minus, "-%s", bid);
        const char *ep[] = {minus};
        irc_build(endl, sizeof endl, NULL, 0, srvname, "BATCH", ep, 1, NULL);
        client_send(cl, endl);
    }
    cl->label_len = 0;
    cl->label_lines = 0;
    cl->label_buf = client_buf_shrink(cl->label_buf, 0, &cl->label_cap, 8192, 0);
}
