#include "metadata.h"
#include "netsync.h"
#include "xline.h"
#include "classes.h"
#include "net.h"

#include "channel.h"
#include "client.h"
#include "cmd.h"
#include "config.h"
#include "crypto.h"
#include "link.h"
#include "log.h"
#include "proto.h"
#include "server.h"
#include "spam.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

/* --- identity ---------------------------------------------------------------------------------------------- */

static const char B36[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";

void netsync_default_sid(const char *name, char *out) {
    unsigned long h = 5381;
    for (const unsigned char *p = (const unsigned char *)name; *p; p++) h = h * 33 + *p;
    out[0] = (char)('0' + h % 10);
    out[1] = B36[(h / 10) % 36];
    out[2] = B36[(h / 360) % 36];
    out[3] = '\0';
}

/* A digit, then two of [0-9A-Z]: the shape every SID-prefixed UID and routing decision relies on. */
int netsync_valid_sid(const char *sid) {
    if (strlen(sid) != SID_LEN || !isdigit((unsigned char)sid[0])) return 0;
    for (int k = 1; k < SID_LEN; k++) if (!isdigit((unsigned char)sid[k]) && !(sid[k] >= 'A' && sid[k] <= 'Z')) return 0;
    return 1;
}

netserver_t *netsync_find_sid(server_t *srv, const char *sid) {
    netserver_t *s;
    HASH_FIND_STR(srv->servers, sid, s);
    return s;
}

netserver_t *netsync_find_name(server_t *srv, const char *name) {
    netserver_t *s, *tmp;
    HASH_ITER(hh, srv->servers, s, tmp) if (strcasecmp(s->name, name) == 0) return s;
    return NULL;
}

int netsync_is_behind(const netserver_t *s, const netserver_t *ancestor) {
    for (; s; s = s->uplink) if (s == ancestor) return 1;
    return 0;
}

void netsync_init(server_t *srv) {
    if (srv->self_srv) return;
    netserver_t *me = calloc(1, sizeof *me);
    if (!me) return;
    snprintf(me->name, sizeof me->name, "%s", srv->cfg.server.name);
    if (srv->cfg.server.sid[0]) snprintf(me->sid, sizeof me->sid, "%s", srv->cfg.server.sid);
    else netsync_default_sid(me->name, me->sid);
    snprintf(me->desc, sizeof me->desc, "%s", srv->cfg.server.network);
    me->synced = 1;
    HASH_ADD_STR(srv->servers, sid, me);
    srv->self_srv = me;
}

void netsync_free(server_t *srv) {
    netserver_t *s, *tmp;
    HASH_ITER(hh, srv->servers, s, tmp) { HASH_DEL(srv->servers, s); free(s); }
    srv->self_srv = NULL;
}

void netsync_assign_uid(server_t *srv, client_t *cl) {
    if (cl->uid[0] || !srv->self_srv) return;
    unsigned long n = ++srv->uid_counter;
    char tail[7] = "000000";
    for (int i = 5; i >= 0; i--) { tail[i] = B36[n % 36]; n /= 36; }
    snprintf(cl->uid, sizeof cl->uid, "%s%s", srv->self_srv->sid, tail);
    cl->nserver = srv->self_srv;
    srv->self_srv->n_users++;
    HASH_ADD(hh_uid, srv->by_uid, uid, strlen(cl->uid), cl);
}

client_t *netsync_find_uid(server_t *srv, const char *uid) {
    client_t *cl;
    HASH_FIND(hh_uid, srv->by_uid, uid, strlen(uid), cl);
    return cl;
}

const char *netsync_server_name_of(server_t *srv, const client_t *cl) {
    return (cl->nserver && cl->remote) ? cl->nserver->name : srv->cfg.server.name;
}

const char *netsync_server_name_shown(server_t *srv, const client_t *viewer, const client_t *u) {
    if (srv->cfg.privacy.hide_server_name[0] && !(viewer->umodes & UMODE_O)) return srv->cfg.privacy.hide_server_name;
    return netsync_server_name_of(srv, u);
}

int netsync_has_links(const server_t *srv) {
    for (const link_conn_t *lc = srv->links; lc; lc = lc->next)
        if (lc->authenticated && lc->is_server && !lc->closing) return 1;
    return 0;
}

/* --- low-level send helpers ---------------------------------------------------------------------------------- */

static void send_link(link_conn_t *lc, const char *line) {
    if (lc && lc->authenticated && lc->is_server && !lc->closing) link_forward_line(lc, line);
}

/* To every server link except `except` (the one a message arrived on) -- flooding along the tree. */
static void flood(server_t *srv, const link_conn_t *except, const char *line) {
    for (link_conn_t *lc = srv->links; lc; lc = lc->next)
        if (lc != except) send_link(lc, line);
}

static void route_to(server_t *srv, const netserver_t *dest, const char *line) {
    (void)srv;
    if (dest && dest->route) send_link(dest->route, line);
}

static const char *self_sid(const server_t *srv) { return srv->self_srv->sid; }

/* "[~&@%+]" prefixes for a member rank, all of them, as used in SJOIN member lists. */
static void rank_prefix_all(int rank, char *out) { channel_rank_prefix(rank, 1, out); }

static int rank_from_prefix(const char **p) {
    int rank = 0;
    for (;; (*p)++) {
        switch (**p) {
            case '~': rank |= RANK_OWNER | RANK_OP; break;
            case '&': rank |= RANK_ADMIN | RANK_OP; break;
            case '@': rank |= RANK_OP; break;
            case '%': rank |= RANK_HALFOP; break;
            case '+': rank |= RANK_VOICE; break;
            default: return rank;
        }
    }
}

static const struct { char letter; unsigned bit; } UMODE_MAP[] = {
    {'i', UMODE_I}, {'w', UMODE_W}, {'d', UMODE_DEAF}, {'T', UMODE_D}, {'s', UMODE_S}, {'o', UMODE_O}, {'Z', UMODE_Z}, {'X', UMODE_SECUREONLY}, /* wire letters: older servers know Z as TLS (users see z) */ {'r', UMODE_R}, {'p', UMODE_P},
    {'I', UMODE_HIDEIDLE}, {'H', UMODE_H}, {'q', UMODE_Q}, {'R', UMODE_REGONLY}, {'D', UMODE_NOPM}, {'B', UMODE_B}, {'g', UMODE_G}, {'x', UMODE_X}, {'W', UMODE_WHOISNOTE}, {'F', UMODE_FARCONN},
};

/* "+iw" (plus 'S' for a service pseudo-client) <-> bits. */
static void umodes_to_string(const client_t *cl, char *out, size_t outsz) {
    size_t n = 0;
    out[n++] = '+';
    for (size_t i = 0; i < sizeof UMODE_MAP / sizeof UMODE_MAP[0] && n + 2 < outsz; i++)
        if (cl->umodes & UMODE_MAP[i].bit) out[n++] = UMODE_MAP[i].letter;
    if (cl->is_service && n + 2 < outsz) out[n++] = 'S';
    out[n] = '\0';
}

static unsigned umodes_from_string(const char *s, int *service) {
    unsigned bits = 0;
    *service = 0;
    for (; *s; s++) {
        if (*s == 'S') { *service = 1; continue; }
        for (size_t i = 0; i < sizeof UMODE_MAP / sizeof UMODE_MAP[0]; i++)
            if (UMODE_MAP[i].letter == *s) bits |= UMODE_MAP[i].bit;
    }
    return bits;
}

/* --- burst ------------------------------------------------------------------------------------------------- */

static void send_uid_line(server_t *srv, link_conn_t *to, const client_t *u) {
    (void)srv;
    char modes[40], hop[8], ts[24], line[1100];
    umodes_to_string(u, modes, sizeof modes);
    snprintf(hop, sizeof hop, "%d", u->nserver ? u->nserver->hop + 1 : 1);
    snprintf(ts, sizeof ts, "%ld", u->nick_ts);
    const char *p[] = {u->nick, hop, ts, modes, u->user, u->host, u->realhost, u->ip, u->uid,
                       u->account[0] ? u->account : "*", u->ident_confirmed ? "1" : "0"};
    irc_build(line, sizeof line, NULL, 0, u->nserver->sid, "UID", p, 11, u->realname);
    send_link(to, line);
    if (u->certfp[0]) { /* services need it for SASL EXTERNAL / NickServ CERT, wherever they are */
        irc_build(line, sizeof line, NULL, 0, u->uid, "CERTFP", (const char *[]){u->certfp}, 1, NULL);
        send_link(to, line);
    }
    if (u->is_away) {
        irc_build(line, sizeof line, NULL, 0, u->uid, "AWAY", NULL, 0, u->away);
        send_link(to, line);
    }
    if (u->avatar) {
        irc_build(line, sizeof line, NULL, 0, u->uid, "METADATA", (const char *[]){"avatar"}, 1, u->avatar);
        send_link(to, line);
    }
    if (u->detached_at || u->remote_detached) { /* an always-on session with no connection: resumable from anywhere */
        irc_build(line, sizeof line, NULL, 0, u->uid, "DETACH", (const char *[]){"1"}, 1, NULL);
        send_link(to, line);
    }
}

static int server_hop_cmp(const void *a, const void *b) {
    return (*(netserver_t *const *)a)->hop - (*(netserver_t *const *)b)->hop;
}

/* The link verb of a network-wide line type: G-lines and SHUNs always, Z-lines and ELINEs when set with GLOBAL. NULL for K. */
static const char *line_verb(char type) {
    return type == 'G' ? "GLINE" : type == 'S' ? "SHUN" : type == 'Z' ? "GZLINE" : type == 'E' ? "GELINE" : NULL;
}

/* Everything we know that isn't already on `lc`'s side of the network. */
static void send_burst(server_t *srv, link_conn_t *lc) {
    char line[1200];
    /* 1. servers, parents before children */
    netserver_t *list[256];
    int n = 0;
    netserver_t *s, *tmp;
    HASH_ITER(hh, srv->servers, s, tmp)
        if (s != srv->self_srv && s->route != lc && n < 256) list[n++] = s;
    qsort(list, (size_t)n, sizeof list[0], server_hop_cmp);
    for (int i = 0; i < n; i++) {
        char hop[8];
        snprintf(hop, sizeof hop, "%d", list[i]->hop + 1);
        const char *p[] = {list[i]->name, hop, list[i]->sid};
        irc_build(line, sizeof line, NULL, 0, list[i]->uplink->sid, "SERVER", p, 3, list[i]->desc);
        send_link(lc, line);
    }
    /* 2. users */
    client_t *u, *utmp;
    HASH_ITER(hh, srv->users, u, utmp) {
        if (!u->uid[0] || !u->nserver || u->nserver->route == lc) continue;
        send_uid_line(srv, lc, u);
    }
    /* 3. channels: modes, members, lists, topic */
    channel_t *c, *ctmp;
    HASH_ITER(hh, srv->channels, c, ctmp) {
        int ours = 0;
        member_t *m, *mt;
        HASH_ITER(hh, c->members, m, mt) if (!m->client->nserver || m->client->nserver->route != lc) ours++;
        /* No member of ours: they are all on their side, and it has the channel. But an empty +P one goes too -- a server that didn't know
         * it made a new channel for its first user, who walked past +i and the key there and had ops only that server saw. */
        if (!ours && (c->members || !(c->modes & CMODE_PERM))) continue;
        char ts[24], modestr[360];
        snprintf(ts, sizeof ts, "%ld", (long)c->created);
        channel_modes_string(c, modestr, sizeof modestr);
        char *margs[10];
        int nm = 0;
        char *save = NULL;
        for (char *t = strtok_r(modestr, " ", &save); t && nm < 10; t = strtok_r(NULL, " ", &save)) margs[nm++] = t;
        /* members, in chunks that keep each line well under the link line limit */
        char members[600] = "";
        member_t *mm, *mtmp;
        HASH_ITER(hh, c->members, mm, mtmp) {
            if (!mm->client->uid[0] || (mm->client->nserver && mm->client->nserver->route == lc)) continue;
            char tok[24], pre[8];
            rank_prefix_all(mm->rank, pre);
            snprintf(tok, sizeof tok, "%s%s", pre, mm->client->uid);
            if (strlen(members) + strlen(tok) + 2 >= sizeof members) {
                const char *p[14] = {ts, c->name};
                for (int i = 0; i < nm; i++) p[2 + i] = margs[i];
                irc_build(line, sizeof line, NULL, 0, self_sid(srv), "SJOIN", p, 2 + nm, members);
                send_link(lc, line);
                members[0] = '\0';
            }
            if (members[0]) strncat(members, " ", sizeof members - strlen(members) - 1);
            strncat(members, tok, sizeof members - strlen(members) - 1);
        }
        if (members[0] || !ours) {
            const char *p[14] = {ts, c->name};
            for (int i = 0; i < nm; i++) p[2 + i] = margs[i];
            irc_build(line, sizeof line, NULL, 0, self_sid(srv), "SJOIN", p, 2 + nm, members);
            send_link(lc, line);
        }
        masklist_t *lists[3] = {&c->bans, &c->exceptions, &c->invex};
        const char *letters[3] = {"b", "e", "I"};
        for (int li = 0; li < 3; li++) {
            char masks[700] = "";
            for (int i = 0; i < lists[li]->n; i++) {
                const char *mk = lists[li]->masks[i];
                if (strlen(masks) + strlen(mk) + 2 >= sizeof masks) {
                    const char *p[] = {ts, c->name, letters[li]};
                    irc_build(line, sizeof line, NULL, 0, self_sid(srv), "BMASK", p, 3, masks);
                    send_link(lc, line);
                    masks[0] = '\0';
                }
                if (masks[0]) strncat(masks, " ", sizeof masks - strlen(masks) - 1);
                strncat(masks, mk, sizeof masks - strlen(masks) - 1);
            }
            if (masks[0]) {
                const char *p[] = {ts, c->name, letters[li]};
                irc_build(line, sizeof line, NULL, 0, self_sid(srv), "BMASK", p, 3, masks);
                send_link(lc, line);
            }
        }
        if (c->topic[0]) {
            char tts[24];
            snprintf(tts, sizeof tts, "%ld", (long)c->topic_time);
            const char *p[] = {c->name, tts, c->topic_setter[0] ? c->topic_setter : "*"};
            irc_build(line, sizeof line, NULL, 0, self_sid(srv), "TB", p, 3, c->topic);
            send_link(lc, line);
        }
    }
    /* 4. global lines */
    for (kline_entry_t *k = srv->klines; k; k = k->next) {
        const char *verb = line_verb(k->line_type[0]);
        if (!verb || ((k->line_type[0] == 'Z' || k->line_type[0] == 'E') && !k->global)) continue; /* a plain Z/E-line is this server's */
        char exp[24];
        snprintf(exp, sizeof exp, "%ld", (long)k->expires_at);
        const char *p[] = {k->mask, k->set_by, exp};
        irc_build(line, sizeof line, NULL, 0, self_sid(srv), verb, p, 3, k->reason);
        send_link(lc, line);
    }
    /* 4b. Q-lines, RESVs and X-lines */
    for (xline_t *x = srv->xlines; x; x = x->next) {
        char exp[24], t[2] = {x->type, 0};
        snprintf(exp, sizeof exp, "%ld", (long)x->expires_at);
        irc_build(line, sizeof line, NULL, 0, self_sid(srv), "XLN", (const char *[]){t, x->mask, x->set_by, exp}, 4, x->reason);
        send_link(lc, line);
    }
    /* 5. global spam rules (ours, then every other server's we hold) */
    spam_burst(srv, lc);
    classes_burst(srv, lc);
    irc_build(line, sizeof line, NULL, 0, self_sid(srv), "EOB", NULL, 0, NULL);
    send_link(lc, line);
}

/* CLOAK=: a keyed hash of host_masking_secret (never the secret), so two servers can tell whether they cloak alike;
 * "none" when it is unset (a random key per run). */
static void cloak_check_token(server_t *srv, char *out, size_t outsz) {
    if (!srv->cfg.security.host_masking_secret[0]) { snprintf(out, outsz, "none"); return; }
    crypto_hmac_hex(srv->cloak_secret, "sekurircd-link-cloak-check", out, outsz, 8);
}

/* SERVICES=: where this side of the network runs its services daemon ("none"), so two halves that each have one find
 * out at CAPAB, before the burst makes their bots collide. */
static const char *services_home(server_t *srv) {
    client_t *u, *tmp;
    HASH_ITER(hh, srv->users, u, tmp)
        if (u->is_service) return u->remote ? netsync_server_name_of(srv, u) : srv->cfg.server.name;
    return "none";
}

/* CLOAKFMT=: a hash of how cloaks are built besides the secret (format, token bytes, kept labels, IP ranges), so two
 * servers with the same secret but different settings still find out. Older peers send none and aren't checked. */
static void cloak_fmt_token(server_t *srv, char *out, size_t outsz) {
    const cfg_security_t *c = &srv->cfg.security;
    char recipe[CFG_STR + 64];
    snprintf(recipe, sizeof recipe, "%s|%d|%d|%d", c->host_masking_format, c->host_masking_token_bytes, c->host_masking_keep_labels,
             c->host_masking_ip_ranges);
    crypto_hmac_hex("sekurircd-link-cloak-format", recipe, out, outsz, 8);
}

void netsync_capab_line(server_t *srv, char *out, size_t outsz) {
    char ver[96], cloak[24], fmt[24];
    server_software_version(srv, ver, sizeof ver);
    cloak_check_token(srv, cloak, sizeof cloak);
    cloak_fmt_token(srv, fmt, sizeof fmt);
    snprintf(out, outsz, "CAPAB :SEKURNET PROTO=%d MINPROTO=%d VERSION=%s CLOAK=%s CLOAKFMT=%s SERVICES=%s", NETSYNC_PROTO, NETSYNC_PROTO_MIN,
             ver, cloak, fmt, services_home(srv));
}

/* Never refuses: the burst's collision rules keep the older daemon and drop the other one; this names both early. */
static void services_check_peer(server_t *srv, link_conn_t *lc, const char *name) {
    const char *c = strstr(lc->peer_capab, "SERVICES=");
    char theirs[130] = "";
    if (c) sscanf(c + 9, "%129s", theirs);
    const char *ours = services_home(srv);
    if (!theirs[0] || !strcmp(theirs, "none") || !strcmp(ours, "none")) return;
    char m[500];
    snprintf(m, sizeof m, "Link with %s: both sides run a services daemon (ours on %s, theirs on %s) -- a network needs exactly one, "
             "next to the hub; the newer one will be disconnected", name, ours, theirs);
    log_error("netsync", "%s", m);
    server_notify_opers(srv, m);
}

/* Warn (never refuse: the link itself works) when cloaks won't match across this link. Older peers send no CLOAK=. */
static void cloak_check_peer(server_t *srv, link_conn_t *lc, const char *name) {
    const char *c = strstr(lc->peer_capab, "CLOAK=");
    if (!c || !srv->cfg.security.host_masking) return;
    char theirs[24] = "", ours[24], m[400];
    sscanf(c + 6, "%23s", theirs);
    cloak_check_token(srv, ours, sizeof ours);
    if (strcmp(ours, "none") == 0 || strcmp(theirs, "none") == 0)
        snprintf(m, sizeof m, "Link with %s: %s has no [security] host_masking_secret, so its cloaks change on every restart "
                 "and differ from the other servers' -- set the same secret on every server", name,
                 strcmp(ours, "none") == 0 ? "this server" : name);
    else if (strcmp(ours, theirs) != 0)
        snprintf(m, sizeof m, "Link with %s: its [security] host_masking_secret differs from ours, so the same user gets a "
                 "different cloak on each server (and can dodge a cloak ban by switching) -- set the same secret on both", name);
    else {
        const char *f = strstr(lc->peer_capab, "CLOAKFMT=");
        char tf[24] = "", of[24];
        if (f) sscanf(f + 9, "%23s", tf);
        cloak_fmt_token(srv, of, sizeof of);
        if (!tf[0] || strcmp(tf, of) == 0) return;
        snprintf(m, sizeof m, "Link with %s: its cloak settings (host_masking_format, _token_bytes, _keep_labels, _ip_ranges) differ "
                 "from ours, so the same user gets a different cloak on each server and cloak bans and G-lines miss on one side "
                 "-- set them the same on every server", name);
    }
    log_warn("netsync", "%s", m);
    server_notify_opers(srv, m);
}

static int capab_int(const char *capab, const char *key, int dflt) {
    const char *p = strstr(capab, key);
    return p ? atoi(p + strlen(key)) : dflt;
}

int netsync_check_peer(server_t *srv, link_conn_t *lc, const char *name) {
    int proto = capab_int(lc->peer_capab, "PROTO=", 1), minproto = capab_int(lc->peer_capab, "MINPROTO=", 1);
    char theirs[96] = "an unknown version (older than version reporting)", ours[96], m[400];
    const char *v = strstr(lc->peer_capab, "VERSION=");
    if (v) sscanf(v + 8, "%95s", theirs);
    server_software_version(srv, ours, sizeof ours);
    if (proto < NETSYNC_PROTO_MIN || minproto > NETSYNC_PROTO) {
        snprintf(m, sizeof m, "Link with %s refused: it runs %s (link protocol %d, needs >= %d), we run %s (protocol %d, need >= %d)",
                 name, theirs, proto, minproto, ours, NETSYNC_PROTO, NETSYNC_PROTO_MIN);
        log_error("netsync", "%s", m);
        server_notify_opers(srv, m);
        return -1;
    }
    cloak_check_peer(srv, lc, name);
    services_check_peer(srv, lc, name);
    if (v && strcmp(theirs, ours) == 0) {
        log_info("netsync", "%s runs the same version (%s)", name, ours);
        return 0;
    }
    snprintf(m, sizeof m, "Link with %s: it runs %s, we run %s -- compatible (link protocol %d)%s", name, theirs, ours,
             proto < NETSYNC_PROTO ? proto : NETSYNC_PROTO, proto == NETSYNC_PROTO ? "" : ", upgrade the older one when you can");
    log_warn("netsync", "%s", m);
    server_notify_opers(srv, m);
    return 0;
}

static void send_oper_policy(server_t *srv, link_conn_t *lc);

int netsync_link_up(server_t *srv, link_conn_t *lc, const char *name, const char *sid, const char *desc) {
    if (netsync_find_sid(srv, sid) || netsync_find_name(srv, name)) {
        link_forward_line(lc, "ERROR :Server or SID already exists on this network");
        log_warn("netsync", "refusing link to '%s' (%s): name or SID already on the network", name, sid);
        return -1;
    }
    netserver_t *s = calloc(1, sizeof *s);
    if (!s) return -1;
    snprintf(s->name, sizeof s->name, "%s", name);
    snprintf(s->sid, sizeof s->sid, "%s", sid);
    snprintf(s->desc, sizeof s->desc, "%s", desc ? desc : "");
    s->hop = 1;
    s->uplink = srv->self_srv;
    s->route = lc;
    s->linked_at = time(NULL);
    HASH_ADD_STR(srv->servers, sid, s);
    lc->is_server = 1;
    lc->nserver = s;
    link_svc_statev(srv, "SVCSTATEV", (const char *[]){"LINK", name, srv->self_srv->name}, 3, s->desc);
    log_info("netsync", "linked with server %s (%s)", name, sid);
    /* IRCv3 netjoin: the JOINs of its burst go into one batch, closed by its EOB. ponytail: one netjoin at a time -- a
     * second link bursting meanwhile takes this slot over (the first one's batch just closes early). */
    server_fbatch_begin(srv, FB_NETJOIN, "netjoin", srv->self_srv->name, name);
    srv->netjoin_lc = lc;
    send_oper_policy(srv, lc);
    send_burst(srv, lc);
    /* tell the rest of the tree about the new server (its own users arrive when it bursts to us) */
    char line[300], hop[8];
    snprintf(hop, sizeof hop, "%d", 2);
    const char *p[] = {name, hop, sid};
    irc_build(line, sizeof line, NULL, 0, self_sid(srv), "SERVER", p, 3, s->desc);
    flood(srv, lc, line);
    return 0;
}

/* --- receiving: sources and servers --------------------------------------------------------------------- */

/* The server named by `prefix`, provided it really is on `lc`'s side -- a link may only speak for servers behind it. */
static netserver_t *src_server(server_t *srv, link_conn_t *lc, const char *prefix) {
    if (!prefix) return NULL;
    netserver_t *s = netsync_find_sid(srv, prefix);
    if (s && s != srv->self_srv && netsync_is_behind(s, lc->nserver)) return s;
    return NULL;
}

static client_t *src_user(server_t *srv, link_conn_t *lc, const char *prefix) {
    if (!prefix) return NULL;
    client_t *u = netsync_find_uid(srv, prefix);
    if (u && u->remote && u->nserver && netsync_is_behind(u->nserver, lc->nserver)) return u;
    return NULL;
}

/* --- oper scope (see netsync.h) -------------------------------------------------------------------------- */

static const cfg_link_peer_t *peer_cfg(server_t *srv, const link_conn_t *lc) {
    for (int i = 0; i < srv->cfg.links.n_peers; i++)
        if (strcasecmp(srv->cfg.links.peers[i].name, lc->peer_name) == 0) return &srv->cfg.links.peers[i];
    return NULL; /* looked up per message, never kept: a rehash frees the array */
}

/* Does this link's [[links.peers]] block (the accepting side's) say its opers are limited to their own server? */
static int limited_link(server_t *srv, const link_conn_t *lc) {
    const cfg_link_peer_t *p = peer_cfg(srv, lc);
    return p && !p->host[0] && p->oper_local;
}

/* Does this link's block (the accepting side's) take anything from that server's opers: oper_scope = "local" or oper_deny? */
int netsync_opers_limited(server_t *srv, const link_conn_t *lc) {
    const cfg_link_peer_t *p = peer_cfg(srv, lc);
    return p && !p->host[0] && (p->oper_local || p->oper_deny);
}

/* [[links.peers]] introduces / leaf: may `name` appear behind this link? (The peer itself is not asked: it is who the link is with.) */
static int introduces_ok(const cfg_link_peer_t *p, const char *name) {
    if (!p || !p->introduces_set) return 1;
    char n[CFG_STR], g[CFG_STR];
    irc_casefold(n, sizeof n, name);
    for (int i = 0; i < p->n_introduces; i++) {
        irc_casefold(g, sizeof g, p->introduces[i]);
        if (irc_glob_match(g, n)) return 1;
    }
    return 0;
}

/* The name of a server behind `lc` that its entry no longer allows (after a rehash tightened introduces), or NULL. */
const char *netsync_introduces_violation(server_t *srv, link_conn_t *lc) {
    const cfg_link_peer_t *p = peer_cfg(srv, lc);
    if (!p || !p->introduces_set || !lc->nserver) return NULL;
    netserver_t *s, *tmp;
    HASH_ITER(hh, srv->servers, s, tmp)
        if (s != lc->nserver && netsync_is_behind(s, lc->nserver) && !introduces_ok(p, s->name)) return s->name;
    return NULL;
}

/* A limited server's oper asked for something that reaches past that server and it arrived anyway: dropped, and the oper and
 * our opers hear about it. (The leaf normally refuses first; this is the older-or-modified-leaf backstop.) */
static void scope_deny(server_t *srv, link_conn_t *lc, client_t *oper, const char *what) {
    char m[300];
    const char *from = lc->nserver ? lc->nserver->name : lc->peer_name;
    snprintf(m, sizeof m, "Refused %s from %s%s%s: opers on %s are limited to their own server (oper_scope = local)",
             what, oper ? oper->nick : "", oper ? " on " : "", from, from);
    log_info("netsync", "%s", m);
    server_notify_opers(srv, m);
    if (oper && oper->remote) {
        char line[400], text[300];
        snprintf(text, sizeof text, "%s refused: your server's opers can only act on their own server (set by the hub)", what);
        irc_build(line, sizeof line, NULL, 0, srv->cfg.server.name, "NOTICE", (const char *[]){oper->nick}, 1, text);
        netsync_push(srv, oper, line);
    }
}

int netsync_scope_refuse(server_t *srv, client_t *cl, const char *what) {
    if (!srv->oper_local || cl->remote) return 0;
    char m[300];
    snprintf(m, sizeof m, "%s: refused -- the hub limits this server's opers to this server (oper_scope = local)", what);
    notice_self(srv, cl, m);
    return 1;
}

/* :<sid> OPERSCOPE <local|global> <priv,priv|-> -- only the accepting side states it, always (so a lifted limit is heard too). */
static void send_oper_policy(server_t *srv, link_conn_t *lc) {
    const cfg_link_peer_t *p = peer_cfg(srv, lc);
    if (!p || p->host[0]) return;
    char deny[160], line[300];
    oper_priv_to_csv(p->oper_deny, deny, sizeof deny);
    irc_build(line, sizeof line, NULL, 0, self_sid(srv), "OPERSCOPE", (const char *[]){p->oper_local ? "local" : "global", deny}, 2, NULL);
    send_link(lc, line);
}

void netsync_oper_policy_resend(server_t *srv) {
    for (link_conn_t *lc = srv->links; lc; lc = lc->next) send_oper_policy(srv, lc);
}

/* From the hub we dialed (and only that: a peer that dialed us never limits us). */
static void handle_operscope(server_t *srv, link_conn_t *lc, irc_message_t *msg) {
    const cfg_link_peer_t *p = peer_cfg(srv, lc);
    if (!p || !p->host[0] || !lc->nserver || msg->nparams < 2) return;
    if (msg->prefix && strcmp(msg->prefix, lc->nserver->sid) != 0) return;
    int local = strcmp(msg->params[0], "local") == 0;
    unsigned deny = oper_priv_from_csv(msg->params[1]);
    if (local == srv->oper_local && deny == srv->oper_deny) return;
    srv->oper_local = local;
    srv->oper_deny = deny;
    cmd_opers_rehash(srv); /* every local oper's privileges again, now minus `deny` */
    char names[160], m[300];
    oper_priv_to_csv(deny, names, sizeof names);
    snprintf(m, sizeof m, "%s sets the opers here to %s scope, denied: %s", lc->peer_name, local ? "local" : "global", names);
    log_info("netsync", "%s", m);
    server_notify_opers(srv, m);
}

static void kill_back(server_t *srv, link_conn_t *lc, const char *uid, const char *reason) {
    char line[300];
    const char *p[] = {uid};
    irc_build(line, sizeof line, NULL, 0, self_sid(srv), "KILL", p, 1, reason);
    send_link(lc, line);
}

/* Removes `root` and every server behind it, with all their users (QUIT "uplink root" to our local users). */
static void remove_server_tree(server_t *srv, netserver_t *root) {
    char reason[300];
    const char *up = root->uplink ? root->uplink->name : srv->self_srv->name;
    const char *down = root->name;
    if (srv->cfg.privacy.hide_server_name[0]) { up = "*.net"; down = "*.split"; } /* [privacy] hide_server_name: no server names in a split */
    snprintf(reason, sizeof reason, "%s %s", up, down);
    server_fbatch_begin(srv, FB_NETSPLIT, "netsplit", up, down); /* IRCv3: all its QUITs in one netsplit batch */
    int prev = srv->fb_cur;
    srv->fb_cur = FB_NETSPLIT;
    client_t *u, *utmp;
    HASH_ITER(hh, srv->users, u, utmp)
        if (u->remote && u->nserver && netsync_is_behind(u->nserver, root)) server_remove_client(srv, u, reason);
    srv->fb_cur = prev;
    server_fbatch_end(srv, FB_NETSPLIT);
    /* Unlink first, free after: netsync_is_behind walks ->uplink, which may point at a server already removed in this
     * pass (hash order is arbitrary), so nothing can be freed until every server has been tested. */
    netserver_t *s, *tmp, *dead = NULL;
    HASH_ITER(hh, srv->servers, s, tmp)
        if (s != srv->self_srv && netsync_is_behind(s, root)) { HASH_DEL(srv->servers, s); s->hh.next = dead; dead = s; }
    while (dead) { s = dead; dead = s->hh.next; free(s); }
}

void netsync_link_down(server_t *srv, link_conn_t *lc, const char *reason) {
    netserver_t *root = lc->nserver;
    if (!root) return;
    if (srv->netjoin_lc == lc) { server_fbatch_end(srv, FB_NETJOIN); srv->netjoin_lc = NULL; } /* died mid-burst */
    lc->nserver = NULL;
    char name[128], sid[SID_LEN + 1];
    snprintf(name, sizeof name, "%s", root->name);
    snprintf(sid, sizeof sid, "%s", root->sid);
    link_svc_statev(srv, "SVCSTATEV", (const char *[]){"SPLIT", name, srv->self_srv->name}, 3, reason ? reason : "Link closed");
    remove_server_tree(srv, root);
    char line[300];
    const char *p[] = {sid};
    irc_build(line, sizeof line, NULL, 0, self_sid(srv), "SQUIT", p, 1, reason ? reason : "Link closed");
    flood(srv, lc, line);
    char snote[240];
    snprintf(snote, sizeof snote, "Netsplit: %s %s", srv->self_srv->name, name);
    server_notify_opers(srv, snote);
}

static void handle_server(server_t *srv, link_conn_t *lc, irc_message_t *msg) {
    netserver_t *from = src_server(srv, lc, msg->prefix);
    if (!from && msg->prefix && lc->nserver && strcmp(msg->prefix, lc->nserver->sid) == 0) from = lc->nserver;
    if (!from || msg->nparams < 4) return;
    const char *name = msg->params[0], *sid = msg->params[2], *desc = msg->params[3];
    int hop = atoi(msg->params[1]);
    if (!netsync_valid_sid(sid) || !name[0] || strlen(name) >= sizeof ((netserver_t *)0)->name || !strchr(name, '.')) {
        log_error("netsync", "link '%s' introduced a bad server '%s' (%s) -- dropping the link", lc->peer_name, name, sid);
        link_forward_line(lc, "ERROR :Bad server name or SID");
        link_close(srv, lc);
        return;
    }
    const cfg_link_peer_t *peer = peer_cfg(srv, lc);
    if (!introduces_ok(peer, name)) {
        char m[400];
        if (peer->n_introduces == 0) { /* leaf = true: nothing may be behind this link, so the link itself is wrong */
            snprintf(m, sizeof m, "Link with %s closed: it introduced server %s, but its [[links.peers]] entry says nothing may link behind it (leaf = true)", lc->peer_name, name);
            log_error("netsync", "%s", m);
            server_notify_opers(srv, m);
            link_forward_line(lc, "ERROR :No server may link behind you here");
            link_close_why(srv, lc, "Introduced a server it may not");
            return;
        }
        /* only the intruder is refused: it is not entered here, so everything it or its users send is ignored (a link speaks only for
         * servers behind it), and its introducer is asked to drop it. The link stays up. */
        snprintf(m, sizeof m, "Refused server %s introduced by %s: not in the introduces list of %s", name, from->name, lc->peer_name);
        log_warn("netsync", "%s", m);
        server_notify_opers(srv, m);
        char line[300];
        irc_build(line, sizeof line, NULL, 0, self_sid(srv), "RSQUIT", (const char *[]){sid}, 1, "Not allowed behind this link");
        send_link(lc, line);
        return;
    }
    if (netsync_find_sid(srv, sid) || netsync_find_name(srv, name)) { /* a loop or a duplicate: refuse the whole link */
        log_error("netsync", "link '%s' introduced %s (%s) which already exists -- dropping the link", lc->peer_name, name, sid);
        link_forward_line(lc, "ERROR :Server loop or duplicate detected");
        link_close(srv, lc);
        return;
    }
    netserver_t *s = calloc(1, sizeof *s);
    if (!s) return;
    snprintf(s->name, sizeof s->name, "%s", name);
    snprintf(s->sid, sizeof s->sid, "%s", sid);
    snprintf(s->desc, sizeof s->desc, "%s", desc);
    s->hop = hop > 0 ? hop : from->hop + 1;
    s->uplink = from;
    s->route = lc;
    s->linked_at = time(NULL);
    HASH_ADD_STR(srv->servers, sid, s);
    link_svc_statev(srv, "SVCSTATEV", (const char *[]){"LINK", name, from->name}, 3, desc);
    char line[300], hopb[8];
    snprintf(hopb, sizeof hopb, "%d", s->hop + 1);
    const char *p[] = {name, hopb, sid};
    irc_build(line, sizeof line, NULL, 0, from->sid, "SERVER", p, 3, desc);
    flood(srv, lc, line);
    char snote[240];
    snprintf(snote, sizeof snote, "Server %s (%s) introduced by %s", name, sid, from->name);
    server_notify_opers(srv, snote);
}

static void handle_squit(server_t *srv, link_conn_t *lc, irc_message_t *msg) {
    if (msg->nparams < 1) return;
    netserver_t *s = netsync_find_sid(srv, msg->params[0]);
    if (!s || s == srv->self_srv) return;
    if (!netsync_is_behind(s, lc->nserver)) return; /* not ours to remove */
    if (s == lc->nserver) { link_close(srv, lc); return; } /* the peer itself is quitting: tear the link down */
    const char *reason = msg->nparams > 1 ? msg->params[msg->nparams - 1] : "SQUIT";
    char sid[SID_LEN + 1];
    snprintf(sid, sizeof sid, "%s", s->sid);
    char snote[400]; /* a split elsewhere: only the server that dropped the link used to say so */
    snprintf(snote, sizeof snote, "Netsplit: %s %s (%s)", s->uplink ? s->uplink->name : "?", s->name, reason);
    link_svc_statev(srv, "SVCSTATEV", (const char *[]){"SPLIT", s->name, s->uplink ? s->uplink->name : "-"}, 3, reason);
    remove_server_tree(srv, s);
    server_notify_opers(srv, snote);
    char line[300];
    const char *p[] = {sid};
    irc_build(line, sizeof line, NULL, 0, self_sid(srv), "SQUIT", p, 1, reason);
    flood(srv, lc, line);
}

/* --- receiving: users --------------------------------------------------------------------------------- */

/* A local user loses a nick collision: free the nick in the table right now (so the winner can take it without two
 * entries sharing a key) and let net.c's teardown close the connection. Its QUIT still reaches everyone. */
static void evict_local_for_collision(server_t *srv, client_t *old) {
    client_t *found;
    HASH_FIND_STR(srv->users, old->casefold_nick, found);
    if (found == old) HASH_DEL(srv->users, old);
    old->casefold_nick[0] = '\0';
    snprintf(old->quit_reason, sizeof old->quit_reason, "Nick collision");
    client_mark_quit(old);
}

/* A collision removes a user of another server here. KILL only travels toward that user's server, and the QUIT it answers with
 * finds no such user here and goes no further -- so everyone not on the user's side is told it left, or keeps it as a ghost. */
static void remove_collided(server_t *srv, client_t *cl) {
    char line[300];
    irc_build(line, sizeof line, NULL, 0, self_sid(srv), "KILL", (const char *[]){cl->uid}, 1, "Nick collision");
    flood(srv, NULL, line);
    irc_build(line, sizeof line, NULL, 0, cl->uid, "QUIT", NULL, 0, "Nick collision");
    flood(srv, cl->nserver ? cl->nserver->route : NULL, line);
    server_remove_client(srv, cl, "Nick collision");
}

/* A local nick-collision loser. A service bot has no socket, so marking it quitting would leave a ghost that nothing
 * tears down: its whole services link goes instead (that daemon is the second one on the network). */
static void drop_local(server_t *srv, client_t *cl) {
    if (cl->is_service && cl->link_conn) {
        char why[300];
        snprintf(why, sizeof why, "Services already running elsewhere on the network (%s collided)", cl->nick);
        link_drop_services(srv, cl->link_conn, why);
    } else evict_local_for_collision(srv, cl);
}

/* Settles a nick that is already in use when `ts`/`from` wants it. Returns 1 if the newcomer may proceed.
 * A service always beats a user; between two services (two daemons) the older wins, a tie goes to the lower UID --
 * every server decides the same way, so exactly one services daemon survives. */
static int resolve_collision(server_t *srv, link_conn_t *lc, const char *nick, long ts, const char *newcomer_uid, int newcomer_svc) {
    client_t *old = server_find_user(srv, nick);
    if (!old) return 1;
    int newcomer_wins = ts < old->nick_ts, tie = ts == old->nick_ts;
    if (old->is_service != newcomer_svc) { newcomer_wins = newcomer_svc; tie = 0; }
    else if (old->is_service && tie) { newcomer_wins = strcmp(newcomer_uid, old->uid) < 0; tie = 0; }
    if (old->is_service && newcomer_svc) {
        char m[400];
        snprintf(m, sizeof m, "Nick collision on service %s: two services daemons on the network (%s and %s)", nick,
                 old->remote ? netsync_server_name_of(srv, old) : srv->cfg.server.name, lc->nserver ? lc->nserver->name : lc->peer_name);
        log_error("netsync", "%s", m);
        server_notify_opers(srv, m);
    }
    if (tie || !newcomer_wins) kill_back(srv, lc, newcomer_uid, "Nick collision"); /* newcomer loses (or both do) */
    if (tie || newcomer_wins) {
        if (old->remote) remove_collided(srv, old);
        else drop_local(srv, old);
    }
    return newcomer_wins && !tie;
}

/* Past its burst? EOB marks it; 60s covers an older server on the path that doesn't forward EOBs. */
static int server_synced(const netserver_t *s) {
    return s->synced || time(NULL) - s->linked_at > 60;
}

/* +F: "Client connecting/exiting at <server>", UnrealIRCd's far-connect wording plus our local fields. */
static void far_notice(server_t *srv, const client_t *u, const char *what, const char *reason) {
    if (u->is_service || !u->nserver) return;
    char m[600];
    if (reason) snprintf(m, sizeof m, "Client exiting at %s: %s (%s@%s) [%s] [%s]", u->nserver->name, u->nick, u->user, u->realhost, reason, u->ip);
    else snprintf(m, sizeof m, "Client %s at %s: %s (%s@%s) [%s]", what, u->nserver->name, u->nick, u->user, u->realhost, u->ip);
    server_notify_far(srv, m);
}

static void handle_uid(server_t *srv, link_conn_t *lc, irc_message_t *msg) {
    netserver_t *from = src_server(srv, lc, msg->prefix);
    if (!from && msg->prefix && lc->nserver && strcmp(msg->prefix, lc->nserver->sid) == 0) from = lc->nserver;
    if (!from || msg->nparams < 12) return;
    const char *nick = msg->params[0], *modes = msg->params[3], *user = msg->params[4], *host = msg->params[5];
    const char *realhost = msg->params[6], *ip = msg->params[7], *uid = msg->params[8], *account = msg->params[9];
    long ts = atol(msg->params[2]);
    if (!irc_valid_nick(nick, NICKLEN - 1) || strlen(uid) != UID_LEN || netsync_find_uid(srv, uid)) return;
    if (strncmp(uid, from->sid, SID_LEN) != 0) return; /* a server may only create users with its own SID */
    int svc = 0;
    unsigned umodes = umodes_from_string(modes, &svc);
    if (!resolve_collision(srv, lc, nick, ts, uid, svc)) return;
    client_t *cl = client_new(-1, srv);
    if (!cl) return;
    cl->remote = 1;
    cl->registered = cl->got_nick = cl->got_user = 1;
    cl->class_idx = -1;
    snprintf(cl->nick, sizeof cl->nick, "%s", nick);
    irc_casefold(cl->casefold_nick, sizeof cl->casefold_nick, nick);
    snprintf(cl->user, sizeof cl->user, "%s", user);
    snprintf(cl->host, sizeof cl->host, "%s", host);
    snprintf(cl->realhost, sizeof cl->realhost, "%s", realhost);
    snprintf(cl->ip, sizeof cl->ip, "%s", ip);
    net_set_cloak(srv, cl);
    snprintf(cl->realname, sizeof cl->realname, "%s", msg->params[11]);
    if (strcmp(account, "*") != 0) snprintf(cl->account, sizeof cl->account, "%s", account);
    cl->ident_confirmed = msg->params[10][0] == '1';
    cl->umodes = umodes;
    cl->is_service = svc;
    cl->nick_ts = ts;
    cl->signon_time = ts;
    snprintf(cl->uid, sizeof cl->uid, "%s", uid);
    cl->nserver = from;
    from->n_users++;
    HASH_ADD(hh_uid, srv->by_uid, uid, strlen(cl->uid), cl);
    server_add_user(srv, cl);
    server_monitor_notify(srv, cl, 1);
    server_watch_notify(srv, cl, 1);
    int fresh = server_synced(from); /* burst users aren't new connections */
    link_svc_user(srv, cl, fresh ? SVC_EV_NEW : SVC_EV_USER);
    if (fresh) far_notice(srv, cl, "connecting", NULL);
    /* forward with hop + 1 */
    char line[1100], hopb[8];
    snprintf(hopb, sizeof hopb, "%d", atoi(msg->params[1]) + 1);
    const char *p[] = {nick, hopb, msg->params[2], modes, user, host, realhost, ip, uid, account, msg->params[10]};
    irc_build(line, sizeof line, NULL, 0, from->sid, "UID", p, 11, msg->params[11]);
    flood(srv, lc, line);
}

static void rekey_nick(server_t *srv, client_t *cl, const char *newnick) {
    client_t *found;
    HASH_FIND_STR(srv->users, cl->casefold_nick, found);
    if (found == cl) HASH_DEL(srv->users, cl);
    snprintf(cl->nick, sizeof cl->nick, "%s", newnick);
    irc_casefold(cl->casefold_nick, sizeof cl->casefold_nick, newnick);
    server_add_user(srv, cl);
}

static void handle_nick(server_t *srv, link_conn_t *lc, irc_message_t *msg) {
    client_t *u = src_user(srv, lc, msg->prefix);
    if (!u || msg->nparams < 2) return;
    const char *newnick = msg->params[0];
    long ts = atol(msg->params[1]);
    if (!irc_valid_nick(newnick, NICKLEN - 1)) return;
    client_t *clash = server_find_user(srv, newnick);
    if (clash && clash != u) {
        if (ts < clash->nick_ts && !clash->is_service) { /* the renamer is older: the holder loses (never a service) */
            if (clash->remote) remove_collided(srv, clash);
            else drop_local(srv, clash);
        } else { /* the renamer loses (or ties): kill it everywhere */
            remove_collided(srv, u);
            return;
        }
    }
    char prefix[320], line[400];
    client_prefix(u, prefix, sizeof prefix);
    irc_build(line, sizeof line, NULL, 0, prefix, "NICK", NULL, 0, newnick);
    server_send_common_channels(srv, u, line, 0);
    if (!u->is_service) server_whowas_record(srv, u);
    server_monitor_notify(srv, u, 0);
    server_watch_notify(srv, u, 0);
    rekey_nick(srv, u, newnick);
    u->nick_ts = ts;
    link_svc_user(srv, u, SVC_EV_NICK);
    server_monitor_notify(srv, u, 1);
    server_watch_notify(srv, u, 1);
    char fl[300];
    irc_build(fl, sizeof fl, NULL, 0, u->uid, "NICK", (const char *[]){newnick, msg->params[1]}, 2, NULL);
    flood(srv, lc, fl);
}

static void handle_quit(server_t *srv, link_conn_t *lc, irc_message_t *msg) {
    client_t *u = src_user(srv, lc, msg->prefix);
    if (!u) return;
    const char *reason = msg->nparams > 0 ? msg->params[msg->nparams - 1] : "";
    char fl[400], uid[UID_LEN + 1];
    snprintf(uid, sizeof uid, "%s", u->uid);
    far_notice(srv, u, "exiting", reason);
    server_remove_client(srv, u, reason);
    irc_build(fl, sizeof fl, NULL, 0, uid, "QUIT", NULL, 0, reason);
    flood(srv, lc, fl);
}

static void handle_umode(server_t *srv, link_conn_t *lc, irc_message_t *msg) {
    client_t *u = src_user(srv, lc, msg->prefix);
    if (!u || msg->nparams < 1) return;
    int svc;
    u->umodes = umodes_from_string(msg->params[0], &svc);
    if (u->account[0]) u->umodes |= UMODE_R;
    char fl[200];
    irc_build(fl, sizeof fl, NULL, 0, u->uid, "UMODE", (const char *[]){msg->params[0]}, 1, NULL);
    flood(srv, lc, fl);
}

static void handle_away(server_t *srv, link_conn_t *lc, irc_message_t *msg) {
    client_t *u = src_user(srv, lc, msg->prefix);
    if (!u) return;
    const char *text = msg->nparams > 0 ? msg->params[msg->nparams - 1] : "";
    u->is_away = text[0] != '\0';
    snprintf(u->away, sizeof u->away, "%.*s", irc_cut(text, sizeof u->away - 1), text);
    char prefix[320], line[500];
    client_prefix(u, prefix, sizeof prefix);
    irc_build(line, sizeof line, NULL, 0, prefix, "AWAY", NULL, 0, u->is_away ? u->away : NULL);
    server_send_common_channels(srv, u, line, CAP_AWAY_NOTIFY);
    server_monitor_extend(srv, u, line, CAP_AWAY_NOTIFY);
    char fl[500];
    irc_build(fl, sizeof fl, NULL, 0, u->uid, "AWAY", NULL, 0, u->is_away ? u->away : "");
    flood(srv, lc, fl);
}

/* ":uid DETACH 1|0": that server's always-on user lost (1) or regained (0) its connection. */
static void handle_detach(server_t *srv, link_conn_t *lc, irc_message_t *msg) {
    client_t *u = src_user(srv, lc, msg->prefix);
    if (!u || !u->remote || msg->nparams < 1) return;
    u->remote_detached = strcmp(msg->params[0], "1") == 0;
    char fl[100];
    irc_build(fl, sizeof fl, NULL, 0, u->uid, "DETACH", (const char *[]){u->remote_detached ? "1" : "0"}, 1, NULL);
    flood(srv, lc, fl);
}

static void handle_chghost(server_t *srv, link_conn_t *lc, irc_message_t *msg) {
    netserver_t *s = src_server(srv, lc, msg->prefix);
    if (!s || msg->nparams < 3) return;
    client_t *u = netsync_find_uid(srv, msg->params[0]);
    if (!u || !u->remote || !u->nserver || !netsync_is_behind(u->nserver, lc->nserver)) return;
    char oldprefix[320], line[400];
    client_prefix(u, oldprefix, sizeof oldprefix);
    snprintf(u->user, sizeof u->user, "%s", msg->params[1]);
    snprintf(u->host, sizeof u->host, "%s", msg->params[2]);
    if (msg->nparams >= 4) u->ident_confirmed = msg->params[3][0] == '1'; /* older peers send 3 params */
    irc_build(line, sizeof line, NULL, 0, oldprefix, "CHGHOST", (const char *[]){client_ident(u), u->host}, 2, NULL);
    server_send_common_channels(srv, u, line, CAP_CHGHOST);
    chghost_fallback(srv, u, oldprefix);
    server_monitor_extend(srv, u, line, CAP_CHGHOST);
    char fl[400];
    const char *p[] = {u->uid, u->user, u->host, u->ident_confirmed ? "1" : "0"};
    irc_build(fl, sizeof fl, NULL, 0, s->sid, "CHGHOST", p, 4, NULL);
    flood(srv, lc, fl);
}

static void handle_setname(server_t *srv, link_conn_t *lc, irc_message_t *msg) {
    client_t *u = src_user(srv, lc, msg->prefix);
    if (!u || msg->nparams < 1) return;
    snprintf(u->realname, sizeof u->realname, "%s", msg->params[msg->nparams - 1]);
    char prefix[320], line[500];
    client_prefix(u, prefix, sizeof prefix);
    irc_build(line, sizeof line, NULL, 0, prefix, "SETNAME", NULL, 0, u->realname);
    server_send_common_channels(srv, u, line, CAP_SETNAME);
    server_monitor_extend(srv, u, line, CAP_SETNAME);
    char fl[500];
    irc_build(fl, sizeof fl, NULL, 0, u->uid, "SETNAME", NULL, 0, u->realname);
    flood(srv, lc, fl);
}

/* ":uid METADATA avatar :<url>", empty = removed. Kept and passed on even with [metadata] off here, or with a file type
 * that allowed_extensions here refuses: that is for the user's own server to say (metadata.c). */
static void handle_metadata(server_t *srv, link_conn_t *lc, irc_message_t *msg) {
    client_t *u = src_user(srv, lc, msg->prefix);
    if (!u || msg->nparams < 2 || strcmp(msg->params[0], "avatar") != 0) return;
    const char *url = msg->params[msg->nparams - 1];
    if (url[0] && !metadata_avatar_ok(url)) return;
    metadata_apply(srv, u, url[0] ? url : NULL);
    netsync_user_avatar(srv, u, lc);
}

static void handle_account(server_t *srv, link_conn_t *lc, irc_message_t *msg) {
    netserver_t *s = src_server(srv, lc, msg->prefix);
    if (!s || msg->nparams < 2) return;
    client_t *u = netsync_find_uid(srv, msg->params[0]);
    if (!u || !u->remote || !u->nserver || !netsync_is_behind(u->nserver, lc->nserver)) return;
    const char *acct = msg->params[1];
    char prefix[320], line[400];
    client_prefix(u, prefix, sizeof prefix);
    if (strcmp(acct, "*") == 0) { u->account[0] = '\0'; u->umodes &= ~UMODE_R; }
    else { snprintf(u->account, sizeof u->account, "%s", acct); u->umodes |= UMODE_R; }
    link_svc_user(srv, u, SVC_EV_ACCOUNT);
    irc_build(line, sizeof line, NULL, 0, prefix, "ACCOUNT", (const char *[]){acct}, 1, NULL);
    server_send_common_channels(srv, u, line, CAP_ACCOUNT_NOTIFY);
    server_monitor_extend(srv, u, line, CAP_ACCOUNT_NOTIFY);
    char fl[300];
    const char *p[] = {u->uid, acct};
    irc_build(fl, sizeof fl, NULL, 0, s->sid, "ACCOUNT", p, 2, NULL);
    flood(srv, lc, fl);
}

static void handle_kill(server_t *srv, link_conn_t *lc, irc_message_t *msg) {
    if (msg->nparams < 1) return;
    /* A link speaks only for users and servers behind it: a made-up or far-side prefix used to pass (and slip past the
     * oper_scope check below, which only knew real UIDs). No prefix = the peer itself. */
    if (msg->prefix && !src_user(srv, lc, msg->prefix) && !src_server(srv, lc, msg->prefix) &&
        !(lc->nserver && strcmp(msg->prefix, lc->nserver->sid) == 0)) return;
    if (msg->prefix && limited_link(srv, lc) && netsync_find_uid(srv, msg->prefix)) { /* an oper's KILL; a server's (collision, session resume) passes */
        scope_deny(srv, lc, src_user(srv, lc, msg->prefix), "KILL");
        return;
    }
    client_t *target = netsync_find_uid(srv, msg->params[0]);
    if (!target) return;
    const char *reason = msg->nparams > 1 ? msg->params[msg->nparams - 1] : "Killed";
    if (!target->remote && target->is_service && target->link_conn) { /* a bot can't just be marked quitting (no socket) */
        char why[300];
        snprintf(why, sizeof why, "Service %s killed by the network (%s)", target->nick, reason);
        link_drop_services(srv, target->link_conn, why);
        return;
    }
    if (!target->remote) { /* ours: disconnect it (its QUIT then floods out through server_remove_client) */
        client_t *killer = msg->prefix ? netsync_find_uid(srv, msg->prefix) : NULL;
        netserver_t *ks = killer ? NULL : msg->prefix ? netsync_find_sid(srv, msg->prefix) : NULL;
        const char *by = killer ? killer->nick : ks ? ks->name : "*";
        char prefix[320], kl[500], snote[400];
        if (killer) client_prefix(killer, prefix, sizeof prefix); else snprintf(prefix, sizeof prefix, "%s", by);
        irc_build(kl, sizeof kl, NULL, 0, prefix, "KILL", (const char *[]){target->nick}, 1, reason); /* as for a local KILL */
        client_send(target, kl);
        if (ks && target->detached_at && !strncmp(reason, "Session resumed on ", 19)) /* not a kill: the user moved */
            snprintf(target->quit_reason, sizeof target->quit_reason, "%s", reason);
        else snprintf(target->quit_reason, sizeof target->quit_reason, "Killed (%s (%s))", by, reason);
        client_mark_quit(target);
        snprintf(snote, sizeof snote, "Received KILL message for %s. From %s: %s", target->nick, by, reason);
        server_notify_opers(srv, snote);
        return;
    }
    /* someone else's: pass it on toward them, and drop the user here right away so a collision resolves at once */
    char fl[400];
    irc_build(fl, sizeof fl, NULL, 0, msg->prefix, "KILL", (const char *[]){target->uid}, 1, reason);
    route_to(srv, target->nserver, fl);
    (void)lc;
}

/* --- receiving: channels ---------------------------------------------------------------------------------- */

/* Sends ":source MODE #chan <modes> <args...>" to the channel's local members, 6 changes per line. `ops` is an
 * array of (letter, argument) pairs sharing one sign. */
void netsync_broadcast_rank_modes(channel_t *chan, const char *source, char sign, const char letters[], const char *args[], int n) {
    for (int i = 0; i < n; i += 6) {
        int chunk = n - i < 6 ? n - i : 6;
        char modes[16], line[600];
        modes[0] = sign;
        for (int k = 0; k < chunk; k++) modes[1 + k] = letters[i + k];
        modes[1 + chunk] = '\0';
        const char *p[8] = {chan->name, modes};
        for (int k = 0; k < chunk; k++) p[2 + k] = args[i + k];
        irc_build(line, sizeof line, NULL, 0, source, "MODE", p, 2 + chunk, NULL);
        server_broadcast_channel(chan, line, NULL);
    }
}

/* Sets channel state from a "+modes args..." string directly (no broadcast). replace=1 clears the flags first; without it both sides keep
 * the same one of two different values (as TS6 does: the greater), or each would take the other's key and limit. */
void netsync_set_state_modes(channel_t *chan, const char *modes, const char **args, int nargs, int replace) {
    if (replace) {
        chan->modes = 0;
        chan->key[0] = '\0';
        chan->limit = chan->jt_joins = chan->jt_secs = 0;
        channel_clear_flood(chan);
        chan->redirect[0] = '\0';
    }
    int ai = 0;
    for (const char *c = modes; *c; c++) {
        if (*c == '+' || *c == '-') continue;
        unsigned bit = channel_flag_bit(*c);
        if (bit) { chan->modes |= bit; continue; }
        const char *a = ai < nargs ? args[ai++] : NULL;
        if (!a) break;
        switch (*c) {
            case 'k':
                if ((chan->modes & CMODE_K) && strcmp(chan->key, a) >= 0) break;
                snprintf(chan->key, sizeof chan->key, "%s", a); chan->modes |= CMODE_K; break;
            case 'l':
                if ((chan->modes & CMODE_L) && chan->limit >= atoi(a)) break;
                chan->limit = atoi(a); if (chan->limit > 0) chan->modes |= CMODE_L; break;
            case 'f': {
                char have[100];
                if (chan->modes & CMODE_FLOOD) { channel_flood_param(chan, have, sizeof have); if (strcmp(have, a) >= 0) break; }
                channel_set_flood(chan, a); break;
            }
            case 'j': {
                int n, s;
                if (sscanf(a, "%d:%d", &n, &s) != 2) break;
                if ((chan->modes & CMODE_JTHROT) && (chan->jt_joins > n || (chan->jt_joins == n && chan->jt_secs >= s))) break;
                chan->jt_joins = n; chan->jt_secs = s; chan->modes |= CMODE_JTHROT; break;
            }
            case 'L':
                if ((chan->modes & CMODE_REDIRECT) && strcmp(chan->redirect, a) >= 0) break;
                snprintf(chan->redirect, sizeof chan->redirect, "%s", a); chan->modes |= CMODE_REDIRECT; break;
        }
    }
}

/* Tells our local members what a burst added to the channel: the modes it has now that aren't in `was` (channel_modes_string texts). */
static void tell_gained_modes(channel_t *chan, const char *source, const char *was) {
    char text[2][360], gained[64] = "+";
    const char *val[2][128] = {{0}}, *args[8];
    int n = 0;
    snprintf(text[0], sizeof text[0], "%s", was);
    channel_modes_string(chan, text[1], sizeof text[1]);
    for (int i = 0; i < 2; i++) { /* letter -> its argument, "" for one without */
        char *save = NULL, *flags = strtok_r(text[i], " ", &save);
        for (const char *c = flags ? flags + 1 : ""; *c; c++) {
            const char *a = strchr("klLfj", *c) ? strtok_r(NULL, " ", &save) : "";
            val[i][*c & 127] = a ? a : "";
        }
    }
    for (int c = 'A'; c <= 'z'; c++) {
        if (!val[1][c] || (val[0][c] && strcmp(val[0][c], val[1][c]) == 0)) continue;
        strncat(gained, ((char[]){(char)c, 0}), sizeof gained - strlen(gained) - 1);
        if (val[1][c][0]) args[n++] = val[1][c];
    }
    server_tell_modes(chan, source, gained, args, n, 6);
}

/* "+bbb a b c" (or -b, +e, +I...) for `n` masks of one list, six to a line. */
static void tell_masks(channel_t *chan, const char *source, char sign, char letter, const char *const *masks, int n) {
    for (int i = 0; i < n; i += 6) {
        int k = n - i < 6 ? n - i : 6;
        char modes[8] = {sign};
        memset(modes + 1, letter, (size_t)k);
        server_tell_modes(chan, source, modes, masks + i, k, 6);
    }
}

/* We lost a channel-TS comparison: drop our modes, lists, topic and member ranks, telling our local members. */
static void reset_channel_for_ts(server_t *srv, channel_t *chan) {
    char letters[64];
    const char *args[64];
    int n = 0;
    member_t *m, *tmp;
    for (int pass = 0; pass < 5; pass++) { /* one rank at a time so each -x line is homogeneous */
        static const int bits[5] = {RANK_OWNER, RANK_ADMIN, RANK_OP, RANK_HALFOP, RANK_VOICE};
        static const char ltr[5] = {'q', 'a', 'o', 'h', 'v'};
        n = 0;
        HASH_ITER(hh, chan->members, m, tmp) {
            if (!(m->rank & bits[pass])) continue;
            letters[n] = ltr[pass]; args[n] = m->client->nick;
            if (++n == 64) { netsync_broadcast_rank_modes(chan, srv->self_srv->name, '-', letters, args, n); n = 0; }
        }
        if (n) netsync_broadcast_rank_modes(chan, srv->self_srv->name, '-', letters, args, n);
    }
    HASH_ITER(hh, chan->members, m, tmp) m->rank = 0;
    char flagsoff[40] = "-";
    for (const char *c = "nipstmzrPCTSVQNROMcDuGK"; *c; c++)
        if (chan->modes & channel_flag_bit(*c)) strncat(flagsoff, ((char[]){*c, 0}), sizeof flagsoff - strlen(flagsoff) - 1);
    char ps[8] = "";
    const char *pargs[4];
    int np = 0;
    if (chan->modes & CMODE_K) { strncat(ps, "k", 7); pargs[np++] = "*"; }
    if (chan->modes & CMODE_L) strncat(ps, "l", 7);
    if (chan->modes & CMODE_FLOOD) strncat(ps, "f", 7);
    if (chan->modes & CMODE_JTHROT) strncat(ps, "j", 7);
    if (chan->modes & CMODE_REDIRECT) strncat(ps, "L", 7);
    if (strlen(flagsoff) > 1 || ps[0]) {
        char modes[60], line[400];
        snprintf(modes, sizeof modes, "%s%s", flagsoff, ps);
        const char *p[8] = {chan->name, modes};
        for (int i = 0; i < np; i++) p[2 + i] = pargs[i];
        irc_build(line, sizeof line, NULL, 0, srv->self_srv->name, "MODE", p, 2 + np, NULL);
        server_broadcast_channel(chan, line, NULL);
    }
    masklist_t *lists[3] = {&chan->bans, &chan->exceptions, &chan->invex};
    for (int li = 0; li < 3; li++) {
        for (int i = 0; i < lists[li]->n; i += 6) {
            const char *mk[6];
            int k = 0;
            for (; k < 6 && i + k < lists[li]->n; k++) mk[k] = lists[li]->masks[i + k];
            tell_masks(chan, srv->self_srv->name, '-', "beI"[li], mk, k);
        }
        masklist_free(lists[li]);
        lists[li]->gen++;
    }
    if (chan->topic[0]) { /* theirs, if they have one, follows as a TB: whoever made the channel again during a split doesn't choose it */
        char line[200];
        irc_build(line, sizeof line, NULL, 0, srv->self_srv->name, "TOPIC", (const char *[]){chan->name}, 1, "");
        server_broadcast_channel(chan, line, NULL);
        chan->topic[0] = chan->topic_setter[0] = '\0';
        chan->topic_time = 0;
    }
}

static void handle_sjoin(server_t *srv, link_conn_t *lc, irc_message_t *msg) {
    netserver_t *from = src_server(srv, lc, msg->prefix);
    if (!from && msg->prefix && lc->nserver && strcmp(msg->prefix, lc->nserver->sid) == 0) from = lc->nserver;
    if (!from || msg->nparams < 4) return;
    long ts = atol(msg->params[0]);
    const char *name = msg->params[1], *modes = msg->params[2];
    const char *members = msg->params[msg->nparams - 1];
    const char *margs[10];
    int nm = 0;
    for (int i = 3; i < msg->nparams - 1 && nm < 10; i++) margs[nm++] = msg->params[i];
    if (!irc_valid_channel(name, 50)) return;

    channel_t *chan = server_find_channel(srv, name);
    /* A TS of 0 or less would beat every real channel and hand the sender all of its modes and ranks: ignore it
     * (treat it as the same age as ours, or now for a channel we don't have). */
    if (ts <= 0) ts = chan ? (long)chan->created : (long)time(NULL);
    int keep_ranks = 1;
    char was[360] = "+"; /* what our members have been told of the modes */
    int vet = 0; /* 1: ChanServ vets every rank once the members are in (a channel new to us); 2: just the merged ones */
    if (!chan) {
        chan = server_get_or_create_channel(srv, name);
        if (!chan) return;
        chan->modes = 0; /* a remote channel: its modes, not our defaults */
        chan->created = ts;
        netsync_set_state_modes(chan, modes, margs, nm, 1);
        vet = 1;
    } else if (ts < chan->created) { /* theirs is older: it wins everything */
        reset_channel_for_ts(srv, chan);
        chan->created = ts;
        netsync_set_state_modes(chan, modes, margs, nm, 1); /* may have lost +r/MLOCK: SVCNEW puts them back */
        vet = 1;
    } else if (ts == chan->created) { /* same age: merge */
        channel_modes_string(chan, was, sizeof was);
        netsync_set_state_modes(chan, modes, margs, nm, 0);
        vet = 2;
    } else { /* ours is older: their modes are ignored and their members arrive without ranks */
        keep_ranks = 0;
    }
    if (keep_ranks) tell_gained_modes(chan, from->name, was);
    snprintf(lc->sjoin_lost, sizeof lc->sjoin_lost, "%s", keep_ranks ? "" : name); /* its topic loses too (handle_tb) */

    char letters[64];
    const char *args[64];
    char copy[640];
    snprintf(copy, sizeof copy, "%s", members);
    char *save = NULL;
    struct { client_t *c; int rank; } joined[64];
    int nj = 0;
    for (char *tok = strtok_r(copy, " ", &save); tok && nj < 64; tok = strtok_r(NULL, " ", &save)) {
        const char *p = tok;
        int rank = rank_from_prefix(&p);
        client_t *u = netsync_find_uid(srv, p);
        if (!u || !u->remote || !u->nserver || !netsync_is_behind(u->nserver, lc->nserver)) continue; /* never someone else's users */
        if (channel_find_member(chan, u)) continue;
        member_t *m = channel_add_member(chan, u);
        if (!m) continue;
        server_attach_membership(u, chan);
        m->rank = keep_ranks ? rank : 0;
        if ((chan->modes & CMODE_DELAYJOIN) && !m->rank) m->hidden = 1; /* +D holds in a burst too */
        cmd_announce_join(chan, u);
        joined[nj].c = u;
        joined[nj].rank = m->rank;
        nj++;
    }
    if (!nj && !channel_member_count(chan) && !(chan->modes & CMODE_PERM)) { /* nobody it lists got in (they lost a nick collision): kept, it was an
                                                                              * empty channel for good, and the next to join it got no ops */
        server_maybe_drop_channel(srv, chan);
        vet = 0;
    }
    static const int bits[5] = {RANK_OWNER, RANK_ADMIN, RANK_OP, RANK_HALFOP, RANK_VOICE};
    static const char ltr[5] = {'q', 'a', 'o', 'h', 'v'};
    for (int pass = 0; pass < 5; pass++) {
        int n = 0;
        for (int i = 0; i < nj; i++)
            if ((joined[i].rank & bits[pass]) && !(pass == 2 && (joined[i].rank & (RANK_OWNER | RANK_ADMIN)))) { letters[n] = ltr[pass]; args[n] = joined[i].c->nick; n++; }
        if (n) netsync_broadcast_rank_modes(chan, from->name, '+', letters, args, n);
    }
    /* Only now that the members (and their ranks) are in: notifying before the loop sent ChanServ an empty channel, so
     * whoever created a registered channel on another server -- or recreated it there during a split -- kept ops. */
    if (vet == 1) link_notify_channel_new(srv, chan, NULL);
    else if (vet == 2)
        for (int i = 0; i < nj; i++) if (joined[i].rank) link_notify_merge_ranks(srv, chan, joined[i].c, joined[i].rank);
    /* forward the original, unchanged -- every server applies the TS rules itself */
    char fl[1200];
    const char *p2[14] = {msg->params[0], name, modes};
    for (int i = 0; i < nm; i++) p2[3 + i] = margs[i];
    irc_build(fl, sizeof fl, NULL, 0, from->sid, "SJOIN", p2, 3 + nm, members);
    flood(srv, lc, fl);
}

static void handle_bmask(server_t *srv, link_conn_t *lc, irc_message_t *msg) {
    netserver_t *from = src_server(srv, lc, msg->prefix);
    if (!from && msg->prefix && lc->nserver && strcmp(msg->prefix, lc->nserver->sid) == 0) from = lc->nserver;
    if (!from || msg->nparams < 4) return;
    channel_t *chan = server_find_channel(srv, msg->params[1]);
    if (!chan) return;
    long ts = atol(msg->params[0]);
    char kind = msg->params[2][0];
    if (ts <= chan->created) { /* their channel is the same age or older: its lists count */
        masklist_t *ml = kind == 'b' ? &chan->bans : kind == 'e' ? &chan->exceptions : kind == 'I' ? &chan->invex : NULL;
        if (ml) {
            char copy[800];
            const char *added[sizeof copy / 2];
            int n = 0;
            snprintf(copy, sizeof copy, "%s", msg->params[3]);
            char *save = NULL;
            for (char *m = strtok_r(copy, " ", &save); m; m = strtok_r(NULL, " ", &save)) if (masklist_add(ml, m) == 0) added[n++] = m;
            tell_masks(chan, from->name, '+', kind, added, n);
        }
    }
    char fl[1000];
    const char *p[] = {msg->params[0], msg->params[1], msg->params[2]};
    irc_build(fl, sizeof fl, NULL, 0, from->sid, "BMASK", p, 3, msg->params[3]);
    flood(srv, lc, fl);
}

static void handle_tb(server_t *srv, link_conn_t *lc, irc_message_t *msg) {
    netserver_t *from = src_server(srv, lc, msg->prefix);
    if (!from && msg->prefix && lc->nserver && strcmp(msg->prefix, lc->nserver->sid) == 0) from = lc->nserver;
    if (!from || msg->nparams < 4) return;
    channel_t *chan = server_find_channel(srv, msg->params[0]);
    if (chan && strcasecmp(lc->sjoin_lost, chan->name) != 0) { /* not from a channel younger than ours, whose SJOIN just lost */
        long ts = atol(msg->params[1]);
        /* The newer topic wins, so one changed during a netsplit survives the relink (it used to revert to the older one).
         * Same second: the text decides, so both sides still pick the same one. */
        int cmp = strcmp(msg->params[3], chan->topic);
        if (cmp && (!chan->topic[0] || ts > (long)chan->topic_time || (ts == (long)chan->topic_time && cmp > 0))) {
            snprintf(chan->topic, sizeof chan->topic, "%.*s", TOPIC_MAX_LEN, msg->params[3]);
            snprintf(chan->topic_setter, sizeof chan->topic_setter, "%s", msg->params[2]);
            chan->topic_time = (time_t)ts;
            char line[600];
            const char *p[] = {chan->name};
            irc_build(line, sizeof line, NULL, 0, msg->params[2], "TOPIC", p, 1, chan->topic);
            server_broadcast_channel(chan, line, NULL);
        }
    }
    char fl[700];
    const char *p[] = {msg->params[0], msg->params[1], msg->params[2]};
    irc_build(fl, sizeof fl, NULL, 0, from->sid, "TB", p, 3, msg->params[3]);
    flood(srv, lc, fl);
}

static void handle_join(server_t *srv, link_conn_t *lc, irc_message_t *msg) {
    client_t *u = src_user(srv, lc, msg->prefix);
    if (!u || msg->nparams < 2) return;
    long ts = atol(msg->params[0]);
    const char *name = msg->params[1];
    if (!irc_valid_channel(name, 50)) return;
    channel_t *chan = server_find_channel(srv, name);
    int is_new = !chan;
    if (!chan) {
        chan = server_get_or_create_channel(srv, name);
        if (!chan) return;
        chan->modes = 0;
        chan->created = ts > 0 ? ts : time(NULL);
    }
    if (!channel_find_member(chan, u)) {
        member_t *m = channel_add_member(chan, u);
        if (m) {
            server_attach_membership(u, chan);
            if ((chan->modes & CMODE_DELAYJOIN) && m->rank == 0) m->hidden = 1;
            cmd_announce_join(chan, u);
        }
    }
    if (is_new) link_notify_channel_new(srv, chan, NULL);
    char fl[300];
    const char *p[] = {msg->params[0], name};
    irc_build(fl, sizeof fl, NULL, 0, u->uid, "JOIN", p, 2, NULL);
    flood(srv, lc, fl);
}

static void handle_part(server_t *srv, link_conn_t *lc, irc_message_t *msg) {
    client_t *u = src_user(srv, lc, msg->prefix);
    if (!u || msg->nparams < 1) return;
    channel_t *chan = server_find_channel(srv, msg->params[0]);
    const char *reason = msg->nparams > 1 ? msg->params[msg->nparams - 1] : NULL;
    if (chan) {
        member_t *m = channel_find_member(chan, u);
        if (m) {
            char prefix[320], line[500];
            client_prefix(u, prefix, sizeof prefix);
            const char *p[] = {chan->name};
            irc_build(line, sizeof line, NULL, 0, prefix, "PART", p, 1, PRIVACY_REASON(srv, reason));
            server_history_event(srv, chan, line);
            member_t *pm, *ptmp;
            HASH_ITER(hh, chan->members, pm, ptmp)
                if (channel_member_visible(chan, m, pm)) client_send(pm->client, line);
            channel_remove_member(chan, u);
            server_detach_membership(u, chan);
            server_maybe_drop_channel(srv, chan);
        }
    }
    char fl[500];
    const char *p[] = {msg->params[0]};
    irc_build(fl, sizeof fl, NULL, 0, u->uid, "PART", p, 1, reason);
    flood(srv, lc, fl);
}

static void handle_kick(server_t *srv, link_conn_t *lc, irc_message_t *msg) {
    if (msg->nparams < 2) return;
    client_t *kicker = src_user(srv, lc, msg->prefix);
    netserver_t *ks = kicker ? NULL : src_server(srv, lc, msg->prefix);
    if (!kicker && !ks) return;
    channel_t *chan = server_find_channel(srv, msg->params[0]);
    client_t *target = netsync_find_uid(srv, msg->params[1]);
    const char *reason = msg->nparams > 2 ? msg->params[msg->nparams - 1] : "Kicked";
    if (chan && target && channel_find_member(chan, target)) {
        char prefix[320], line[500];
        if (kicker) client_prefix(kicker, prefix, sizeof prefix); else snprintf(prefix, sizeof prefix, "%s", ks->name);
        const char *p[] = {chan->name, target->nick};
        irc_build(line, sizeof line, NULL, 0, prefix, "KICK", p, 2, reason);
        server_broadcast_channel(chan, line, NULL);
        channel_remove_member(chan, target);
        server_detach_membership(target, chan);
        server_maybe_drop_channel(srv, chan);
    }
    char fl[500];
    const char *p[] = {msg->params[0], msg->params[1]};
    irc_build(fl, sizeof fl, NULL, 0, msg->prefix, "KICK", p, 2, reason);
    flood(srv, lc, fl);
}

static void handle_topic(server_t *srv, link_conn_t *lc, irc_message_t *msg) {
    client_t *u = src_user(srv, lc, msg->prefix);
    netserver_t *s = u ? NULL : src_server(srv, lc, msg->prefix);
    if ((!u && !s) || msg->nparams < 2) return;
    channel_t *chan = server_find_channel(srv, msg->params[0]);
    const char *text = msg->params[msg->nparams - 1];
    if (chan) {
        char prefix[320], line[700];
        if (u) client_prefix(u, prefix, sizeof prefix); else snprintf(prefix, sizeof prefix, "%s", s->name);
        snprintf(chan->topic, sizeof chan->topic, "%.*s", TOPIC_MAX_LEN, text);
        snprintf(chan->topic_setter, sizeof chan->topic_setter, "%s", prefix);
        chan->topic_time = time(NULL);
        const char *p[] = {chan->name};
        irc_build(line, sizeof line, NULL, 0, prefix, "TOPIC", p, 1, chan->topic);
        server_broadcast_channel(chan, line, NULL);
    }
    char fl[700];
    const char *p[] = {msg->params[0]};
    irc_build(fl, sizeof fl, NULL, 0, msg->prefix, "TOPIC", p, 1, text);
    flood(srv, lc, fl);
}

/* :src MODE #chan <modes> [args]  -- args for o/h/v/q/a are UIDs on the wire, nicks for our local members. */
static void handle_mode(server_t *srv, link_conn_t *lc, irc_message_t *msg) {
    if (msg->nparams < 2) return;
    client_t *u = src_user(srv, lc, msg->prefix);
    netserver_t *s = u ? NULL : src_server(srv, lc, msg->prefix);
    if (!u && !s) return;
    if (msg->params[0][0] != '#') return;
    channel_t *chan = server_find_channel(srv, msg->params[0]);
    if (chan) {
        char prefix[320];
        if (u) client_prefix(u, prefix, sizeof prefix); else snprintf(prefix, sizeof prefix, "%s", s->name);
        char outflags[64], outparams[8][260];
        size_t of = 0;
        int nout = 0;
        char sign = '+', cursign = 0;
        int ai = 2;
        for (const char *c = msg->params[1]; *c && of + 3 < sizeof outflags && nout < 8; c++) {
            if (*c == '+' || *c == '-') { sign = *c; continue; }
            const char *arg = NULL;
            int takes = strchr("kbeIohvqa", *c) != NULL || (sign == '+' && strchr("lfjL", *c) != NULL);
            if (takes && ai < msg->nparams) arg = msg->params[ai++];
            unsigned bit = channel_flag_bit(*c);
            int emit = 1;
            const char *outarg = NULL;
            char tmpnick[NICKLEN];
            if (bit) {
                if (sign == '+') chan->modes |= bit; else chan->modes &= ~bit;
                if (sign == '-' && bit == CMODE_DELAYJOIN) {
                    member_t *hm, *ht;
                    HASH_ITER(hh, chan->members, hm, ht) if (hm->hidden) channel_reveal_member(chan, hm);
                }
            } else if (*c == 'k') {
                if (sign == '+' && arg) { snprintf(chan->key, sizeof chan->key, "%s", arg); chan->modes |= CMODE_K; outarg = arg; }
                else { chan->key[0] = '\0'; chan->modes &= ~CMODE_K; outarg = "*"; }
            } else if (*c == 'l') {
                if (sign == '+' && arg) { chan->limit = atoi(arg); chan->modes |= CMODE_L; outarg = arg; } else { chan->limit = 0; chan->modes &= ~CMODE_L; }
            } else if (*c == 'f' || *c == 'j') {
                int n, secs;
                if (sign == '+' && arg && *c == 'f') {
                    emit = channel_set_flood(chan, arg) == 0;
                    outarg = arg;
                } else if (sign == '+' && arg && sscanf(arg, "%d:%d", &n, &secs) == 2) {
                    { chan->jt_joins = n; chan->jt_secs = secs; chan->jt_count = 0; chan->jt_start = 0; chan->modes |= CMODE_JTHROT; }
                    outarg = arg;
                } else if (sign == '-') {
                    if (*c == 'f') channel_clear_flood(chan);
                    else { chan->modes &= ~CMODE_JTHROT; chan->jt_joins = chan->jt_secs = 0; }
                } else emit = 0;
            } else if (*c == 'L') {
                if (sign == '+' && arg) { snprintf(chan->redirect, sizeof chan->redirect, "%s", arg); chan->modes |= CMODE_REDIRECT; outarg = arg; }
                else { chan->redirect[0] = '\0'; chan->modes &= ~CMODE_REDIRECT; }
            } else if (*c == 'b' || *c == 'e' || *c == 'I') {
                masklist_t *ml = *c == 'b' ? &chan->bans : *c == 'e' ? &chan->exceptions : &chan->invex;
                if (!arg) emit = 0;
                else { emit = (sign == '+' ? masklist_add(ml, arg) : masklist_del(ml, arg)) == 0; outarg = arg; }
            } else if (strchr("ohvqa", *c)) {
                client_t *t = arg ? netsync_find_uid(srv, arg) : NULL;
                member_t *tm = t ? channel_find_member(chan, t) : NULL;
                if (!tm) emit = 0;
                else {
                    int rk = *c == 'o' ? RANK_OP : *c == 'h' ? RANK_HALFOP : *c == 'v' ? RANK_VOICE : *c == 'q' ? RANK_OWNER : RANK_ADMIN;
                    if (sign == '+') {
                        tm->rank |= rk;
                        if (*c == 'q' || *c == 'a') tm->rank |= RANK_OP;
                        if (tm->hidden) channel_reveal_member(chan, tm);
                    } else {
                        tm->rank &= ~rk;
                        if (*c == 'o') tm->rank &= ~(RANK_ADMIN | RANK_OWNER);
                    }
                    snprintf(tmpnick, sizeof tmpnick, "%s", t->nick);
                    outarg = tmpnick;
                }
            } else emit = 0;
            if (!emit) continue;
            if (cursign != sign) { outflags[of++] = sign; cursign = sign; }
            outflags[of++] = *c;
            if (outarg) snprintf(outparams[nout++], sizeof outparams[0], "%s", outarg);
        }
        outflags[of] = '\0';
        if (of > 1) {
            const char *p[8];
            for (int i = 0; i < nout; i++) p[i] = outparams[i];
            server_tell_modes(chan, prefix, outflags, p, nout, 8);
        }
    }
    char fl[900];
    const char *p[12] = {msg->params[0], msg->params[1]};
    int np = 2;
    for (int i = 2; i < msg->nparams && np < 12; i++) p[np++] = msg->params[i];
    irc_build(fl, sizeof fl, NULL, 0, msg->prefix, "MODE", p, np, NULL);
    flood(srv, lc, fl);
}

/* --- receiving: messages and the rest ---------------------------------------------------------------------- */

static void fwd_message(server_t *srv, link_conn_t *lc, irc_message_t *msg, const netserver_t *only_dest) {
    char line[1500];
    irc_tag_t tags[IRC_MAX_TAGS];
    for (int i = 0; i < msg->ntags; i++) tags[i] = msg->tags[i];
    const char *p[2] = {msg->params[0], NULL};
    int hastext = msg->nparams > 1;
    irc_build(line, sizeof line, tags, msg->ntags, msg->prefix, msg->command, p, 1, hastext ? msg->params[msg->nparams - 1] : NULL);
    if (only_dest) route_to(srv, only_dest, line); else flood(srv, lc, line);
}

static void handle_message(server_t *srv, link_conn_t *lc, irc_message_t *msg) {
    client_t *from = src_user(srv, lc, msg->prefix);
    if (!from || msg->nparams < 1) return;
    const char *target = msg->params[0];
    const char *text = msg->nparams > 1 ? msg->params[msg->nparams - 1] : "";
    client_t *tu = strlen(target) == UID_LEN ? netsync_find_uid(srv, target) : NULL;
    if (tu) { /* addressed to one user */
        if (!tu->remote) cmd_deliver_remote_message(srv, from, msg->command, target, text, msg);
        else fwd_message(srv, lc, msg, tu->nserver);
        return;
    }
    cmd_deliver_remote_message(srv, from, msg->command, target, text, msg); /* a channel (maybe @#chan) */
    fwd_message(srv, lc, msg, NULL);
}

/* :<uid> MLINE <#chan|uid> <msgid> <c|-> :<text> -- one line of a multiline batch; its PRIVMSG/NOTICE follows. Passed on
 * the way the message itself will be, and kept for it when it is for us (a channel, or one of our users). */
static void handle_mline(server_t *srv, link_conn_t *lc, irc_message_t *msg) {
    client_t *from = src_user(srv, lc, msg->prefix);
    if (!from || msg->nparams < 4) return;
    const char *target = msg->params[0];
    char fl[700];
    irc_build(fl, sizeof fl, NULL, 0, msg->prefix, "MLINE", (const char *[]){target, msg->params[1], msg->params[2]}, 3, msg->params[3]);
    client_t *tu = strlen(target) == UID_LEN ? netsync_find_uid(srv, target) : NULL;
    if (tu && tu->remote) { route_to(srv, tu->nserver, fl); return; }
    if (!tu) flood(srv, lc, fl);
    cmd_ml_part(srv, from, msg->params[1], msg->params[2][0] == 'c', msg->params[3]);
}

/* :<uid> REDACT <#chan|uid> <msgid> [:reason] -- authorised by the sender's server; we forget it and tell our users. */
static void handle_redact(server_t *srv, link_conn_t *lc, irc_message_t *msg) {
    client_t *from = src_user(srv, lc, msg->prefix);
    if (!from || msg->nparams < 2) return;
    const char *target = msg->params[0], *msgid = msg->params[1];
    const char *reason = msg->nparams > 2 ? msg->params[msg->nparams - 1] : NULL;
    char fl[700];
    irc_build(fl, sizeof fl, NULL, 0, msg->prefix, "REDACT", (const char *[]){target, msgid}, 2, reason);
    client_t *tu = target[0] != '#' && strlen(target) == UID_LEN ? netsync_find_uid(srv, target) : NULL;
    if (tu) {
        if (!tu->remote) cmd_apply_redact(srv, from, NULL, tu, msgid, reason);
        else if (tu->nserver) route_to(srv, tu->nserver, fl);
        return;
    }
    channel_t *chan = server_find_channel(srv, target);
    if (chan) cmd_apply_redact(srv, from, chan, NULL, msgid, reason);
    flood(srv, lc, fl);
}

static void handle_invite(server_t *srv, link_conn_t *lc, irc_message_t *msg) {
    client_t *from = src_user(srv, lc, msg->prefix);
    if (!from || msg->nparams < 2) return;
    client_t *target = netsync_find_uid(srv, msg->params[0]);
    channel_t *chan = server_find_channel(srv, msg->params[1]);
    if (target && !target->remote) { /* the invitee is ours: tell them and remember the invite for +i */
        char prefix[320], line[400];
        client_prefix(from, prefix, sizeof prefix);
        irc_build(line, sizeof line, NULL, 0, prefix, "INVITE", (const char *[]){target->nick}, 1, msg->params[1]);
        client_send(target, line);
        if (chan && (chan->modes & CMODE_I)) channel_invite_add(chan, client_invite_key(target));
    }
    if (chan) { /* invite-notify for our ops */
        char prefix[320], nl[400];
        client_prefix(from, prefix, sizeof prefix);
        const char *tn = target ? target->nick : msg->params[0];
        irc_build(nl, sizeof nl, NULL, 0, prefix, "INVITE", (const char *[]){tn, chan->name}, 2, NULL);
        member_t *m, *tmp;
        HASH_ITER(hh, chan->members, m, tmp)
            if (!m->client->remote && m->client != target && (m->rank & (RANK_OP | RANK_HALFOP)) && (m->client->caps & CAP_INVITE_NOTIFY))
                client_send(m->client, nl);
    }
    char fl[300];
    irc_build(fl, sizeof fl, NULL, 0, from->uid, "INVITE", (const char *[]){msg->params[0], msg->params[1]}, 2, NULL);
    flood(srv, lc, fl);
}

static void handle_push(server_t *srv, link_conn_t *lc, irc_message_t *msg) {
    if (msg->nparams < 2) return;
    client_t *target = netsync_find_uid(srv, msg->params[0]);
    if (!target) return;
    if (!target->remote) { client_send(target, msg->params[msg->nparams - 1]); return; }
    char fl[900];
    irc_build(fl, sizeof fl, NULL, 0, msg->prefix, "PUSH", (const char *[]){msg->params[0]}, 1, msg->params[msg->nparams - 1]);
    route_to(srv, target->nserver, fl);
    (void)lc;
}

static void handle_wallops(server_t *srv, link_conn_t *lc, irc_message_t *msg) {
    client_t *from = src_user(srv, lc, msg->prefix);
    if (!from || msg->nparams < 1) return;
    const char *text = msg->params[msg->nparams - 1];
    int globops = strcasecmp(msg->command, "GLOBOPS") == 0;
    char prefix[320], line[600];
    client_prefix(from, prefix, sizeof prefix);
    irc_build(line, sizeof line, NULL, 0, prefix, globops ? "GLOBOPS" : "WALLOPS", NULL, 0, text);
    client_t *u, *tmp;
    HASH_ITER(hh, srv->users, u, tmp)
        if (!u->remote && ((globops && (u->umodes & UMODE_O)) || (!globops && (u->umodes & UMODE_W)))) client_send(u, line);
    char fl[600];
    irc_build(fl, sizeof fl, NULL, 0, from->uid, globops ? "GLOBOPS" : "WALLOPS", NULL, 0, text);
    flood(srv, lc, fl);
}

static void handle_gline(server_t *srv, link_conn_t *lc, irc_message_t *msg) {
    if (limited_link(srv, lc)) { /* network-wide bans are not a local oper's: this also keeps the leaf's burst and spam-filter SHUNs local */
        log_debug("netsync", "%s %s from %s dropped (oper_scope = local)", msg->command, msg->nparams ? msg->params[0] : "", lc->peer_name);
        return;
    }
    netserver_t *s = src_server(srv, lc, msg->prefix);
    if (!s && msg->prefix && lc->nserver && strcmp(msg->prefix, lc->nserver->sid) == 0) s = lc->nserver;
    if (!s || msg->nparams < 4) return;
    long exp = atol(msg->params[2]);
    long dur = exp > 0 ? exp - (long)time(NULL) : 0;
    if (exp > 0 && dur <= 0) return; /* already expired */
    /* SHUN, and a global Z-line or ELINE (GZLINE/GELINE: older servers ignore them), travel the same way */
    const char *c = msg->command;
    const char *type = !strcmp(c, "SHUN") ? "S" : !strcmp(c, "GZLINE") ? "Z" : !strcmp(c, "GELINE") ? "E" : "G";
    server_kline_add(srv, msg->params[0], msg->params[3], msg->params[1], type, dur);
    if (type[0] == 'Z' || type[0] == 'E') {
        kline_entry_t *k = server_kline_find(srv, msg->params[0], type[0]);
        if (k && !k->global) { k->global = 1; srv->klines_dirty = 1; } /* a local line on the same mask becomes the network's */
    }
    if (type[0] == 'G' || type[0] == 'Z') { /* SHUN and ELINE disconnect nobody */
        char rsn[300];
        snprintf(rsn, sizeof rsn, "%s-Lined: %s", type, msg->params[3]);
        server_kline_enforce(srv, msg->params[0], type, rsn, NULL);
    }
    char fl[600];
    const char *p[] = {msg->params[0], msg->params[1], msg->params[2]};
    irc_build(fl, sizeof fl, NULL, 0, s->sid, msg->command, p, 3, msg->params[3]);
    flood(srv, lc, fl);
}

static void handle_ungline(server_t *srv, link_conn_t *lc, irc_message_t *msg) {
    if (msg->nparams < 1) return;
    if (limited_link(srv, lc)) { log_debug("netsync", "%s %s from %s dropped (oper_scope = local)", msg->command, msg->params[0], lc->peer_name); return; }
    netserver_t *s = src_server(srv, lc, msg->prefix);
    if (!s && msg->prefix && lc->nserver && strcmp(msg->prefix, lc->nserver->sid) == 0) s = lc->nserver;
    if (!s) return;
    const char *c = msg->command;
    char type = !strcmp(c, "UNSHUN") ? 'S' : !strcmp(c, "UNGZLINE") ? 'Z' : !strcmp(c, "UNGELINE") ? 'E' : 'G';
    server_kline_remove_typed(srv, msg->params[0], type, s->name); /* never a K-line with that mask */
    char fl[300];
    irc_build(fl, sizeof fl, NULL, 0, msg->prefix, msg->command, (const char *[]){msg->params[0]}, 1, NULL);
    flood(srv, lc, fl);
}

/* :<sid> CLASS CLEAR | ADD :<definition> | DEL <origin> :<name> -- a server's global connection classes, as a set (classes.c keeps them);
 * a leaf the hub limits to its own server has none to send. A DEL is passed toward the owner, which drops the class and sends its set again. */
static void handle_class(server_t *srv, link_conn_t *lc, irc_message_t *msg) {
    if (msg->nparams < 1) return;
    if (limited_link(srv, lc)) { log_debug("netsync", "CLASS from %s dropped (oper_scope = local)", lc->peer_name); return; }
    netserver_t *s = src_server(srv, lc, msg->prefix);
    if (!s && msg->prefix && lc->nserver && strcmp(msg->prefix, lc->nserver->sid) == 0) s = lc->nserver;
    if (!s) return;
    if (!strcasecmp(msg->params[0], "DEL")) {
        if (msg->nparams < 3) return;
        if (strcmp(msg->params[1], self_sid(srv)) == 0) { classes_global_del(srv, msg->params[2], s->name); return; }
        netserver_t *o = netsync_find_sid(srv, msg->params[1]);
        if (!o || !o->route || o->route == lc) return;
        char fwd[400];
        irc_build(fwd, sizeof fwd, NULL, 0, s->sid, "CLASS", (const char *[]){"DEL", o->sid}, 2, msg->params[2]);
        send_link(o->route, fwd);
        return;
    }
    const char *rule = msg->nparams > 1 ? msg->params[1] : NULL;
    if (srv->cfg.links.accept_global_classes) classes_net_receive(srv, s->sid, msg->params[0], rule);
    char fl[1400]; /* passed on whether or not this server applies it: the servers behind it may */
    irc_build(fl, sizeof fl, NULL, 0, s->sid, "CLASS", (const char *[]){msg->params[0]}, 1, rule);
    flood(srv, lc, fl);
}

/* :<sid> XLN <Q|R|X> <mask> <setter> <expires> :<reason> -- a Q-line, RESV or X-line (xline.h); a leaf the hub limits to its own
 * server has none to send, like its GLINEs. */
static void handle_xln(server_t *srv, link_conn_t *lc, irc_message_t *msg) {
    if (limited_link(srv, lc)) { log_debug("netsync", "XLN from %s dropped (oper_scope = local)", lc->peer_name); return; }
    netserver_t *s = src_server(srv, lc, msg->prefix);
    if (!s && msg->prefix && lc->nserver && strcmp(msg->prefix, lc->nserver->sid) == 0) s = lc->nserver;
    if (!s || msg->nparams < 5 || !msg->params[0][0] || msg->params[0][1] || !strchr("QRX", msg->params[0][0])) return;
    long exp = atol(msg->params[3]);
    if (exp > 0 && exp <= (long)time(NULL)) return; /* already expired */
    if (xline_add(srv, msg->params[0][0], msg->params[1], msg->params[4], msg->params[2], (time_t)exp) && server_synced(s)) /* not the burst's */
        xline_snote(srv, msg->params[0][0], msg->params[1], msg->params[2], msg->params[4]);
    char fl[700];
    irc_build(fl, sizeof fl, NULL, 0, s->sid, "XLN", (const char *[]){msg->params[0], msg->params[1], msg->params[2], msg->params[3]}, 4, msg->params[4]);
    flood(srv, lc, fl);
}

static void handle_unxln(server_t *srv, link_conn_t *lc, irc_message_t *msg) {
    if (msg->nparams < 2 || !msg->params[0][0] || msg->params[0][1] || !strchr("QRX", msg->params[0][0])) return;
    if (limited_link(srv, lc)) { log_debug("netsync", "UNXLN from %s dropped (oper_scope = local)", lc->peer_name); return; }
    netserver_t *s = src_server(srv, lc, msg->prefix);
    if (!s && msg->prefix && lc->nserver && strcmp(msg->prefix, lc->nserver->sid) == 0) s = lc->nserver;
    if (!s) return;
    if (xline_remove(srv, msg->params[0][0], msg->params[1])) xline_snote(srv, msg->params[0][0], msg->params[1], s->name, NULL);
    char fl[400];
    irc_build(fl, sizeof fl, NULL, 0, msg->prefix, "UNXLN", (const char *[]){msg->params[0], msg->params[1]}, 2, NULL);
    flood(srv, lc, fl);
}

/* :<sid> SPAMFILTER CLEAR | ADD :<rule> -- a server's global spam rules, as a set (spam.c keeps them). A leaf the hub limits to
 * its own server (oper_scope = local) has no network-wide rules: what it sends is dropped here, like its GLINEs. */
static void handle_spamfilter(server_t *srv, link_conn_t *lc, irc_message_t *msg) {
    if (msg->nparams < 1) return;
    if (limited_link(srv, lc)) { log_debug("netsync", "SPAMFILTER from %s dropped (oper_scope = local)", lc->peer_name); return; }
    netserver_t *s = src_server(srv, lc, msg->prefix);
    if (!s && msg->prefix && lc->nserver && strcmp(msg->prefix, lc->nserver->sid) == 0) s = lc->nserver;
    if (!s) return;
    if (!strcasecmp(msg->params[0], "DEL")) { /* :<sid> SPAMFILTER DEL <origin> :<rule> -- the owner drops it; everyone else passes it on toward the owner */
        if (msg->nparams < 3) return;
        if (strcmp(msg->params[1], self_sid(srv)) == 0) { spam_global_del(srv, msg->params[2], s->name); return; }
        netserver_t *o = netsync_find_sid(srv, msg->params[1]);
        if (!o || !o->route || o->route == lc) return;
        char fwd[800];
        irc_build(fwd, sizeof fwd, NULL, 0, s->sid, "SPAMFILTER", (const char *[]){"DEL", o->sid}, 2, msg->params[2]);
        send_link(o->route, fwd);
        return;
    }
    const char *rule = msg->nparams > 1 ? msg->params[1] : NULL;
    spam_net_receive(srv, s->sid, msg->params[0], rule);
    char fl[800];
    irc_build(fl, sizeof fl, NULL, 0, s->sid, "SPAMFILTER", (const char *[]){msg->params[0]}, 1, rule);
    flood(srv, lc, fl);
}

/* :<sid> RSQUIT <sid> :reason -- somebody asked for a server to be squit. Executed by the server directly linked to it;
 * everyone else passes the request along toward it. */
static void handle_rsquit(server_t *srv, link_conn_t *lc, irc_message_t *msg) {
    if (msg->nparams < 1) return;
    if (limited_link(srv, lc)) { scope_deny(srv, lc, NULL, "SQUIT of another server"); return; } /* its own uplink closes locally, never as an RSQUIT */
    netserver_t *s = netsync_find_sid(srv, msg->params[0]);
    if (!s || s == srv->self_srv) return;
    if (s->route && s == s->route->nserver) {
        log_info("netsync", "RSQUIT: closing the link to %s on request", s->name);
        link_close_why(srv, s->route, msg->nparams > 1 ? msg->params[msg->nparams - 1] : "SQUIT");
        return;
    }
    char fl[300];
    irc_build(fl, sizeof fl, NULL, 0, msg->prefix, "RSQUIT", (const char *[]){msg->params[0]}, 1, msg->nparams > 1 ? msg->params[msg->nparams - 1] : "SQUIT");
    route_to(srv, s, fl);
    (void)lc;
}

/* :<uid> CERTFP <fingerprint|*> -- the user's TLS client certificate, or "*" for none (an always-on session resumed by a
 * connection without one). */
static void handle_certfp(server_t *srv, link_conn_t *lc, irc_message_t *msg) {
    client_t *u = src_user(srv, lc, msg->prefix);
    if (!u || msg->nparams < 1 || strlen(msg->params[0]) >= sizeof u->certfp) return;
    snprintf(u->certfp, sizeof u->certfp, "%s", strcmp(msg->params[0], "*") ? msg->params[0] : "");
    link_svc_user(srv, u, SVC_EV_USER);
    char fl[200];
    irc_build(fl, sizeof fl, NULL, 0, u->uid, "CERTFP", (const char *[]){u->certfp[0] ? u->certfp : "*"}, 1, NULL);
    flood(srv, lc, fl);
}

/* Toward `dest`: a UID (its server), or a connection id "<sid>.<conn_id>" (that server). */
static const netserver_t *svc_route(server_t *srv, const char *dest) {
    const char *dot = strchr(dest, '.');
    if (dot) {
        char sid[SID_LEN + 1];
        if (dot - dest != SID_LEN) return NULL;
        snprintf(sid, sizeof sid, "%.*s", SID_LEN, dest);
        return netsync_find_sid(srv, sid);
    }
    client_t *u = netsync_find_uid(srv, dest);
    return u ? u->nserver : NULL;
}

void netsync_svcrelay(server_t *srv, const char *dest, const char *line) {
    const netserver_t *to = svc_route(srv, dest);
    if (!to || to == srv->self_srv) return;
    char out[1000];
    irc_build(out, sizeof out, NULL, 0, self_sid(srv), "SVCRELAY", (const char *[]){dest}, 1, line);
    route_to(srv, to, out);
}

/* :<sid> SVCRELAY <dest> :<line> -- account-services traffic between a user's server and the one services link to. Ours:
 * to the services link (dest is its NickServ) or applied to our client (svc_command); else passed on. */
static void handle_svcrelay(server_t *srv, link_conn_t *lc, irc_message_t *msg) {
    if (msg->nparams < 2 || !src_server(srv, lc, msg->prefix)) return;
    const char *dest = msg->params[0], *line = msg->params[msg->nparams - 1];
    const netserver_t *to = svc_route(srv, dest);
    if (!to) return;
    if (!strncmp(line, "SVCVHOST ", 9) && limited_link(srv, lc)) { scope_deny(srv, lc, NULL, "VHOST"); return; } /* a network-wide edit, from opers kept to their own server */
    if (to != srv->self_srv) {
        char out[1000];
        irc_build(out, sizeof out, NULL, 0, msg->prefix, "SVCRELAY", (const char *[]){dest}, 1, line);
        route_to(srv, to, out);
        return;
    }
    client_t *u = strchr(dest, '.') ? NULL : netsync_find_uid(srv, dest);
    if (u && u->is_service && u->link_conn) { link_forward_line(u->link_conn, line); return; }
    char buf[1000];
    snprintf(buf, sizeof buf, "%s", line);
    irc_message_t m;
    if (irc_parse_line(buf, &m) != 0) return;
    if (!strcmp(m.command, "SVSOPER") || !strcmp(m.command, "SVSHOST")) { /* makes an oper / sets a host: only the server that runs services may say it, not just any linked server */
        netserver_t *from = src_server(srv, lc, msg->prefix);
        if (m.command[3] == 'O' && netsync_opers_limited(srv, lc)) { scope_deny(srv, lc, NULL, "SVSOPER"); return; } /* a server whose opers are limited makes none here */
        if (!from || strcasecmp(from->name, services_home(srv)) != 0) {
            log_warn("netsync", "%s relayed by %s refused: services do not run there", m.command, from ? from->name : lc->peer_name);
            return;
        }
    }
    svc_command(srv, NULL, &m);
}

static void handle_rename(server_t *srv, link_conn_t *lc, irc_message_t *msg) {
    client_t *u = src_user(srv, lc, msg->prefix);
    if (!u || msg->nparams < 2) return;
    channel_t *chan = server_find_channel(srv, msg->params[0]);
    const char *reason = msg->nparams > 2 ? msg->params[msg->nparams - 1] : "No reason";
    channel_t *clash = server_find_channel(srv, msg->params[1]);
    if (chan && (!clash || (clash == chan && strcmp(chan->name, msg->params[1]) != 0) /* only its case changes */) && irc_valid_channel(msg->params[1], 50)) cmd_channel_rename_apply(srv, chan, u, msg->params[1], reason);
    char fl[500];
    irc_build(fl, sizeof fl, NULL, 0, u->uid, "RENAME", (const char *[]){msg->params[0], msg->params[1]}, 2, reason);
    flood(srv, lc, fl);
}

/* :<uid> RQUERY <sid> <VERB> [args] -- a user elsewhere asked this server (WHOIS of one of ours, VERSION <us>...); client_reply
 * sends the answers back to them as PUSH lines. */
static void handle_snote(server_t *srv, link_conn_t *lc, irc_message_t *msg);
static void handle_gnotice(server_t *srv, link_conn_t *lc, irc_message_t *msg);

static void handle_rquery(server_t *srv, link_conn_t *lc, irc_message_t *msg) {
    static const struct { const char *name; void (*fn)(server_t *, client_t *, irc_message_t *); } CMDS[] = {
        {"WHOIS", cmd_whois}, {"VERSION", cmd_version}, {"TIME", cmd_time}, {"ADMIN", cmd_admin}, {"MOTD", cmd_motd}, {"INFO", cmd_info},
        {"STATS", cmd_stats}, {"TRACE", cmd_trace}, {"REHASH", cmd_rehash}, /* REHASH: the oper's own server checked the rehash privilege */
    };
    client_t *u = src_user(srv, lc, msg->prefix);
    if (!u || msg->nparams < 2) return;
    netserver_t *dest = netsync_find_sid(srv, msg->params[0]);
    if (!dest) return;
    if ((u->umodes & UMODE_O) && limited_link(srv, lc) && (!strcasecmp(msg->params[1], "REHASH") || !strcasecmp(msg->params[1], "STATS") || !strcasecmp(msg->params[1], "TRACE"))) {
        scope_deny(srv, lc, u, msg->params[1]); /* another server's config and stats are not a local oper's */
        return;
    }
    if (dest != srv->self_srv) {
        char fl[600];
        irc_build(fl, sizeof fl, NULL, 0, u->uid, "RQUERY", (const char **)msg->params, msg->nparams, NULL);
        route_to(srv, dest, fl);
        return;
    }
    for (size_t i = 0; i < sizeof CMDS / sizeof CMDS[0]; i++) {
        if (strcasecmp(msg->params[1], CMDS[i].name) != 0) continue;
        irc_message_t m;
        memset(&m, 0, sizeof m);
        m.command = msg->params[1];
        for (int k = 2; k < msg->nparams && m.nparams < IRC_MAX_PARAMS; k++) m.params[m.nparams++] = msg->params[k];
        if (CMDS[i].fn == cmd_whois && m.nparams != 1) return; /* exactly the nick: no further forwarding */
        if (CMDS[i].fn == cmd_trace && !(u->umodes & UMODE_O)) return;
        if (CMDS[i].fn == cmd_rehash && (m.nparams || !(u->umodes & UMODE_O))) return; /* opers only, no further hop */
        cmd_count_remote(srv, CMDS[i].name);
        CMDS[i].fn(srv, u, &m);
        return;
    }
}

void netsync_rquery(server_t *srv, client_t *cl, const netserver_t *dest, const char *verb, char **args, int nargs) {
    if (!cl->uid[0] || !dest || dest == srv->self_srv) return;
    const char *p[IRC_MAX_PARAMS] = {dest->sid, verb};
    int np = 2;
    for (int i = 0; i < nargs && np < IRC_MAX_PARAMS; i++) p[np++] = args[i];
    char line[600];
    irc_build(line, sizeof line, NULL, 0, cl->uid, "RQUERY", p, np, NULL);
    route_to(srv, dest, line);
}

/* :<operuid> ENCAP <uid> <CMD> [args...] -- an oper override aimed at a user on another server, run by that user's server
 * as if the (remote) oper had typed it there. The oper's own server already checked its privileges; replies to it are
 * dropped (it sees the effect -- the JOIN, NICK, host change -- through normal propagation). */
static void handle_encap(server_t *srv, link_conn_t *lc, irc_message_t *msg) {
    static const struct { const char *name; void (*fn)(server_t *, client_t *, irc_message_t *); } CMDS[] = {
        {"SAJOIN", cmd_sajoin}, {"SAPART", cmd_sapart}, {"SANICK", cmd_sanick}, {"CHGHOST", cmd_chghost}, {"CHGIDENT", cmd_chgident}, {"CHGNAME", cmd_chgname}, {"METADATA", cmd_metadata},
    };
    client_t *oper = src_user(srv, lc, msg->prefix);
    if (!oper || !(oper->umodes & UMODE_O) || msg->nparams < 3) return;
    if (limited_link(srv, lc)) { scope_deny(srv, lc, oper, msg->params[1]); return; } /* a command for a local user never crosses a link, so this is aimed elsewhere */
    client_t *target = netsync_find_uid(srv, msg->params[0]);
    if (!target) return;
    if (target->remote) { /* not ours yet: pass it on toward the user's server */
        char fl[900];
        irc_build(fl, sizeof fl, NULL, 0, msg->prefix, "ENCAP", (const char **)msg->params, msg->nparams - 1, msg->params[msg->nparams - 1]);
        route_to(srv, target->nserver, fl);
        return;
    }
    for (size_t i = 0; i < sizeof CMDS / sizeof CMDS[0]; i++) {
        if (strcasecmp(msg->params[1], CMDS[i].name) != 0) continue;
        irc_message_t m;
        memset(&m, 0, sizeof m);
        m.command = msg->params[1];
        m.params[m.nparams++] = target->nick;
        for (int k = 2; k < msg->nparams && m.nparams < IRC_MAX_PARAMS; k++) m.params[m.nparams++] = msg->params[k];
        log_info("netsync", "%s (on %s) used %s on %s", oper->nick, oper->nserver->name, CMDS[i].name, target->nick);
        CMDS[i].fn(srv, oper, &m);
        return;
    }
}

void netsync_encap(server_t *srv, client_t *oper, client_t *target, const char *cmd, char **args, int nargs) {
    if (!oper->uid[0] || !target->remote || !target->nserver) return;
    if (netsync_scope_refuse(srv, oper, cmd)) return;
    const char *p[IRC_MAX_PARAMS] = {target->uid, cmd};
    int np = 2;
    for (int i = 0; i < nargs - 1 && np < IRC_MAX_PARAMS; i++) p[np++] = args[i];
    char line[900]; /* the last argument as trailing: a middle parameter's spaces would turn into '_' (a SAPART reason, a CHGNAME realname) */
    irc_build(line, sizeof line, NULL, 0, oper->uid, "ENCAP", p, np, nargs > 0 ? args[nargs - 1] : NULL);
    route_to(srv, target->nserver, line);
    char m[300];
    snprintf(m, sizeof m, "%s is on %s -- %s sent there", target->nick, target->nserver->name, cmd);
    notice_self(srv, oper, m);
}

static void handle_defcon(server_t *srv, link_conn_t *lc, irc_message_t *msg);

void netsync_handle(server_t *srv, link_conn_t *lc, irc_message_t *msg) {
    if (!lc->nserver) return;
    const char *c = msg->command;
    if (!strcmp(c, "SERVER")) handle_server(srv, lc, msg);
    else if (!strcmp(c, "UID")) handle_uid(srv, lc, msg);
    else if (!strcmp(c, "NICK")) handle_nick(srv, lc, msg);
    else if (!strcmp(c, "QUIT")) handle_quit(srv, lc, msg);
    else if (!strcmp(c, "UMODE")) handle_umode(srv, lc, msg);
    else if (!strcmp(c, "AWAY")) handle_away(srv, lc, msg);
    else if (!strcmp(c, "DETACH")) handle_detach(srv, lc, msg);
    else if (!strcmp(c, "CHGHOST")) handle_chghost(srv, lc, msg);
    else if (!strcmp(c, "SETNAME")) handle_setname(srv, lc, msg);
    else if (!strcmp(c, "METADATA")) handle_metadata(srv, lc, msg);
    else if (!strcmp(c, "ACCOUNT")) handle_account(srv, lc, msg);
    else if (!strcmp(c, "KILL")) handle_kill(srv, lc, msg);
    else if (!strcmp(c, "SQUIT")) handle_squit(srv, lc, msg);
    else if (!strcmp(c, "SJOIN") || !strcmp(c, "JOIN")) {
        int prev = srv->fb_cur;
        if (srv->netjoin_lc == lc) srv->fb_cur = FB_NETJOIN;
        if (c[0] == 'S') handle_sjoin(srv, lc, msg); else handle_join(srv, lc, msg);
        srv->fb_cur = prev;
    }
    else if (!strcmp(c, "BMASK")) handle_bmask(srv, lc, msg);
    else if (!strcmp(c, "TB")) handle_tb(srv, lc, msg);
    else if (!strcmp(c, "PART")) handle_part(srv, lc, msg);
    else if (!strcmp(c, "KICK")) handle_kick(srv, lc, msg);
    else if (!strcmp(c, "TOPIC")) handle_topic(srv, lc, msg);
    else if (!strcmp(c, "MODE")) handle_mode(srv, lc, msg);
    else if (!strcmp(c, "PRIVMSG") || !strcmp(c, "NOTICE") || !strcmp(c, "TAGMSG")) handle_message(srv, lc, msg);
    else if (!strcmp(c, "INVITE")) handle_invite(srv, lc, msg);
    else if (!strcmp(c, "PUSH")) handle_push(srv, lc, msg);
    else if (!strcmp(c, "WALLOPS") || !strcmp(c, "GLOBOPS")) handle_wallops(srv, lc, msg);
    else if (!strcmp(c, "GLINE") || !strcmp(c, "SHUN") || !strcmp(c, "GZLINE") || !strcmp(c, "GELINE")) handle_gline(srv, lc, msg);
    else if (!strcmp(c, "UNGLINE") || !strcmp(c, "UNSHUN") || !strcmp(c, "UNGZLINE") || !strcmp(c, "UNGELINE")) handle_ungline(srv, lc, msg);
    else if (!strcmp(c, "CLASS")) handle_class(srv, lc, msg);
    else if (!strcmp(c, "DEFCON")) handle_defcon(srv, lc, msg);
    else if (!strcmp(c, "XLN")) handle_xln(srv, lc, msg);
    else if (!strcmp(c, "UNXLN")) handle_unxln(srv, lc, msg);
    else if (!strcmp(c, "SPAMFILTER")) handle_spamfilter(srv, lc, msg);
    else if (!strcmp(c, "RQUERY")) handle_rquery(srv, lc, msg);
    else if (!strcmp(c, "SNOTE")) handle_snote(srv, lc, msg);
    else if (!strcmp(c, "GNOTICE")) handle_gnotice(srv, lc, msg);
    else if (!strcmp(c, "RENAME")) handle_rename(srv, lc, msg);
    else if (!strcmp(c, "REDACT")) handle_redact(srv, lc, msg);
    else if (!strcmp(c, "MLINE")) handle_mline(srv, lc, msg);
    else if (!strcmp(c, "RSQUIT")) handle_rsquit(srv, lc, msg);
    else if (!strcmp(c, "SVCRELAY")) handle_svcrelay(srv, lc, msg);
    else if (!strcmp(c, "CERTFP")) handle_certfp(srv, lc, msg);
    else if (!strcmp(c, "ENCAP")) handle_encap(srv, lc, msg);
    else if (!strcmp(c, "OPERSCOPE")) handle_operscope(srv, lc, msg);
    else if (!strcmp(c, "EOB")) {
        netserver_t *from = src_server(srv, lc, msg->prefix);
        if (!from) from = lc->nserver;
        if (from) { /* it and everything it burst to us are synced; pass it on so servers further away know too */
            netserver_t *s, *tmp;
            HASH_ITER(hh, srv->servers, s, tmp) if (netsync_is_behind(s, from)) s->synced = 1;
            char line[64];
            irc_build(line, sizeof line, NULL, 0, from->sid, "EOB", NULL, 0, NULL);
            flood(srv, lc, line);
        }
        if (from == lc->nserver) {
            log_info("netsync", "end of burst from %s", lc->peer_name);
            if (srv->netjoin_lc == lc) { server_fbatch_end(srv, FB_NETJOIN); srv->netjoin_lc = NULL; }
        }
    }
    /* PING/PONG are answered in link.c; anything unknown is ignored (forward compatibility). */
}

/* --- local events going out ---------------------------------------------------------------------------- */

void netsync_introduce_user(server_t *srv, client_t *cl) {
    netsync_assign_uid(srv, cl);
    if (!cl->nick_ts) cl->nick_ts = (long)time(NULL);
    link_svc_user(srv, cl, SVC_EV_NEW);
    if (!netsync_has_links(srv)) return;
    for (link_conn_t *lc = srv->links; lc; lc = lc->next) send_uid_line(srv, lc, cl);
}

void netsync_user_quit(server_t *srv, client_t *cl, const char *reason) {
    if (!cl->uid[0] || cl->remote || !netsync_has_links(srv)) return;
    char line[500];
    irc_build(line, sizeof line, NULL, 0, cl->uid, "QUIT", NULL, 0, reason ? reason : "");
    flood(srv, NULL, line);
}

void netsync_user_nick(server_t *srv, client_t *cl) {
    cl->nick_ts = (long)time(NULL);
    link_svc_user(srv, cl, SVC_EV_NICK);
    if (!cl->uid[0] || !netsync_has_links(srv)) return;
    char line[300], ts[24];
    snprintf(ts, sizeof ts, "%ld", cl->nick_ts);
    const char *p[] = {cl->nick, ts};
    irc_build(line, sizeof line, NULL, 0, cl->uid, "NICK", p, 2, NULL);
    flood(srv, NULL, line);
}

void netsync_user_modes(server_t *srv, client_t *cl) {
    if (!cl->uid[0] || !netsync_has_links(srv)) return;
    char modes[40], line[200];
    umodes_to_string(cl, modes, sizeof modes);
    irc_build(line, sizeof line, NULL, 0, cl->uid, "UMODE", (const char *[]){modes}, 1, NULL);
    flood(srv, NULL, line);
}

void netsync_user_detach(server_t *srv, client_t *cl) {
    if (!cl->uid[0] || !netsync_has_links(srv)) return;
    char line[100];
    irc_build(line, sizeof line, NULL, 0, cl->uid, "DETACH", (const char *[]){cl->detached_at ? "1" : "0"}, 1, NULL);
    flood(srv, NULL, line);
}

void netsync_resume_kill(server_t *srv, client_t *target) {
    if (!target->remote || !target->nserver) return;
    char line[300], reason[200];
    snprintf(reason, sizeof reason, "Session resumed on %s", srv->cfg.server.name);
    irc_build(line, sizeof line, NULL, 0, self_sid(srv), "KILL", (const char *[]){target->uid}, 1, reason);
    route_to(srv, target->nserver, line);
}

void netsync_user_certfp(server_t *srv, client_t *cl) {
    if (!cl->uid[0] || !netsync_has_links(srv)) return;
    char line[200];
    irc_build(line, sizeof line, NULL, 0, cl->uid, "CERTFP", (const char *[]){cl->certfp[0] ? cl->certfp : "*"}, 1, NULL);
    flood(srv, NULL, line);
}

void netsync_user_away(server_t *srv, client_t *cl) {
    if (!cl->uid[0] || !netsync_has_links(srv)) return;
    char line[500];
    irc_build(line, sizeof line, NULL, 0, cl->uid, "AWAY", NULL, 0, cl->is_away ? cl->away : "");
    flood(srv, NULL, line);
}

void netsync_user_chghost(server_t *srv, client_t *cl) {
    if (!cl->uid[0] || !netsync_has_links(srv)) return;
    char line[400];
    const char *p[] = {cl->uid, cl->user, cl->host, cl->ident_confirmed ? "1" : "0"}; /* 4th: CHGIDENT confirms the ident */
    irc_build(line, sizeof line, NULL, 0, self_sid(srv), "CHGHOST", p, 4, NULL);
    flood(srv, NULL, line);
}

void netsync_user_setname(server_t *srv, client_t *cl) {
    if (!cl->uid[0] || !netsync_has_links(srv)) return;
    char line[500];
    irc_build(line, sizeof line, NULL, 0, cl->uid, "SETNAME", NULL, 0, cl->realname);
    flood(srv, NULL, line);
}

void netsync_user_avatar(server_t *srv, client_t *cl, link_conn_t *except) {
    if (!cl->uid[0] || !netsync_has_links(srv)) return;
    char line[500];
    irc_build(line, sizeof line, NULL, 0, cl->uid, "METADATA", (const char *[]){"avatar"}, 1, cl->avatar ? cl->avatar : "");
    flood(srv, except, line);
}

void netsync_user_account(server_t *srv, client_t *cl) {
    link_svc_user(srv, cl, SVC_EV_ACCOUNT);
    if (!cl->uid[0] || !netsync_has_links(srv)) return;
    char line[300];
    const char *p[] = {cl->uid, cl->account[0] ? cl->account : "*"};
    irc_build(line, sizeof line, NULL, 0, self_sid(srv), "ACCOUNT", p, 2, NULL);
    flood(srv, NULL, line);
}

void netsync_chan_join(server_t *srv, channel_t *chan, client_t *cl, int created) {
    if (!cl->uid[0] || !netsync_has_links(srv)) return;
    char line[900], ts[24];
    snprintf(ts, sizeof ts, "%ld", (long)chan->created);
    if (!created) {
        irc_build(line, sizeof line, NULL, 0, cl->uid, "JOIN", (const char *[]){ts, chan->name}, 2, NULL);
        flood(srv, NULL, line);
        return;
    }
    char modestr[360];
    channel_modes_string(chan, modestr, sizeof modestr);
    const char *p[14] = {ts, chan->name};
    int np = 2;
    char *save = NULL;
    for (char *t = strtok_r(modestr, " ", &save); t && np < 12; t = strtok_r(NULL, " ", &save)) p[np++] = t;
    member_t *m = channel_find_member(chan, cl);
    char tok[24], pre[8];
    rank_prefix_all(m ? m->rank : 0, pre);
    snprintf(tok, sizeof tok, "%s%s", pre, cl->uid);
    irc_build(line, sizeof line, NULL, 0, self_sid(srv), "SJOIN", p, np, tok);
    flood(srv, NULL, line);
}

void netsync_chan_part(server_t *srv, channel_t *chan, client_t *cl, const char *reason) {
    if (!cl->uid[0] || !netsync_has_links(srv)) return;
    char line[500];
    irc_build(line, sizeof line, NULL, 0, cl->uid, "PART", (const char *[]){chan->name}, 1, reason);
    flood(srv, NULL, line);
}

void netsync_chan_kick(server_t *srv, channel_t *chan, client_t *kicker, client_t *target, const char *reason) {
    if (!target->uid[0] || !netsync_has_links(srv)) return;
    char line[500];
    const char *src = (kicker && kicker->uid[0]) ? kicker->uid : self_sid(srv);
    irc_build(line, sizeof line, NULL, 0, src, "KICK", (const char *[]){chan->name, target->uid}, 2, reason);
    flood(srv, NULL, line);
}

void netsync_chan_topic(server_t *srv, channel_t *chan, client_t *setter, const char *text) {
    if (!netsync_has_links(srv)) return;
    char line[700];
    const char *src = (setter && setter->uid[0]) ? setter->uid : self_sid(srv);
    irc_build(line, sizeof line, NULL, 0, src, "TOPIC", (const char *[]){chan->name}, 1, text);
    flood(srv, NULL, line);
}

void netsync_chan_mode(server_t *srv, channel_t *chan, client_t *setter, const char *modes, const char **args, int nargs) {
    if (!netsync_has_links(srv)) return;
    char line[900], flags[64], sign = '+';
    const char *src = (setter && setter->uid[0]) ? setter->uid : self_sid(srv);
    const char *p[2 + 8] = {chan->name, flags};
    int ai = 0, n;
    while (channel_mode_piece(&modes, &sign, args, nargs, &ai, 8 /* what handle_mode reads */, 600, flags, sizeof flags, p + 2, &n)) {
        int k = 0;
        char s = '+';
        for (const char *c = flags; *c && k < n; c++) { /* nicks -> UIDs on the wire */
            if (*c == '+' || *c == '-') { s = *c; continue; }
            if (strchr("ohvqa", *c)) { client_t *t = server_find_user(srv, p[2 + k]); if (t && t->uid[0]) p[2 + k] = t->uid; }
            if (strchr("kbeIohvqa", *c) || (s == '+' && strchr("lfjL", *c))) k++;
        }
        irc_build(line, sizeof line, NULL, 0, src, "MODE", p, 2 + n, NULL);
        flood(srv, NULL, line);
    }
}

void netsync_chan_rename(server_t *srv, channel_t *chan, client_t *cl, const char *oldname, const char *reason) {
    if (!cl->uid[0] || !netsync_has_links(srv)) return;
    char line[500];
    irc_build(line, sizeof line, NULL, 0, cl->uid, "RENAME", (const char *[]){oldname, chan->name}, 2, reason);
    flood(srv, NULL, line);
}

void netsync_invite(server_t *srv, client_t *from, client_t *target, channel_t *chan) {
    if (!from->uid[0] || !target->uid[0] || !netsync_has_links(srv)) return;
    char line[300];
    irc_build(line, sizeof line, NULL, 0, from->uid, "INVITE", (const char *[]){target->uid, chan->name}, 2, NULL);
    flood(srv, NULL, line);
}

void netsync_message(server_t *srv, client_t *from, const char *verb, const char *target, client_t *remote_target,
                     const char *text, const irc_tag_t *tags, int ntags) {
    if (!from->uid[0] || !netsync_has_links(srv)) return;
    char line[1500];
    const char *wire = remote_target ? remote_target->uid : target;
    irc_build(line, sizeof line, tags, ntags, from->uid, verb, (const char *[]){wire}, 1, text);
    if (remote_target) route_to(srv, remote_target->nserver, line); else flood(srv, NULL, line);
}

void netsync_mline(server_t *srv, client_t *from, const char *target, client_t *remote_target, const char *msgid, int concat,
                   const char *text) {
    if (!from->uid[0] || !netsync_has_links(srv)) return;
    char line[700];
    const char *wire = remote_target ? remote_target->uid : target;
    irc_build(line, sizeof line, NULL, 0, from->uid, "MLINE", (const char *[]){wire, msgid, concat ? "c" : "-"}, 3, text);
    if (remote_target) route_to(srv, remote_target->nserver, line); else flood(srv, NULL, line);
}

void netsync_redact(server_t *srv, client_t *from, const char *chan, client_t *dst, const char *msgid, const char *reason) {
    if (!from->uid[0] || !netsync_has_links(srv)) return;
    if (!chan && (!dst || !dst->remote || !dst->nserver)) return; /* a local recipient: nothing to tell anyone */
    char line[700];
    irc_build(line, sizeof line, NULL, 0, from->uid, "REDACT", (const char *[]){chan ? chan : dst->uid, msgid}, 2, reason);
    if (chan) flood(srv, NULL, line); else route_to(srv, dst->nserver, line);
}

void netsync_kill(server_t *srv, client_t *oper, client_t *target, const char *reason) {
    if (!target->remote || !target->nserver) return;
    char line[400];
    irc_build(line, sizeof line, NULL, 0, oper->uid[0] ? oper->uid : self_sid(srv), "KILL", (const char *[]){target->uid}, 1, reason);
    route_to(srv, target->nserver, line);
}

void netsync_wallops(server_t *srv, client_t *from, const char *verb, const char *text) {
    if (!from->uid[0] || !netsync_has_links(srv)) return;
    char line[600];
    irc_build(line, sizeof line, NULL, 0, from->uid, verb, NULL, 0, text);
    flood(srv, NULL, line);
}

void netsync_gline(server_t *srv, const char *mask, const char *setter, long expires, const char *reason) {
    if (!netsync_has_links(srv)) return;
    char line[600], exp[24];
    snprintf(exp, sizeof exp, "%ld", expires);
    irc_build(line, sizeof line, NULL, 0, self_sid(srv), "GLINE", (const char *[]){mask, setter, exp}, 3, reason);
    flood(srv, NULL, line);
}

void netsync_class(server_t *srv, link_conn_t *to, const char *origin, const char *rule) {
    if (!netsync_has_links(srv)) return;
    if (to && origin) { /* its own classes, or those of a server behind it, are already there */
        netserver_t *o = netsync_find_sid(srv, origin);
        if (o && o->route == to) return;
    }
    char line[1400];
    irc_build(line, sizeof line, NULL, 0, origin ? origin : self_sid(srv), "CLASS", (const char *[]){rule ? "ADD" : "CLEAR"}, 1, rule);
    if (to) send_link(to, line); else flood(srv, NULL, line);
}

void netsync_class_del(server_t *srv, const char *origin, const char *name) {
    netserver_t *o = netsync_find_sid(srv, origin);
    if (!o || !o->route) return;
    char line[400];
    irc_build(line, sizeof line, NULL, 0, self_sid(srv), "CLASS", (const char *[]){"DEL", origin}, 2, name);
    send_link(o->route, line);
}

void netsync_xline(server_t *srv, char type, const char *mask, const char *setter, long expires, const char *reason) {
    if (!netsync_has_links(srv)) return;
    char line[700], exp[24], t[2] = {type, 0};
    snprintf(exp, sizeof exp, "%ld", expires);
    irc_build(line, sizeof line, NULL, 0, self_sid(srv), "XLN", (const char *[]){t, mask, setter, exp}, 4, reason);
    flood(srv, NULL, line);
}

void netsync_unxline(server_t *srv, char type, const char *mask) {
    if (!netsync_has_links(srv)) return;
    char line[400], t[2] = {type, 0};
    irc_build(line, sizeof line, NULL, 0, self_sid(srv), "UNXLN", (const char *[]){t, mask}, 2, NULL);
    flood(srv, NULL, line);
}

/* A Z-line or ELINE set with GLOBAL (type 'Z'/'E'), or lifted (unset = 1): GZLINE/GELINE, UNGZLINE/UNGELINE. */
void netsync_global_line(server_t *srv, char type, int unset, const char *mask, const char *setter, long expires, const char *reason) {
    if (!netsync_has_links(srv)) return;
    char line[600], exp[24];
    const char *verb = type == 'Z' ? (unset ? "UNGZLINE" : "GZLINE") : (unset ? "UNGELINE" : "GELINE");
    snprintf(exp, sizeof exp, "%ld", expires);
    if (unset) irc_build(line, sizeof line, NULL, 0, self_sid(srv), verb, (const char *[]){mask}, 1, NULL);
    else irc_build(line, sizeof line, NULL, 0, self_sid(srv), verb, (const char *[]){mask, setter, exp}, 3, reason);
    flood(srv, NULL, line);
}

/* DEFCON GLOBAL: :<sid> DEFCON <level> <until> :<setter> -- `until` is absolute (0 = until lifted), so every server lifts it together. */
void netsync_defcon(server_t *srv, int level, time_t until, const char *setter) {
    if (!netsync_has_links(srv)) return;
    char line[300], lv[8], ut[24];
    snprintf(lv, sizeof lv, "%d", level);
    snprintf(ut, sizeof ut, "%ld", (long)until);
    irc_build(line, sizeof line, NULL, 0, self_sid(srv), "DEFCON", (const char *[]){lv, ut}, 2, setter);
    flood(srv, NULL, line);
}

static void handle_defcon(server_t *srv, link_conn_t *lc, irc_message_t *msg) {
    if (limited_link(srv, lc)) { log_debug("netsync", "DEFCON from %s dropped (oper_scope = local)", lc->peer_name); return; }
    netserver_t *s = src_server(srv, lc, msg->prefix);
    if (!s && msg->prefix && lc->nserver && strcmp(msg->prefix, lc->nserver->sid) == 0) s = lc->nserver;
    if (!s || msg->nparams < 3) return;
    int level = atoi(msg->params[0]);
    time_t until = (time_t)atol(msg->params[1]);
    if (level < 1 || level > 5) return;
    if (until && until <= time(NULL)) level = 5; /* it already ran out */
    defcon_apply(srv, level, until, msg->params[2], s->name);
    char fl[300];
    irc_build(fl, sizeof fl, NULL, 0, s->sid, "DEFCON", (const char *[]){msg->params[0], msg->params[1]}, 2, msg->params[2]);
    flood(srv, lc, fl);
}

void netsync_ungline(server_t *srv, const char *mask) {
    if (!netsync_has_links(srv)) return;
    char line[300];
    irc_build(line, sizeof line, NULL, 0, self_sid(srv), "UNGLINE", (const char *[]){mask}, 1, NULL);
    flood(srv, NULL, line);
}

void netsync_shun(server_t *srv, const char *mask, const char *setter, long expires, const char *reason) {
    if (!netsync_has_links(srv)) return;
    char line[600], exp[24];
    snprintf(exp, sizeof exp, "%ld", expires);
    irc_build(line, sizeof line, NULL, 0, self_sid(srv), "SHUN", (const char *[]){mask, setter, exp}, 3, reason);
    flood(srv, NULL, line);
}

void netsync_spamfilter(server_t *srv, link_conn_t *to, const char *origin, const char *rule) {
    if (!netsync_has_links(srv)) return;
    if (to && origin) { /* its own rules, or those of a server behind it, are already there */
        netserver_t *o = netsync_find_sid(srv, origin);
        if (o && o->route == to) return;
    }
    char line[800];
    irc_build(line, sizeof line, NULL, 0, origin ? origin : self_sid(srv), "SPAMFILTER", (const char *[]){rule ? "ADD" : "CLEAR"}, 1, rule);
    if (to) send_link(to, line); else flood(srv, NULL, line);
}

void netsync_spamfilter_del(server_t *srv, const char *origin, const char *rule) {
    netserver_t *o = netsync_find_sid(srv, origin);
    if (!o || !o->route) return;
    char line[800];
    irc_build(line, sizeof line, NULL, 0, self_sid(srv), "SPAMFILTER", (const char *[]){"DEL", origin}, 2, rule);
    send_link(o->route, line);
}

void netsync_unshun(server_t *srv, const char *mask) {
    if (!netsync_has_links(srv)) return;
    char line[300];
    irc_build(line, sizeof line, NULL, 0, self_sid(srv), "UNSHUN", (const char *[]){mask}, 1, NULL);
    flood(srv, NULL, line);
}

/* A network announcement (/GNOTICE, or services' SVCGLOBAL from the stats panel's planned maintenance) to every user connected here,
 * as a server notice. Service bots and always-on sessions with no connection are skipped. */
static void global_notice_local(server_t *srv, const char *text) {
    client_t *u, *tmp;
    HASH_ITER(hh, srv->users, u, tmp)
        if (!u->remote && u->registered && !u->is_service && u->fd >= 0) notice_self(srv, u, text);
}

void netsync_global_notice(server_t *srv, const char *text) {
    global_notice_local(srv, text);
    if (!netsync_has_links(srv)) return;
    char line[700];
    irc_build(line, sizeof line, NULL, 0, self_sid(srv), "GNOTICE", NULL, 0, text);
    flood(srv, NULL, line);
}

/* :<sid> GNOTICE :<text> -- every server tells its own users and passes it on. Older servers ignore the verb. */
static void handle_gnotice(server_t *srv, link_conn_t *lc, irc_message_t *msg) {
    if (limited_link(srv, lc)) { scope_deny(srv, lc, NULL, "GNOTICE"); return; }
    netserver_t *from = src_server(srv, lc, msg->prefix);
    if (!from || msg->nparams < 1) return;
    const char *text = msg->params[msg->nparams - 1];
    global_notice_local(srv, text);
    char fl[700];
    irc_build(fl, sizeof fl, NULL, 0, from->sid, "GNOTICE", NULL, 0, text);
    flood(srv, lc, fl);
}

/* :<sid> SNOTE <kind> :<text> -- an oper notice ('s': +s opers) or a debug-channel line ('d') for every server, each
 * showing it with the origin's name. Older servers ignore the verb. */
void netsync_snote(server_t *srv, char kind, const char *text) {
    if (!netsync_has_links(srv)) return;
    char line[700], k[2] = {kind, '\0'};
    irc_build(line, sizeof line, NULL, 0, self_sid(srv), "SNOTE", (const char *[]){k}, 1, text);
    flood(srv, NULL, line);
}

static void handle_snote(server_t *srv, link_conn_t *lc, irc_message_t *msg) {
    netserver_t *from = src_server(srv, lc, msg->prefix);
    if (!from || msg->nparams < 2) return;
    const char *kind = msg->params[0], *text = msg->params[msg->nparams - 1];
    char m[700];
    snprintf(m, sizeof m, "[%s] %s", from->name, text);
    if (!strcmp(kind, "s")) server_notify_opers(srv, m);
    else if (!strcmp(kind, "d")) {
        server_debug_line(srv, "stats", m);
        link_svc_statev(srv, "SVCSTATLINE", (const char *[]){from->name}, 1, text);
    }
    char fl[700];
    irc_build(fl, sizeof fl, NULL, 0, from->sid, "SNOTE", (const char *[]){kind}, 1, text);
    flood(srv, lc, fl);
}

void netsync_push(server_t *srv, client_t *target, const char *rawline) {
    if (!target->remote || !target->nserver) return;
    char line[900];
    irc_build(line, sizeof line, NULL, 0, self_sid(srv), "PUSH", (const char *[]){target->uid}, 1, rawline);
    route_to(srv, target->nserver, line);
}

void netsync_squit_command(server_t *srv, client_t *oper, const char *name, const char *reason) {
    netserver_t *s = netsync_find_name(srv, name);
    if (!s || s == srv->self_srv) { notice_self(srv, oper, "No such server"); return; }
    if (s->route && s == s->route->nserver) { /* a direct link: close it */
        char m[200];
        snprintf(m, sizeof m, "Closed link to %s (%s)", s->name, reason);
        notice_self(srv, oper, m);
        char why[200];
        snprintf(why, sizeof why, "SQUIT by %s: %s", oper->nick, reason);
        link_close_why(srv, s->route, why);
        return;
    }
    if (netsync_scope_refuse(srv, oper, "SQUIT of a server that isn't linked to this one")) return;
    /* a server further away: ask the server it hangs off (hop 1 from there) to close that link -- routed, not flooded,
     * because only its own uplink may remove it; the netsplit then propagates normally. */
    char line[300];
    irc_build(line, sizeof line, NULL, 0, self_sid(srv), "RSQUIT", (const char *[]){s->sid}, 1, reason);
    route_to(srv, s, line);
    notice_self(srv, oper, "SQUIT request sent toward that server");
}
