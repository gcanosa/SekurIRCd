#include "metadata.h"
#include "server.h"
#include "cmd.h"
#include "crypto.h"
#include "log.h"
#include "net.h"
#include "netsync.h"
#include "proto.h"
#include "spam.h"
#include "worker.h"
#include "xline.h"
#include "classes.h"
#include "history.h"
#include "vendor/cJSON.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>

#define XSTR_(x) #x
#define XSTR(x) XSTR_(x)

/* "SekurIRCd-1.2.3-git.20261018(abc1234)" -- the daemon-name+version+build form wire fields that name
 * the software use (004 MYINFO, 351 VERSION), matching UnrealIRCd/InspIRCd
 * convention. cfg.server.version stays the bare number everywhere else
 * (logging, ADMIN, MOTD %version%, etc). */
void server_software_version(const server_t *srv, char *buf, size_t bufsz) {
    snprintf(buf, bufsz, "SekurIRCd-%s(%s)", srv->cfg.server.version, sekurircd_build);
}

/* Sets srv->cloak_secret from cfg.security.host_masking_secret if given;
 * otherwise leaves an already-generated secret alone (see server_t's doc
 * comment), or generates a fresh random one if there isn't one yet. */
static void server_apply_cloak_secret(server_t *srv) {
    if (srv->cfg.security.host_masking_secret[0]) {
        snprintf(srv->cloak_secret, sizeof srv->cloak_secret, "%s", srv->cfg.security.host_masking_secret);
    } else if (!srv->cloak_secret[0]) {
        crypto_random_hex(srv->cloak_secret, sizeof srv->cloak_secret, 32);
        log_warn("net", "security.host_masking_secret is not set -- using a random cloak key for this run; "
                         "cloaks will change on restart and won't match across linked servers");
    }
}

typedef struct marker marker_t;

static void marker_key(char *out, size_t outsz, const char *account, const char *target) {
    char a[72], t[72];
    irc_casefold(a, sizeof a, account);
    irc_casefold(t, sizeof t, target);
    snprintf(out, outsz, "%s\x01%s", a, t);
}

long long server_marker_get(server_t *srv, const char *account, const char *target) {
    char key[200];
    marker_key(key, sizeof key, account, target);
    marker_t *m;
    HASH_FIND_STR(srv->markers, key, m);
    return m ? m->ms : 0;
}

long long server_marker_set(server_t *srv, const char *account, const char *target, long long ms) {
    char key[200];
    marker_key(key, sizeof key, account, target);
    marker_t *m;
    HASH_FIND_STR(srv->markers, key, m);
    if (!m) {
        /* MARKREAD takes any valid nick as a target, so one account could otherwise grow this forever.
         * ponytail: global cap, a per-account cap if one account crowding out the rest ever matters */
        if (HASH_COUNT(srv->markers) >= 100000) return 0;
        size_t kl = strlen(key);
        m = calloc(1, sizeof *m + kl + 1);
        if (!m) return 0;
        memcpy(m->key, key, kl + 1);
        HASH_ADD_STR(srv->markers, key, m);
    }
    if (ms > m->ms) m->ms = ms; /* a marker only ever moves forward */
    return m->ms;
}

/* RENAME: every account's marker on `oldname` moves to `newname` (one walk; renames are rare). */
void server_marker_rename(server_t *srv, const char *oldname, const char *newname) {
    char ocf[72], ncf[72];
    irc_casefold(ocf, sizeof ocf, oldname);
    irc_casefold(ncf, sizeof ncf, newname);
    if (strcmp(ocf, ncf) == 0) return;
    struct moved { char acct[72]; long long ms; struct moved *next; } *moved = NULL;
    marker_t *m, *tmp;
    HASH_ITER(hh, srv->markers, m, tmp) {
        const char *sep = strchr(m->key, '\x01');
        if (!sep || strcmp(sep + 1, ocf) != 0) continue;
        struct moved *mv = malloc(sizeof *mv);
        if (mv) {
            snprintf(mv->acct, sizeof mv->acct, "%.*s", (int)(sep - m->key), m->key);
            mv->ms = m->ms;
            mv->next = moved;
            moved = mv;
        }
        HASH_DEL(srv->markers, m);
        free(m);
    }
    while (moved) { /* re-added after the walk, so the iteration never met them */
        struct moved *next = moved->next;
        server_marker_set(srv, moved->acct, newname, moved->ms); /* keeps the newer one if the account had both */
        free(moved);
        moved = next;
    }
    srv->history_dirty = 1;
}

void server_next_msgid(server_t *srv, char *out, size_t outsz) {
    snprintf(out, outsz, "%s-%llu", srv->msgid_prefix, (unsigned long long)++srv->msgid_counter);
}

/* A plain-text password still works, but anyone who can read the config can read it too. */
static void warn_plain_passwords(const config_t *cfg) {
    int n = 0;
    for (int i = 0; i < cfg->n_operators; i++) n += cfg->operators[i].password[0] != '\0';
    for (int i = 0; i < cfg->links.n_peers; i++) n += !cfg->links.peers[i].host[0] && cfg->links.peers[i].password[0];
    n += cfg->security.die_password[0] != '\0';
    n += cfg->security.restart_password[0] != '\0';
    if (n)
        log_warn("main", "%s has %d plain-text password(s) that could be scrypt hashes -- "
                         "tools/confcheck.py --fix --write converts them (same passwords keep working)", cfg->path, n);
}

int server_init(server_t *srv, const config_t *cfg) {
    memset(srv, 0, sizeof *srv);
    srv->cfg = *cfg;
    masklist_default_cap = cfg->limits.max_list_size;
    srv->svc_gone_at = time(NULL);
    server_apply_cloak_secret(srv);
    netsync_init(srv);
    crypto_random_hex(srv->msgid_prefix, sizeof srv->msgid_prefix, 8);
    srv->listen_fd = -1;
    srv->tls_listen_fd = -1;
    srv->ws_listen_fd = -1;
    srv->link_listen_fd = -1;
    for (int i = 0; i < 4; i++) srv->l6[i].fd = -1;
    for (int i = 0; i < MAX_XL; i++) srv->xl[i].fd = -1;
    srv->start_time = time(NULL);
    server_load_motd(srv);

    history_load(srv);
    if (srv->cfg.accounts.enabled)
        log_warn("main", "[accounts] in %s is no longer used: accounts, NickServ and SASL are served by the services daemon "
                         "(bin/services, [nickserv] in services.toml), which uses the existing account database in place",
                 srv->cfg.path);
    warn_plain_passwords(&srv->cfg);

    server_kline_load(srv);
    xline_load(srv);
    classes_load(srv);
    classes_rebuild(srv);
    spam_reload(srv);
    protection_reload(srv);
    return 0;
}

static void textfile_free(textfile_t *tf) {
    for (int i = 0; i < tf->n; i++) free(tf->lines[i]);
    free(tf->lines);
    tf->lines = NULL;
    tf->n = 0;
}

static void load_textfile(textfile_t *tf, const char *path) {
    textfile_free(tf);
    FILE *fp = fopen(path, "r");
    if (!fp) return; /* missing file -> ERR_NOMOTD / ERR_NORULES on request */
    tf->lines = malloc(sizeof *tf->lines * MOTD_MAX_LINES);
    if (!tf->lines) { fclose(fp); return; }
    char line[MOTD_LINE_LEN];
    while (tf->n < MOTD_MAX_LINES && fgets(line, sizeof line, fp)) {
        size_t len = strlen(line);
        while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) line[--len] = '\0';
        char *copy = malloc(len + 1);
        if (!copy) break;
        memcpy(copy, line, len + 1);
        tf->lines[tf->n++] = copy;
    }
    fclose(fp);
    if (tf->n == 0) textfile_free(tf);
}

void server_load_motd(server_t *srv) {
    char path[CFG_PATH];
    config_motd_path(&srv->cfg, path, sizeof path);
    load_textfile(&srv->motd, path);
    config_smotd_path(&srv->cfg, path, sizeof path);
    load_textfile(&srv->smotd, path);
    config_bot_motd_path(&srv->cfg, path, sizeof path);
    load_textfile(&srv->bot_motd, path);
    config_oper_motd_path(&srv->cfg, path, sizeof path);
    load_textfile(&srv->oper_motd, path);
    config_rules_path(&srv->cfg, path, sizeof path);
    load_textfile(&srv->rules, path);
}

void server_rehash_note(server_t *srv, const char *fmt, ...) {
    size_t used = strlen(srv->rehash_report);
    if (used + 2 >= sizeof srv->rehash_report) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(srv->rehash_report + used, sizeof srv->rehash_report - used - 1, fmt, ap);
    va_end(ap);
    strcat(srv->rehash_report, "\n");
}

#define NOTE(...) do { log_info("rehash", __VA_ARGS__); server_rehash_note(srv, __VA_ARGS__); } while (0)

/* Which config sections differ. Byte compares are exact: config_defaults memsets the whole struct and cfg_grow zeroes
 * each array entry, so equal settings are equal bytes. */
static void note_changed_sections(server_t *srv, const config_t *a, const config_t *b) {
    char out[400] = "";
#define DIFF(name, cond) do { if (cond) { size_t l_ = strlen(out); snprintf(out + l_, sizeof out - l_, "%s[%s]", l_ ? " " : "", name); } } while (0)
#define SEC(name, f) DIFF(name, memcmp(&a->f, &b->f, sizeof a->f))
#define ARR(name, p, n) DIFF(name, a->n != b->n || (a->n && memcmp(a->p, b->p, sizeof *a->p * (size_t)a->n)))
    SEC("server", server); SEC("security", security); SEC("messages", messages); SEC("logging", logging);
    ARR("operators", operators, n_operators); SEC("admin", admin); ARR("vhosts", vhosts, n_vhosts);
    ARR("webirc", webirc, n_webirc); ARR("classes", classes, n_classes); SEC("channels", channels);
    SEC("dnsbl", dnsbl); SEC("spam", spam); SEC("tls", tls); SEC("websocket", websocket);
    cfg_links_t la = a->links, lb = b->links;
    la.peers = lb.peers = NULL;
    DIFF("links", memcmp(&la, &lb, sizeof la) || (a->links.n_peers && memcmp(a->links.peers, b->links.peers, sizeof *a->links.peers * (size_t)a->links.n_peers)));
    SEC("metadata", metadata); SEC("accounts", accounts); SEC("debug_channel", debug_channel); SEC("protection", protection);
#undef ARR
#undef SEC
#undef DIFF
    if (out[0]) NOTE("changed: %s", out);
    else NOTE("no setting changed");
}

static void note_textfile(server_t *srv, const char *what, const textfile_t *tf, const char *path) {
    if (tf->n) NOTE("%s: %s (%d line%s)", what, path, tf->n, tf->n == 1 ? "" : "s");
    else NOTE("%s: %s (missing or empty)", what, path);
}

/* After a rehash that changed how cloaks are made (the secret, format, token bytes, kept labels, IP ranges) or turned
 * host_masking on: every cloak is made again, so bans and G-lines written against the new ones match users already
 * online. Our own users showing their cloak get the new one (CHGHOST, to the network too); with masking just turned on,
 * those showing their real host get +x and a cloak as a new connection would. A vhost or oper host stays, and only the
 * kept cloak changes. A linked server's users get their kept cloak here, their visible one when their server rehashes.
 * ponytail: turning masking off leaves the cloaks on until users reconnect or -x, rather than show every real host. */
static int recloak_all(server_t *srv, int turned_on) {
    int n = 0;
    client_t *c, *tmp;
    HASH_ITER(hh, srv->users, c, tmp) {
        if (c->is_service) continue;
        int shows_cloak = (c->umodes & UMODE_X) && c->cloak[0] && strcmp(c->host, c->cloak) == 0;
        int shows_real = turned_on && !(c->umodes & UMODE_X) && strcmp(c->host, c->realhost) == 0;
        if (c->remote || (!shows_cloak && !shows_real)) { net_set_cloak(srv, c); continue; }
        char old_prefix[320], old_host[HOSTLEN];
        client_prefix(c, old_prefix, sizeof old_prefix);
        snprintf(old_host, sizeof old_host, "%s", c->host);
        if (shows_real) {
            c->umodes |= UMODE_X;
            char line[200];
            irc_build(line, sizeof line, NULL, 0, old_prefix, "MODE", (const char *[]){c->nick, "+x"}, 2, NULL);
            client_send(c, line);
            netsync_user_modes(srv, c);
        }
        net_reset_host(srv, c);
        if (strcmp(old_host, c->host) == 0) continue;
        broadcast_chghost(srv, c, old_prefix);
        client_reply(c, N_HOSTHIDDEN, (const char *[]){c->host}, 1, "is now your displayed host");
        n++;
    }
    return n;
}

int server_rehash(server_t *srv, char *errbuf, size_t errbufsz) {
    srv->rehash_report[0] = '\0';
    if (srv->cfg.path[0] == '\0') {
        snprintf(errbuf, errbufsz, "running on built-in defaults, nothing to reload");
        return -1;
    }
    config_t tmp;
    if (config_load(srv->cfg.path, &tmp, errbuf, errbufsz) != 0) return -1;
    char path[CFG_PATH];
    NOTE("config: %s", tmp.path);
    if (config_protection_path(&tmp, path, sizeof path))
        NOTE("protection: %s%s", path, tmp.protection.loaded ? "" : " (not found, using sekurircd.toml values)");
    note_changed_sections(srv, &srv->cfg, &tmp);
    int old_history = srv->cfg.messages.history_size > 0, old_metadata = srv->cfg.metadata.enabled;
    /* The name and SID are this server's identity on the network: peers' [[links.peers]] and every linked server
     * know it by them, and each local user's UID starts with the SID. Changed live they would orphan all of that, so
     * they stay until a restart (the rest of the file still applies). */
    if (strcasecmp(tmp.server.name, srv->cfg.server.name) != 0) {
        NOTE("server.name stays %s until a restart (the network knows this server by it)", srv->cfg.server.name);
        snprintf(tmp.server.name, sizeof tmp.server.name, "%s", srv->cfg.server.name);
    }
    if (strcmp(tmp.server.sid, srv->cfg.server.sid) != 0) {
        NOTE("server.sid stays %s until a restart (every local user's UID starts with it)", srv->self_srv ? srv->self_srv->sid : srv->cfg.server.sid);
        snprintf(tmp.server.sid, sizeof tmp.server.sid, "%s", srv->cfg.server.sid);
    }
    char old_klines[CFG_PATH] = "", new_klines[CFG_PATH] = "";
    config_klines_path(&srv->cfg, old_klines, sizeof old_klines);
    config_klines_path(&tmp, new_klines, sizeof new_klines);
    const cfg_security_t *os = &srv->cfg.security, *ns = &tmp.security;
    int os_masking = os->host_masking;
    int recloak = ns->host_masking && (strcmp(os->host_masking_format, ns->host_masking_format) || os->host_masking_token_bytes != ns->host_masking_token_bytes ||
                                       os->host_masking_keep_labels != ns->host_masking_keep_labels || os->host_masking_ip_ranges != ns->host_masking_ip_ranges ||
                                       strcmp(os->host_masking_secret, ns->host_masking_secret) || !os->host_masking ||
                                       strcmp(srv->cfg.server.network, tmp.server.network)); /* {network} is in the cloak */
    if (tmp.limits.whowas_entries != srv->cfg.limits.whowas_entries) { /* the ring's index maths changes with its size: start it over */
        for (int i = 0; i < WHOWAS_MAX; i++) { free((void *)srv->whowas[i].nick); srv->whowas[i] = (whowas_entry_t){0}; }
        srv->whowas_head = srv->whowas_count = 0;
    }
    config_free(&srv->cfg); /* the new config owns its own arrays; nothing keeps a pointer into the old ones across commands */
    srv->cfg = tmp;
    masklist_default_cap = srv->cfg.limits.max_list_size;
    net_reclass_all(srv); /* the class table points into srv->cfg.classes, which was just replaced: rebuilt, everyone placed again */
    server_apply_cloak_secret(srv);
    if (recloak) {
        int n = recloak_all(srv, !os_masking);
        NOTE("cloaks: made again, %d user%s here got a new one", n, n == 1 ? "" : "s");
    }
    warn_plain_passwords(&srv->cfg);
    log_config_t lcfg;
    config_log_cfg(&srv->cfg, &lcfg);
    log_reinit(&lcfg);
    if (strcmp(old_klines, new_klines) != 0) { /* the lines we hold, plus the new file's, saved there */
        server_kline_load(srv);
        xline_load(srv);
        srv->klines_dirty = 1, srv->kline_gen++, srv->xlines_dirty = 1;
        NOTE("K/G/Z-lines: now kept in %s", new_klines[0] ? new_klines : "memory only");
    }
    int n_links = link_reconcile(srv); /* a removed [[links.peers]] entry (or an address it no longer allows) drops its link now */
    if (n_links) NOTE("links: %d closed (the [[links.peers]] entry is gone, or no longer allows the peer's address)", n_links);
    netsync_oper_policy_resend(srv); /* a changed oper_scope / oper_deny reaches the linked leaves now, not at their next link-up */
    link_svc_rehash(srv); /* services reload services.toml too: its [[opers]] and the rest */
    int n_deopered = cmd_opers_rehash(srv);
    if (n_deopered) NOTE("opers: %d logged out (their [[operators]] block is gone or no longer allows their host)", n_deopered);
    link_tls_cleanup(); /* the next dial reloads this server's certificate (and the new [tls] paths) */
    if (srv->self_srv) snprintf(srv->self_srv->desc, sizeof srv->self_srv->desc, "%s", srv->cfg.server.network); /* LINKS/MAP description follows the network name */
    cmd_cap_notify_changes(srv, srv->services_online, old_history, old_metadata);
    int n_avatars = metadata_recheck(srv);
    if (n_avatars) NOTE("avatars: %d removed ([metadata] allowed_extensions no longer lets them in)", n_avatars);
    classes_publish(srv); /* the file's scope = "global" classes may have changed */
    net_apply_listeners(srv);
    server_load_motd(srv);
    config_motd_path(&srv->cfg, path, sizeof path);
    note_textfile(srv, "MOTD", &srv->motd, path);
    config_smotd_path(&srv->cfg, path, sizeof path);
    if (srv->smotd.n) note_textfile(srv, "short MOTD", &srv->smotd, path);
    config_bot_motd_path(&srv->cfg, path, sizeof path);
    if (srv->bot_motd.n) note_textfile(srv, "bot MOTD", &srv->bot_motd, path);
    config_oper_motd_path(&srv->cfg, path, sizeof path);
    note_textfile(srv, "oper MOTD", &srv->oper_motd, path);
    config_rules_path(&srv->cfg, path, sizeof path);
    note_textfile(srv, "rules", &srv->rules, path);
    int n_spam = spam_reload(srv);
    if (!srv->cfg.spam.filters_enabled) NOTE("spam filters: off");
    else if (config_spamfilters_path(&srv->cfg, path, sizeof path)) {
        if (n_spam < 0) NOTE("spam filters: %s (could not open)", path);
        else NOTE("spam filters: %s (%d rule%s)", path, n_spam, n_spam == 1 ? "" : "s");
    }
    protection_reload(srv);
    return 0;
}
#undef NOTE

client_t *server_find_user(server_t *srv, const char *nick) {
    char cf[NICKLEN];
    irc_casefold(cf, sizeof cf, nick);
    client_t *cl;
    HASH_FIND_STR(srv->users, cf, cl);
    return cl;
}

channel_t *server_find_channel(server_t *srv, const char *name) {
    char cf[CHAN_NAMELEN];
    irc_casefold(cf, sizeof cf, name);
    channel_t *chan;
    HASH_FIND_STR(srv->channels, cf, chan);
    return chan;
}

channel_t *server_get_or_create_channel(server_t *srv, const char *name) {
    channel_t *chan = server_find_channel(srv, name);
    if (chan) return chan;
    char cf[CHAN_NAMELEN];
    irc_casefold(cf, sizeof cf, name);
    chan = channel_new(name, cf);
    if (!chan) return NULL;
    HASH_ADD_STR(srv->channels, casefold_name, chan);

    for (const char *p = srv->cfg.channels.default_modes; *p; p++) {
        switch (*p) {
            case 'n': chan->modes |= CMODE_N; break;
            case 'i': chan->modes |= CMODE_I; break;
            case 'p': chan->modes |= CMODE_P; break;
            case 't': chan->modes |= CMODE_T; break;
            case 's': chan->modes |= CMODE_S; break;
            case 'm': chan->modes |= CMODE_M; break;
            case 'P': chan->modes |= CMODE_PERM; break;
            case 'C': chan->modes |= CMODE_NOCTCP; break;
            case 'T': chan->modes |= CMODE_NONOTICE; break;
            case 'S': chan->modes |= CMODE_STRIPCOLOR; break;
            case 'V': chan->modes |= CMODE_NOINVITE; break;
            case 'Q': chan->modes |= CMODE_NOKICK; break;
            case 'N': chan->modes |= CMODE_NONICK; break;
            case 'z': chan->modes |= CMODE_Z; break;
            default: break;
        }
    }
    return chan;
}

typedef struct ipcount {
    char ip[64];
    int n;
    UT_hash_handle hh;
} ipcount_t;

void server_ip_key(const server_t *srv, const char *ip, char *out, size_t outsz) {
    irc_ip_limit_key(ip, srv->cfg.server.ipv6_limit_prefix, out, outsz);
}

int server_ip_count(server_t *srv, const char *ip) {
    char key[64];
    server_ip_key(srv, ip, key, sizeof key);
    ipcount_t *e;
    HASH_FIND_STR(srv->ip_counts, key, e);
    return e ? e->n : 0;
}

static void ip_count_inc(server_t *srv, const char *ip) {
    ipcount_t *e;
    HASH_FIND_STR(srv->ip_counts, ip, e);
    if (!e) {
        e = calloc(1, sizeof *e);
        if (!e) return; /* the cap just isn't enforced for this one connection */
        snprintf(e->ip, sizeof e->ip, "%s", ip);
        HASH_ADD_STR(srv->ip_counts, ip, e);
    }
    e->n++;
}

static void ip_count_dec(server_t *srv, const char *ip) {
    ipcount_t *e;
    HASH_FIND_STR(srv->ip_counts, ip, e);
    if (!e) return;
    if (--e->n <= 0) { HASH_DEL(srv->ip_counts, e); free(e); }
}

void server_ip_recount(server_t *srv, client_t *cl) {
    ip_count_dec(srv, cl->count_key);
    server_ip_key(srv, cl->ip, cl->count_key, sizeof cl->count_key);
    ip_count_inc(srv, cl->count_key);
}

void server_add_connection(server_t *srv, client_t *cl) {
    cl->all_next = srv->all_clients;
    cl->all_prev = NULL;
    if (srv->all_clients) srv->all_clients->all_prev = cl;
    srv->all_clients = cl;
    srv->n_clients++;
    server_ip_key(srv, cl->ip, cl->count_key, sizeof cl->count_key);
    ip_count_inc(srv, cl->count_key);
    HASH_ADD(hh_conn, srv->by_conn_id, conn_id, sizeof cl->conn_id, cl);
    client_mark_dirty(cl); /* the event loop registers its fd on the next pass */
}

client_t *server_find_by_conn_id(server_t *srv, uint64_t conn_id) {
    client_t *cl;
    HASH_FIND(hh_conn, srv->by_conn_id, &conn_id, sizeof conn_id, cl);
    return cl;
}

void server_unlink_connection(server_t *srv, client_t *cl) {
    /* A service pseudo-client (fd == -1, see link.h) was never linked into
     * all_clients in the first place (server_add_connection is only called
     * for a real accepted socket) -- its all_prev/all_next are both NULL
     * from calloc, which is indistinguishable from "the sole entry in the
     * list". Unlinking it anyway would hit the `else` branch below and
     * unconditionally null out srv->all_clients, silently dropping every
     * other connected client from the poll loop. Guard on fd >= 0. */
    if (cl->fd < 0) return;
    if (cl->all_prev) cl->all_prev->all_next = cl->all_next;
    else srv->all_clients = cl->all_next;
    if (cl->all_next) cl->all_next->all_prev = cl->all_prev;
    srv->n_clients--;
    ip_count_dec(srv, cl->count_key); /* exactly what was counted, whatever cl->ip or the prefix setting became */
    HASH_DELETE(hh_conn, srv->by_conn_id, cl);
}

void server_add_user(server_t *srv, client_t *cl) {
    HASH_ADD_STR(srv->users, casefold_nick, cl);
    int n = HASH_COUNT(srv->users);
    if (n > srv->max_users_seen) srv->max_users_seen = n;
}

int server_attach_membership(client_t *cl, channel_t *chan) {
    chan_node_t *node = malloc(sizeof *node);
    if (!node) return -1;
    node->chan = chan;
    node->next = cl->channels;
    cl->channels = node;
    return 0;
}

void server_detach_membership(client_t *cl, channel_t *chan) {
    chan_node_t **pp = &cl->channels;
    while (*pp) {
        if ((*pp)->chan == chan) {
            chan_node_t *dead = *pp;
            *pp = dead->next;
            free(dead);
            return;
        }
        pp = &(*pp)->next;
    }
}

void server_maybe_drop_channel(server_t *srv, channel_t *chan) {
    if (channel_member_count(chan) > 0) return;
    if (chan->modes & CMODE_PERM) return; /* +P: survives going empty */
    HASH_DEL(srv->channels, chan);
    channel_free(chan);
}

/* draft/event-playback: a channel event line (":prefix VERB params", no tags) goes into the channel's history as-is, so
 * CHATHISTORY can replay it. Not in +D/+u channels, where who may see a JOIN/PART depends on the viewer. */
void server_history_event(server_t *srv, channel_t *chan, const char *line) {
    if (!srv || srv->cfg.messages.history_size <= 0 || !srv->cfg.messages.history_events) return;
    if (chan->modes & (CMODE_DELAYJOIN | CMODE_AUDITORIUM) || line[0] != ':') return;
    char sender[200], verb[16];
    const char *sp = strchr(line, ' ');
    if (!sp || (size_t)(sp - line - 1) >= sizeof sender) return;
    snprintf(sender, sizeof sender, "%.*s", (int)(sp - line - 1), line + 1);
    const char *vp = sp + 1, *rest = strchr(vp, ' ');
    size_t vl = rest ? (size_t)(rest - vp) : strlen(vp);
    if (vl >= sizeof verb) return;
    snprintf(verb, sizeof verb, "%.*s", (int)vl, vp);
    static const char *EVENTS[] = {"JOIN", "PART", "QUIT", "KICK", "MODE", "TOPIC", "NICK"};
    int known = 0;
    for (size_t i = 0; i < sizeof EVENTS / sizeof EVENTS[0]; i++) if (strcmp(verb, EVENTS[i]) == 0) known = 1;
    if (!known) return;
    char msgid[48], key[160];
    server_next_msgid(srv, msgid, sizeof msgid);
    history_key_channel(key, sizeof key, chan->name);
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    hist_entry_t h = {.ms = (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000, .msgid = msgid, .sender = sender,
                      .account = "", .verb = verb, .target = chan->name, .text = rest ? rest + 1 : ""};
    history_add(srv, key, srv->cfg.messages.history_size, &h);
}

void server_fbatch_begin(server_t *srv, int slot, const char *type, const char *a, const char *b) {
    if (srv->fb[slot].active) server_fbatch_end(srv, slot);
    srv->fb[slot].active = 1;
    srv->fb[slot].gen = ++srv->fb_seq;
    snprintf(srv->fb[slot].id, sizeof srv->fb[slot].id, "%s%llu", slot == FB_NETSPLIT ? "ns" : "nj", (unsigned long long)srv->fb_seq);
    snprintf(srv->fb[slot].type, sizeof srv->fb[slot].type, "%s", type);
    snprintf(srv->fb[slot].a, sizeof srv->fb[slot].a, "%s", a);
    snprintf(srv->fb[slot].b, sizeof srv->fb[slot].b, "%s", b);
}

void server_fbatch_end(server_t *srv, int slot) {
    if (!srv->fb[slot].active) return;
    srv->fb[slot].active = 0;
    char minus[32], line[100];
    snprintf(minus, sizeof minus, "-%s", srv->fb[slot].id);
    irc_build(line, sizeof line, NULL, 0, srv->cfg.server.name, "BATCH", (const char *[]){minus}, 1, NULL);
    for (client_t *c = srv->all_clients; c; c = c->all_next) /* ponytail: walks every connection once per split/join */
        if (c->fb_mark[slot] == srv->fb[slot].gen && c->fd >= 0) client_send(c, line);
}

void server_fbatch_send(server_t *srv, client_t *c, const char *line) {
    int slot = srv ? srv->fb_cur : 0;
    if (!slot || !srv->fb[slot].active || c->fd < 0 || !(c->caps & CAP_BATCH)) { client_send(c, line); return; }
    if (c->fb_mark[slot] != srv->fb[slot].gen) {
        c->fb_mark[slot] = srv->fb[slot].gen;
        char plus[32], open[400];
        snprintf(plus, sizeof plus, "+%s", srv->fb[slot].id);
        irc_build(open, sizeof open, NULL, 0, srv->cfg.server.name, "BATCH",
                  (const char *[]){plus, srv->fb[slot].type, srv->fb[slot].a, srv->fb[slot].b}, 4, NULL);
        client_send(c, open);
    }
    char out[1100];
    if (line[0] == '@') snprintf(out, sizeof out, "@batch=%s;%s", srv->fb[slot].id, line + 1);
    else snprintf(out, sizeof out, "@batch=%s %s", srv->fb[slot].id, line);
    client_send(c, out);
}

void server_broadcast_channel(channel_t *chan, const char *line, client_t *except) {
    member_t *m, *tmp;
    if (chan->members) server_history_event(chan->members->client->srv, chan, line);
    HASH_ITER(hh, chan->members, m, tmp) {
        if (m->client == except) continue;
        server_fbatch_send(m->client->srv, m->client, line); /* in a netjoin: its rank MODEs go in the batch after the JOINs (irc-framework/TheLounge
                                                              * holds batched lines until BATCH -, so a MODE sent outside ran first and was lost) */
    }
}

void server_tell_modes(channel_t *chan, const char *source, const char *modes, const char *const *args, int nargs, int maxargs) {
    char sign = '+', flags[64], line[510];
    const char *p[2 + 16] = {chan->name, flags};
    size_t fixed = strlen(source) + strlen(chan->name) + strlen(modes) + 10; /* ":source MODE #chan +flags" */
    int ai = 0, n;
    while (channel_mode_piece(&modes, &sign, args, nargs, &ai, maxargs < 16 ? maxargs : 16, fixed < sizeof line ? sizeof line - fixed : 0,
                              flags, sizeof flags, p + 2, &n))
        if (irc_build(line, sizeof line, NULL, 0, source, "MODE", p, 2 + n, NULL) >= 0) server_broadcast_channel(chan, line, NULL);
}

void server_send_common_channels(server_t *srv, client_t *cl, const char *line, unsigned int cap) {
    if (!cap) /* NICK and QUIT are the uncapped ones: each channel's history gets them (others are ignored there) */
        for (chan_node_t *n = cl->channels; n; n = n->next) server_history_event(srv, n->chan, line);
    uint64_t gen = ++srv->fanout_gen;
    cl->fanout_mark = gen; /* never send to cl itself */
    for (chan_node_t *n = cl->channels; n; n = n->next) {
        member_t *m, *tmp;
        HASH_ITER(hh, n->chan->members, m, tmp) {
            client_t *c = m->client;
            if (c->fanout_mark == gen) continue;
            c->fanout_mark = gen;
            if (cap && !(c->caps & cap)) continue;
            server_fbatch_send(srv, c, line); /* a netsplit's QUITs go into its batch */
        }
    }
}

static server_t *g_log_srv;

#define SNOTE_MAX 20
#define SNOTE_WINDOW 5.0

static double monotonic_now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

/* Every log_write() call in the process passes through here (regardless of
 * tag), unlike server_notify_opers's targeted snotes -- so it needs its own
 * flood guard, same ring-buffer shape as SNOTE_MAX/SNOTE_WINDOW below.
 * Without this, connection-noise log spam (e.g. link listener probes) floods
 * #server-debug at min_level=INFO with no suppression at all. */
static void debug_log_hook(log_level_t level, const char *tag, const char *msg) {
    static int busy; /* a send path that itself logs must not recurse back in */
    static double times[SNOTE_MAX + 1];
    static int head, count, suppressed;
    server_t *srv = g_log_srv;
    if (busy || !srv || !srv->cfg.debug_channel.enabled) return;
    if (level < log_level_from_name(srv->cfg.debug_channel.min_level)) return;
    /* User quits: already a "Client exiting" snote, keep them in the log file only. */
    if (level == LOG_INFO && strcmp(tag, "conn") == 0) return;
    channel_t *chan = server_find_channel(srv, srv->cfg.debug_channel.name);
    if (!chan) return;

    busy = 1;
    double now = monotonic_now();
    int ringsz = (int)(sizeof times / sizeof times[0]);
    if (count < ringsz) {
        times[(head + count) % ringsz] = now;
        count++;
    } else {
        times[head] = now;
        head = (head + 1) % ringsz;
    }
    while (count > 0 && times[head] < now - SNOTE_WINDOW) {
        head = (head + 1) % ringsz;
        count--;
    }
    if (count > SNOTE_MAX) {
        suppressed++;
        busy = 0;
        return;
    }

    /* INFO is the common case, so it gets no level badge: just a grey tag.
     * WARNING/ERROR get a bold colored badge so they stand out on a scroll. */
    static const char *badge[] = {"\00314DEBUG\017 ", "", "\002\00307WARN\017 ", "\002\00304ERROR\017 ", "\002\00300,04CRIT\017 "};
    char text[480], line[600], more[64] = "";
    if (suppressed) {
        snprintf(more, sizeof more, " \00314(+%d more suppressed)\017", suppressed);
        suppressed = 0;
    }
    snprintf(text, sizeof text, "%s\00314%s\017 %s%s", badge[level], tag, msg, more);
    const char *p[] = {chan->name};
    irc_build(line, sizeof line, NULL, 0, srv->cfg.server.name, "NOTICE", p, 1, text);
    server_broadcast_channel(chan, line, NULL);
    busy = 0;
}

/* One line into the debug channel, as the log hook formats an INFO line (grey tag). For lines from other servers. */
void server_debug_line(server_t *srv, const char *tag, const char *text) {
    if (!srv->cfg.debug_channel.enabled || log_level_from_name(srv->cfg.debug_channel.min_level) > LOG_INFO) return;
    channel_t *chan = server_find_channel(srv, srv->cfg.debug_channel.name);
    if (!chan) return;
    char t[560], line[700];
    snprintf(t, sizeof t, "\00314%s\017 %s", tag, text);
    irc_build(line, sizeof line, NULL, 0, srv->cfg.server.name, "NOTICE", (const char *[]){chan->name}, 1, t);
    server_broadcast_channel(chan, line, NULL);
}

/* An oper notice here and, as "[<this server>] ...", on every other server. */
void server_notify_network(server_t *srv, const char *message) {
    server_notify_opers(srv, message);
    netsync_snote(srv, 's', message);
}

/* After a rehash (by an oper here or remotely, or SIGHUP): who did it, then what changed or why it failed --
 * two lines for every oper on the network, as UnrealIRCd and InspIRCd announce theirs. */
void server_rehash_announce(server_t *srv, const char *who, int ok, const char *err) {
    char m[480];
    snprintf(m, sizeof m, "%s is rehashing server config file", who);
    server_notify_network(srv, m);
    if (!ok) {
        snprintf(m, sizeof m, "Rehash failed: %s -- still running the previous config", err);
    } else {
        size_t n = (size_t)snprintf(m, sizeof m, "Rehash done:");
        for (const char *line = srv->rehash_report, *nl; *line && n < sizeof m - 4; line = nl + 1) {
            if (!(nl = strchr(line, '\n'))) break;
            n += (size_t)snprintf(m + n, sizeof m - n, "%s %.*s", line == srv->rehash_report ? "" : ";", (int)(nl - line), line);
        }
        if (!srv->rehash_report[0]) snprintf(m + n, sizeof m - n, " no changes");
    }
    server_notify_network(srv, m);
}

void server_install_debug_log_hook(server_t *srv) {
    g_log_srv = srv;
    log_set_hook(debug_log_hook);
}

void server_notify_opers(server_t *srv, const char *message) {
    double now = monotonic_now();

    /* Push `now`, evicting the oldest entry first if the ring (sized to
     * SNOTE_MAX+1) is already full -- see server.h's doc comment on why a
     * fixed ring gives the same suppression decision as Python's deque. */
    int ringsz = (int)(sizeof srv->snote_times / sizeof srv->snote_times[0]);
    if (srv->snote_count < ringsz) {
        int tail = (srv->snote_head + srv->snote_count) % ringsz;
        srv->snote_times[tail] = now;
        srv->snote_count++;
    } else {
        srv->snote_times[srv->snote_head] = now;
        srv->snote_head = (srv->snote_head + 1) % ringsz;
    }
    while (srv->snote_count > 0 && srv->snote_times[srv->snote_head] < now - SNOTE_WINDOW) {
        srv->snote_head = (srv->snote_head + 1) % ringsz;
        srv->snote_count--;
    }
    if (srv->snote_count > SNOTE_MAX) {
        srv->snote_suppressed++;
        if (srv->snote_suppressed == 1)
            log_warn("oper", "oper-notice flood guard tripped; suppressing further notices for up to %.0fs", SNOTE_WINDOW);
        return;
    }

    char text[500];
    if (srv->snote_suppressed) {
        snprintf(text, sizeof text, "*** Notice -- %s (+%d more notice(s) were suppressed)", message, srv->snote_suppressed);
        srv->snote_suppressed = 0;
    } else {
        snprintf(text, sizeof text, "*** Notice -- %s", message);
    }
    client_t *u, *tmp;
    HASH_ITER(hh, srv->users, u, tmp) {
        if (!u->remote && (u->umodes & UMODE_O) && (u->umodes & UMODE_S)) notice_self(srv, u, text);
    }
}

void server_notify_far(server_t *srv, const char *message) {
    snote_guard_t *g = &srv->far_guard;
    double now = monotonic_now();
    int ringsz = (int)(sizeof g->times / sizeof g->times[0]);
    if (g->count < ringsz) g->times[(g->head + g->count++) % ringsz] = now;
    else { g->times[g->head] = now; g->head = (g->head + 1) % ringsz; }
    while (g->count > 0 && g->times[g->head] < now - SNOTE_WINDOW) { g->head = (g->head + 1) % ringsz; g->count--; }
    if (g->count > SNOTE_MAX) { g->suppressed++; return; }
    char text[500];
    if (g->suppressed) snprintf(text, sizeof text, "*** Notice -- %s (+%d more far notice(s) were suppressed)", message, g->suppressed);
    else snprintf(text, sizeof text, "*** Notice -- %s", message);
    g->suppressed = 0;
    client_t *u, *tmp;
    HASH_ITER(hh, srv->users, u, tmp)
        if (!u->remote && (u->umodes & UMODE_O) && (u->umodes & UMODE_FARCONN)) notice_self(srv, u, text);
}

void server_logout(server_t *srv, client_t *cl) {
    if (!cl->account[0]) return;
    if (cl->oper_svc) cmd_deoper(srv, cl, "you logged out"); /* an oper through services' grant is one only while logged in */
    char prefix[320];
    client_prefix(cl, prefix, sizeof prefix);
    cl->account[0] = '\0';
    cl->umodes &= ~UMODE_R;
    const char *p[] = {prefix};
    client_reply(cl, N_LOGGEDOUT, p, 1, "You are now logged out");
    char line[400];
    const char *pa[] = {"*"};
    irc_build(line, sizeof line, NULL, 0, prefix, "ACCOUNT", pa, 1, NULL);
    server_send_common_channels(srv, cl, line, CAP_ACCOUNT_NOTIFY);
    server_monitor_extend(srv, cl, line, CAP_ACCOUNT_NOTIFY);
    netsync_user_account(srv, cl);
}

void server_login(server_t *srv, client_t *cl, const char *account) {
    snprintf(cl->account, sizeof cl->account, "%s", account);
    cl->umodes |= UMODE_R;
    char prefix[320];
    client_prefix(cl, prefix, sizeof prefix);
    char msg[220];
    snprintf(msg, sizeof msg, "You are now logged in as %s", account);
    const char *p[] = {prefix, account};
    client_reply(cl, N_LOGGEDIN, p, 2, msg);

    char line[400];
    const char *pa[] = {account};
    irc_build(line, sizeof line, NULL, 0, prefix, "ACCOUNT", pa, 1, NULL);
    server_send_common_channels(srv, cl, line, CAP_ACCOUNT_NOTIFY);
    server_monitor_extend(srv, cl, line, CAP_ACCOUNT_NOTIFY);
    netsync_user_account(srv, cl);
}

void server_remove_client(server_t *srv, client_t *cl, const char *quit_reason) {
    char prefix[320];
    client_prefix(cl, prefix, sizeof prefix);
    char line[512];
    irc_build(line, sizeof line, NULL, 0, prefix, "QUIT", NULL, 0, srv->cfg.privacy.hide_part_quit_reasons ? "Quit" : (quit_reason ? quit_reason : ""));
    if (cl->conn_id) worker_cancel(cl->conn_id); /* skip its still-queued lookups */
    if (cl->uid[0] && !cl->remote) netsync_user_quit(srv, cl, quit_reason); /* tell the rest of the network */
    link_svc_user(srv, cl, SVC_EV_QUIT);
    if (cl->uid[0]) { /* out of the UID index */
        client_t *byu;
        HASH_FIND(hh_uid, srv->by_uid, cl->uid, strlen(cl->uid), byu);
        if (byu == cl) HASH_DELETE(hh_uid, srv->by_uid, cl);
        if (cl->nserver && cl->nserver->n_users > 0) cl->nserver->n_users--;
    }
    if (cl->is_watcher) { srv->n_watchers--; cl->is_watcher = 0; }
    server_watch_index_drop(srv, cl);
    channel_forget_ban_extra_for(cl);
    net_release_class(srv, cl);

    if (cl->registered && !cl->is_service) {
        server_whowas_record(srv, cl);
        server_monitor_notify(srv, cl, 0);
        server_watch_notify(srv, cl, 0);

        /* ircd-hybrid format, so HOPM-style bots can track exits. */
        char snote[400];
        snprintf(snote, sizeof snote, "Client exiting: %s (%s@%s) [%s] [%s]", cl->nick, cl->user, cl->realhost[0] ? cl->realhost : cl->host,
                 quit_reason ? quit_reason : "", cl->ip);
        if (!cl->remote) server_notify_opers(srv, snote); /* a remote one is a far exit (netsync handle_quit), +F */
    }

    server_send_common_channels(srv, cl, line, 0);
    chan_node_t *n = cl->channels;
    while (n) {
        chan_node_t *next = n->next;
        channel_remove_member(n->chan, cl);
        server_maybe_drop_channel(srv, n->chan);
        free(n);
        n = next;
    }
    cl->channels = NULL;

    if (cl->casefold_nick[0]) {
        client_t *found;
        HASH_FIND_STR(srv->users, cl->casefold_nick, found);
        if (found == cl) HASH_DEL(srv->users, cl);
    }
    server_unlink_connection(srv, cl);
    if (cl->detached_at) srv->n_ghosts--;
    client_free(cl);
}

void server_send_isupport(server_t *srv, client_t *cl) {
    char netbuf[CFG_STR + 16];
    snprintf(netbuf, sizeof netbuf, "NETWORK=%s", srv->cfg.server.network);
    char nicklen[32], chanlen[32], topiclen[32], awaylen[32], chanlimit[32], kicklen[32], maxlist[64], modes[16], monitor[32], silence[32];
    const cfg_limits_t *lim = &srv->cfg.limits;
    snprintf(nicklen, sizeof nicklen, "NICKLEN=%d", srv->cfg.security.max_nick_length);
    snprintf(chanlen, sizeof chanlen, "CHANNELLEN=%d", lim->channel_length);
    snprintf(topiclen, sizeof topiclen, "TOPICLEN=%d", lim->topic_length);
    snprintf(awaylen, sizeof awaylen, "AWAYLEN=%d", lim->away_length);
    snprintf(chanlimit, sizeof chanlimit, "CHANLIMIT=#:%d", lim->channels_per_user);
    snprintf(kicklen, sizeof kicklen, "KICKLEN=%d", lim->kick_length);
    snprintf(maxlist, sizeof maxlist, "MAXLIST=b:%d,e:%d,I:%d", lim->max_list_size, lim->max_list_size, lim->max_list_size);
    snprintf(modes, sizeof modes, "MODES=%d", lim->modes_per_command);
    snprintf(monitor, sizeof monitor, "MONITOR=%d", lim->monitor_entries);
    snprintf(silence, sizeof silence, "SILENCE=%d", lim->silence_entries);

    char icontok[CFG_STR + 16], denytok[CFG_STR + 16];
    snprintf(icontok, sizeof icontok, "draft/ICON=%s", srv->cfg.server.icon);
    snprintf(denytok, sizeof denytok, "CLIENTTAGDENY=%s", srv->cfg.messages.client_tag_deny);
    char histtok[32];
    snprintf(histtok, sizeof histtok, "CHATHISTORY=%d", srv->cfg.messages.history_size > 100 ? 100 : srv->cfg.messages.history_size);
    /* Alphabetical (draft/ICON filed under ICON); keep it that way when adding a token. NULL = feature off. */
    const char *tokens[] = {
        "ACCOUNTEXTBAN=a", awaylen, "BOT=B", "CALLERID=g", "CASEMAPPING=ascii", chanlimit,
        "CHANMODES=beI,k,lfjL,imnprstzCNPQSTVROMcDuGK", chanlen, "CHANTYPES=#",
        srv->cfg.messages.history_size > 0 ? histtok : NULL,
        srv->cfg.messages.client_tag_deny[0] ? denytok : NULL,
        "ELIST=MNU", "EXCEPTS=e", "EXTBAN=~,amnrzjtSf",
        srv->cfg.server.icon[0] ? icontok : NULL,
        "INVEX=I", kicklen, "LINELEN=512", maxlist, modes, monitor,
        srv->cfg.messages.history_size > 0 ? "MSGREFTYPES=msgid,timestamp" : NULL,
        "NAMELEN=" XSTR(SETNAME_MAX), netbuf, nicklen, "PREFIX=(qaohv)~&@%+", silence, "STATUSMSG=~&@%+",
        "TARGMAX=PRIVMSG:4,NOTICE:4,KICK:1,JOIN:,PART:,WHOIS:", /* JOIN/PART/WHOIS: blank = no limit, they take lists */
        topiclen,
        srv->cfg.messages.utf8_only ? "UTF8ONLY" : NULL,
        "WATCH=128", "WHOX",
    };
    int total = 0;
    for (size_t i = 0; i < sizeof tokens / sizeof tokens[0]; i++) if (tokens[i]) tokens[total++] = tokens[i]; /* drop the NULLs of disabled features */
    /* draft/extended-isupport: with batch too, the 005 lines travel in one draft/isupport batch (and nothing else does) */
    int batched = (cl->caps & CAP_EXTENDED_ISUPPORT) && (cl->caps & CAP_BATCH);
    static unsigned long seq;
    char bid[24], bl[200];
    snprintf(bid, sizeof bid, "is%lu", ++seq);
    if (batched) {
        char plus[32];
        snprintf(plus, sizeof plus, "+%s", bid);
        irc_build(bl, sizeof bl, NULL, 0, srv->cfg.server.name, "BATCH", (const char *[]){plus, "draft/isupport"}, 2, NULL);
        client_send(cl, bl);
    }
    for (int i = 0; i < total; i += 12) {
        int chunk = total - i < 12 ? total - i : 12;
        if (!batched) { client_reply(cl, N_ISUPPORT, tokens + i, chunk, "are supported by this server"); continue; }
        const char *all[16];
        all[0] = cl->nick[0] ? cl->nick : "*";
        for (int k = 0; k < chunk; k++) all[k + 1] = tokens[i + k];
        irc_tag_t bt = {"batch", bid};
        char line[1024];
        irc_build(line, sizeof line, &bt, 1, srv->cfg.server.name, N_ISUPPORT, all, chunk + 1, "are supported by this server");
        client_send(cl, line);
    }
    if (batched) {
        char minus[32];
        snprintf(minus, sizeof minus, "-%s", bid);
        irc_build(bl, sizeof bl, NULL, 0, srv->cfg.server.name, "BATCH", (const char *[]){minus}, 1, NULL);
        client_send(cl, bl);
    }
}

void server_send_lusers(server_t *srv, client_t *cl) {
    /* srv->users is local-registered clients only (v1.0.1's link.c doesn't
     * mirror remote users -- see link.h's doc comment), so "network-wide"
     * and "local" counts happen to coincide here; kept as separate n_users/
     * n_local names anyway so this reads the same as the Python original
     * and doesn't need touching if link.c ever grows real mirroring. */
    int n_users = HASH_COUNT(srv->users);
    int n_local = 0; /* users on THIS server; srv->users also holds the remote ones now */
    { client_t *lu, *ltmp; HASH_ITER(hh, srv->users, lu, ltmp) if (!lu->remote) n_local++; }
    int n_opers = 0, n_invisible = 0;
    client_t *u, *tmp;
    HASH_ITER(hh, srv->users, u, tmp) {
        if (u->umodes & UMODE_O) n_opers++;
        if (u->umodes & UMODE_I) n_invisible++;
    }
    int n_chans = HASH_COUNT(srv->channels);

    int n_servers = HASH_COUNT(srv->servers);
    for (link_conn_t *lc = srv->links; lc; lc = lc->next)
        if (lc->authenticated && !lc->is_server) n_servers++; /* service links count as before */

    int n_unknown = 0;
    for (client_t *c = srv->all_clients; c; c = c->all_next)
        if (!c->registered) n_unknown++;

    char msg[160], nbuf[32];
    snprintf(msg, sizeof msg, "There are %d users and %d invisible on %d servers",
             n_users - n_invisible, n_invisible, n_servers);
    client_reply(cl, N_LUSERCLIENT, NULL, 0, msg);

    snprintf(nbuf, sizeof nbuf, "%d", n_opers);
    const char *p1[] = {nbuf};
    client_reply(cl, N_LUSEROP, p1, 1, "IRC Operators online");

    snprintf(nbuf, sizeof nbuf, "%d", n_unknown);
    const char *p0[] = {nbuf};
    client_reply(cl, N_LUSERUNKNOWN, p0, 1, "unknown connection(s)");

    char nbuf2[32];
    snprintf(nbuf2, sizeof nbuf2, "%d", n_chans);
    const char *p2[] = {nbuf2};
    client_reply(cl, N_LUSERCHANNELS, p2, 1, "channels formed");

    snprintf(msg, sizeof msg, "I have %d clients and %d servers", n_local, n_servers);
    client_reply(cl, N_LUSERME, NULL, 0, msg);

    char lbuf[16], mbuf[16];
    snprintf(lbuf, sizeof lbuf, "%d", n_local);
    snprintf(mbuf, sizeof mbuf, "%d", srv->max_users_seen);
    const char *p3[] = {lbuf, mbuf};
    snprintf(msg, sizeof msg, "Current local users: %d  Max: %d", n_local, srv->max_users_seen);
    client_reply(cl, N_LOCALUSERS, p3, 2, msg);

    char gbuf[16];
    snprintf(gbuf, sizeof gbuf, "%d", n_users);
    const char *p4[] = {gbuf, mbuf};
    snprintf(msg, sizeof msg, "Current global users: %d  Max: %d", n_users, srv->max_users_seen);
    client_reply(cl, N_GLOBALUSERS, p4, 2, msg);

    snprintf(msg, sizeof msg, "Highest connection count: %d (%d clients) (%ld connections received)",
             srv->max_users_seen, srv->max_users_seen, srv->total_connections);
    client_reply(cl, N_STATSCONN, NULL, 0, msg);
}

static void send_textfile(client_t *cl, const textfile_t *tf, const char *start, const char *line,
                          const char *end, const char *none, const char *none_txt, const char *title,
                          const char *endtxt) {
    if (tf->n == 0) {
        client_reply(cl, none, NULL, 0, none_txt);
        return;
    }
    client_reply(cl, start, NULL, 0, title);
    char msg[MOTD_LINE_LEN + 4];
    for (int i = 0; i < tf->n; i++) {
        snprintf(msg, sizeof msg, "- %s", tf->lines[i]);
        client_reply(cl, line, NULL, 0, msg);
    }
    client_reply(cl, end, NULL, 0, endtxt);
}

/* on_connect prefers the short MOTD, /MOTD the full one; whichever exists stands in for the other */
void server_send_motd(server_t *srv, client_t *cl, int on_connect) {
    const textfile_t *a = on_connect ? &srv->smotd : &srv->motd, *b = on_connect ? &srv->motd : &srv->smotd;
    char title[CFG_STR + 32];
    snprintf(title, sizeof title, "- %s Message of the day - ", srv->cfg.server.name);
    send_textfile(cl, a->n ? a : b, N_MOTDSTART, N_MOTD, N_ENDOFMOTD, N_NOMOTD, "MOTD File is missing",
                  title, "End of /MOTD command.");
}

/* on MODE +B; bot.motd is optional, so no file means no reply at all (not 422) */
void server_send_bot_motd(server_t *srv, client_t *cl) {
    if (!srv->bot_motd.n) return;
    char title[CFG_STR + 32];
    snprintf(title, sizeof title, "- %s Bot message of the day - ", srv->cfg.server.name);
    send_textfile(cl, &srv->bot_motd, N_MOTDSTART, N_MOTD, N_ENDOFMOTD, N_NOMOTD, "", title, "End of /MOTD command.");
}

void server_send_oper_motd(server_t *srv, client_t *cl) {
    char title[CFG_STR + 32];
    snprintf(title, sizeof title, "- %s Operator message of the day - ", srv->cfg.server.name);
    send_textfile(cl, &srv->oper_motd, N_MOTDSTART, N_MOTD, N_ENDOFMOTD, N_NOOPERMOTD, "OPERMOTD File is missing",
                  title, "End of /OPERMOTD command.");
}

void server_send_rules(server_t *srv, client_t *cl) {
    char title[CFG_STR + 32];
    snprintf(title, sizeof title, "- %s server rules - ", srv->cfg.server.name);
    send_textfile(cl, &srv->rules, N_RULESSTART, N_RULES, N_ENDOFRULES, N_NORULES, "RULES File is missing",
                  title, "End of /RULES command.");
}

void server_send_welcome(server_t *srv, client_t *cl) {
    char msg[768]; /* worst case: CFG_STR network/name/version + NICKLEN + USERLEN + HOSTLEN */
    const char *net = srv->cfg.server.network;
    size_t nl = strlen(net);
    int says_so = nl >= 7 && strcasecmp(net + nl - 7, "network") == 0; /* "Example Network" is no "Example Network IRC Network" */
    snprintf(msg, sizeof msg, "Welcome to the %s%s %s!%s@%s",
             net, says_so ? "" : " IRC Network", cl->nick, client_ident(cl), cl->host);
    client_reply(cl, N_WELCOME, NULL, 0, msg);

    snprintf(msg, sizeof msg, "Your host is %s, running version %s",
             srv->cfg.server.name, srv->cfg.server.version);
    client_reply(cl, N_YOURHOST, NULL, 0, msg);

    char created[64];
    struct tm tmv;
    localtime_r(&srv->start_time, &tmv);
    strftime(created, sizeof created, "%a %b %d %Y at %H:%M:%S %Z", &tmv);
    snprintf(msg, sizeof msg, "This server was created %s", created);
    client_reply(cl, N_CREATED, NULL, 0, msg);

    char swver[CFG_STR + 16];
    server_software_version(srv, swver, sizeof swver);
    const char *myinfo[] = {srv->cfg.server.name, swver, "diwsozrpIHqRDBgTZxWF", "beIklfjLnimpstzrovhqaPCTSVQNROMcDuGK"};
    client_reply(cl, N_MYINFO, myinfo, 4, NULL);

    if (cl->ssl) {
        char tlsmsg[128];
        snprintf(tlsmsg, sizeof tlsmsg, "*** You are connected to %s with %s/%s",
                 srv->cfg.server.name, SSL_get_version(cl->ssl), SSL_get_cipher_name(cl->ssl));
        notice_self(srv, cl, tlsmsg);
    }

    /* 042 RPL_YOURID: a connection-local opaque id, not a network-wide UID
     * -- see client_t.your_id's doc comment. */
    const char *idp[] = {cl->your_id};
    client_reply(cl, N_YOURID, idp, 1, "your unique ID");

    server_send_isupport(srv, cl);
    server_send_lusers(srv, cl);
    if (cl->caps & CAP_METADATA) metadata_send_own(srv, cl); /* before the end of the MOTD, as the spec asks */
    server_send_motd(srv, cl, 1);

    char modestr[32];
    client_mode_string(cl, modestr, sizeof modestr);
    client_reply(cl, N_UMODEIS, NULL, 0, modestr);

    /* away before the client could be told: draft/pre-away, or a resumed always-on session that had set it */
    if (cl->is_away) client_reply(cl, N_NOWAWAY, NULL, 0, "You have been marked as being away");
}

/* --- K/G-lines --------------------------------------------------------------- */

static void kline_save(server_t *srv) {
    char path[CFG_PATH];
    if (!config_klines_path(&srv->cfg, path, sizeof path)) return; /* not configured -- in-memory only */

    cJSON *arr = cJSON_CreateArray();
    for (kline_entry_t *k = srv->klines; k; k = k->next) {
        cJSON *o = cJSON_CreateObject();
        cJSON_AddStringToObject(o, "mask", k->mask);
        cJSON_AddStringToObject(o, "reason", k->reason);
        cJSON_AddStringToObject(o, "set_by", k->set_by);
        cJSON_AddStringToObject(o, "line_type", k->line_type);
        cJSON_AddNumberToObject(o, "expires_at", (double)k->expires_at);
        if (k->global) cJSON_AddBoolToObject(o, "global", 1); /* an older binary ignores it: the line stays, as this server's own */
        cJSON_AddItemToArray(arr, o);
    }
    char *text = cJSON_Print(arr);
    /* sizeof needs room for path + ".tmp" + NUL; at CFG_PATH + 4 a maximal
     * path truncated to "....tm" and renamed over a different file. */
    char tmp[CFG_PATH + 5];
    snprintf(tmp, sizeof tmp, "%s.tmp", path);
    if (text) {
        /* fsync before rename -- a write that loses a race with a crash or
         * power loss must not replace a good klines file with a truncated
         * one (K/G/Z-lines silently vanishing on next boot is worse than
         * this write failing outright). */
        FILE *fp = fopen(tmp, "wb");
        if (fp) {
            size_t len = strlen(text);
            int ok = fwrite(text, 1, len, fp) == len && fflush(fp) == 0 && fsync(fileno(fp)) == 0;
            if (fclose(fp) != 0) ok = 0;
            if (ok) rename(tmp, path); else unlink(tmp);
        }
        free(text);
    }
    cJSON_Delete(arr);
}

void server_kline_load(server_t *srv) {
    char path[CFG_PATH];
    if (!config_klines_path(&srv->cfg, path, sizeof path)) return;
    FILE *fp = fopen(path, "rb");
    if (!fp) return;
    fseek(fp, 0, SEEK_END);
    long len = ftell(fp);
    fseek(fp, 0, SEEK_SET);
    if (len <= 0) { fclose(fp); return; }
    char *buf = malloc((size_t)len + 1);
    if (!buf) { fclose(fp); return; }
    size_t rd = fread(buf, 1, (size_t)len, fp);
    fclose(fp);
    buf[rd] = '\0';
    cJSON *arr = cJSON_Parse(buf);
    free(buf);
    if (!arr) return;

    cJSON *o;
    cJSON_ArrayForEach(o, arr) {
        kline_entry_t *k = calloc(1, sizeof *k);
        cJSON *v;
        if ((v = cJSON_GetObjectItemCaseSensitive(o, "mask")) && cJSON_IsString(v)) snprintf(k->mask, sizeof k->mask, "%s", v->valuestring);
        if ((v = cJSON_GetObjectItemCaseSensitive(o, "reason")) && cJSON_IsString(v)) snprintf(k->reason, sizeof k->reason, "%s", v->valuestring);
        if ((v = cJSON_GetObjectItemCaseSensitive(o, "set_by")) && cJSON_IsString(v)) snprintf(k->set_by, sizeof k->set_by, "%s", v->valuestring);
        if ((v = cJSON_GetObjectItemCaseSensitive(o, "line_type")) && cJSON_IsString(v)) snprintf(k->line_type, sizeof k->line_type, "%s", v->valuestring);
        if ((v = cJSON_GetObjectItemCaseSensitive(o, "expires_at")) && cJSON_IsNumber(v)) k->expires_at = (time_t)v->valuedouble;
        k->global = cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(o, "global"));
        int dup = 0; /* a rehash onto another klines_file merges it: a line we already hold isn't added twice */
        for (kline_entry_t *e = srv->klines; e && !dup; e = e->next) dup = !strcasecmp(e->mask, k->mask) && !strcmp(e->line_type, k->line_type);
        if (dup) { free(k); continue; }
        k->next = srv->klines;
        srv->klines = k;
    }
    cJSON_Delete(arr);
}

void server_kline_prune_expired(server_t *srv) {
    time_t now = time(NULL);
    kline_entry_t **pp = &srv->klines;
    int pruned = 0;
    while (*pp) {
        if ((*pp)->expires_at && (*pp)->expires_at <= now) {
            kline_entry_t *dead = *pp;
            char snote[350];
            snprintf(snote, sizeof snote, "Expiring %s-Line '%s' (%s)", dead->line_type, dead->mask, dead->reason);
            server_notify_opers(srv, snote);
            *pp = dead->next;
            free(dead);
            pruned = 1;
        } else {
            pp = &(*pp)->next;
        }
    }
    if (pruned) { srv->klines_dirty = 1; srv->kline_gen++; }
}

void server_kline_flush(server_t *srv) {
    if (!srv->klines_dirty) return;
    srv->klines_dirty = 0;
    kline_save(srv);
}

void server_kline_add(server_t *srv, const char *mask, const char *reason,
                       const char *set_by, const char *line_type, long duration_secs) {
    /* Refresh an existing identical line rather than appending a duplicate.
     * DNSBL verdicts arrive asynchronously, so several clients behind one
     * listed IP each used to append their own entry (and rewrite the whole
     * file), growing the list -- which every accept() then walks. */
    for (kline_entry_t *e = srv->klines; e; e = e->next) {
        if (strcasecmp(e->mask, mask) != 0 || strcmp(e->line_type, line_type) != 0) continue;
        time_t newexp = duration_secs > 0 ? time(NULL) + duration_secs : 0;
        /* 0 means permanent, which outranks any expiry. */
        if (newexp == 0 || e->expires_at == 0) e->expires_at = 0;
        else if (newexp > e->expires_at) e->expires_at = newexp;
        srv->klines_dirty = 1;
        srv->kline_gen++;
        return;
    }
    kline_entry_t *k = calloc(1, sizeof *k);
    if (!k) return;
    snprintf(k->mask, sizeof k->mask, "%s", mask);
    snprintf(k->reason, sizeof k->reason, "%s", reason);
    snprintf(k->set_by, sizeof k->set_by, "%s", set_by);
    snprintf(k->line_type, sizeof k->line_type, "%s", line_type);
    k->expires_at = duration_secs > 0 ? time(NULL) + duration_secs : 0;
    k->next = srv->klines;
    srv->klines = k;
    srv->klines_dirty = 1;
    srv->kline_gen++;
    char dur[24];
    snprintf(dur, sizeof dur, "%ld", duration_secs > 0 ? duration_secs : 0L);
    link_svc_statev(srv, "SVCSTATEV", (const char *[]){"BAN", line_type, set_by[0] ? set_by : "-", dur, mask}, 5, reason);

    char snote[400];
    snprintf(snote, sizeof snote, "%s added %s-Line '%s' (%s)", set_by, line_type, mask, reason);
    server_notify_opers(srv, snote);
}

/* server_line_mask_hits on ip/realhost, or on the cloak (not for a Z-line: those are IP-only). Never the vhost:
 * many users can share one. */
static int line_hits_cloak(const char *mask, const char *line_type, const char *ip, const char *user, const char *host,
                           int ident_confirmed, const char *cloak) {
    if (server_line_mask_hits(mask, line_type, ip, user, host, ident_confirmed)) return 1;
    return line_type[0] != 'Z' && cloak && cloak[0] && server_line_mask_hits(mask, line_type, NULL, user, cloak, ident_confirmed);
}

int server_client_line_hits(const char *mask, const char *line_type, const client_t *c) {
    return line_hits_cloak(mask, line_type, c->ip, c->user, c->realhost, c->ident_confirmed, c->cloak);
}

/* An ELINE on a whole address ("1.2.3.4", "2001:db8::/64", "*@10.0.*" -- the user part must be "*" or absent) exempts
 * that address wherever it is checked before any user or host is known: Z/K/G-lines, the connect-flood throttle, the
 * per-IP cap, the DNSBL and the scanner. A user@host ELINE stays a K/G-line exemption for that user only. */
int server_eline_hits_ip(const kline_entry_t *e, const char *ip) {
    if (e->line_type[0] != 'E' || !ip || !ip[0]) return 0;
    const char *h = strrchr(e->mask, '@');
    if (h && !(h - e->mask == 1 && e->mask[0] == '*')) return 0;
    h = h ? h + 1 : e->mask;
    if (h[strspn(h, "0123456789abcdefABCDEF.:*?/")]) return 0; /* a hostname or cloak: nothing to match an IP against */
    return irc_ip_mask_match(h, ip);
}

int server_eline_ip(server_t *srv, const char *ip) {
    for (kline_entry_t *e = srv->klines; e; e = e->next)
        if (server_eline_hits_ip(e, ip)) return 1;
    return 0;
}

static int server_client_eline_exempt(server_t *srv, client_t *c) {
    for (kline_entry_t *e = srv->klines; e; e = e->next)
        if (e->line_type[0] == 'E' && server_client_line_hits(e->mask, "K", c)) return 1;
    return 0;
}

int server_kline_enforce(server_t *srv, const char *mask, const char *line_type,
                          const char *quit_reason, client_t *except) {
    int matched = 0;
    for (client_t *c = srv->all_clients; c; c = c->all_next) {
        if (c == except || c->fd < 0 || c->quitting) continue;
        if (!server_client_line_hits(mask, line_type, c)) continue;
        if (server_eline_ip(srv, c->ip)) continue; /* an ELINE on the address protects an already-connected user from any line */
        if (line_type[0] != 'Z' && server_client_eline_exempt(srv, c)) continue; /* ELINE protects an already-connected user too */
        snprintf(c->quit_reason, sizeof c->quit_reason, "%s", quit_reason);
        client_mark_quit(c);
        matched++;
    }
    return matched;
}

/* type 0 = any ban line (K/G/Z) -- never a SHUN/ELINE, so UNKLINE can't silently delete one. */
int server_kline_remove_typed(server_t *srv, const char *mask, char type, const char *by) {
    kline_entry_t **pp = &srv->klines;
    while (*pp) {
        char t = (*pp)->line_type[0];
        int type_ok = type ? t == type : (t != 'S' && t != 'E');
        if (type_ok && strcasecmp((*pp)->mask, mask) == 0) {
            kline_entry_t *dead = *pp;
            *pp = dead->next;
            net_connect_flood_reset(dead->mask); /* a flood ban's counter is still hot for a few seconds: lifting it must not re-trip at once */
            free(dead);
            srv->klines_dirty = 1;
            srv->kline_gen++;
            char snote[350];
            snprintf(snote, sizeof snote, "%s removed %c-Line '%s'", by, t, mask);
            server_notify_opers(srv, snote);
            return 1;
        }
        pp = &(*pp)->next;
    }
    return 0;
}


kline_entry_t *server_kline_find(server_t *srv, const char *mask, char type) {
    for (kline_entry_t *k = srv->klines; k; k = k->next)
        if (k->line_type[0] == type && strcasecmp(k->mask, mask) == 0) return k;
    return NULL;
}

int server_line_mask_hits(const char *mask, const char *line_type, const char *ip,
                           const char *user, const char *host, int ident_confirmed) {
    if (ip && ip[0] && irc_ip_mask_match(mask, ip)) return 1;
    /* A Z-line is deliberately IP-only: it's the pre-registration ban that
     * connect-flood and DNSBL apply at accept(), before any user/host exists.
     * K and G also match user@host -- which is what /HELP KLINE has always
     * promised, and what an oper typing a hostname mask expects. Until this
     * they matched the IP and nothing else, making K, G and Z three names for
     * exactly the same ban. */
    if (line_type && line_type[0] == 'Z') return 0;
    /* user@IP masks ("*@203.0.113.7") must bite even once rDNS replaced the host with a name. */
    if (ip && ip[0] && strchr(mask, '@') && irc_host_mask_match(user, ip, mask)) return 1;
    if (!host || !host[0]) return 0;
    if (irc_host_mask_match(user, host, mask)) return 1;
    /* Try the tilde form too, so an oper needn't know whether the target's
     * ident was identd-confirmed to write a mask that bites. */
    if (user && user[0] && !ident_confirmed && user[0] != '~') {
        char tilde[USERLEN + 2];
        snprintf(tilde, sizeof tilde, "~%s", user);
        if (irc_host_mask_match(tilde, host, mask)) return 1;
    }
    return 0;
}

const char *server_kline_match(server_t *srv, const char *ip, const char *user,
                                const char *host, int ident_confirmed, const char *cloak) {
    static char reason_buf[300];
    if (server_eline_ip(srv, ip)) return NULL; /* an ELINE on the whole address: no line applies, Z-lines included */
    for (kline_entry_t *k = srv->klines; k; k = k->next) {
        if (k->line_type[0] == 'S' || k->line_type[0] == 'E') continue; /* SHUN/ELINE aren't bans */
        if (!line_hits_cloak(k->mask, k->line_type, ip, user, host, ident_confirmed, cloak)) continue;
        if (k->line_type[0] != 'Z') { /* an ELINE exempts K/G lines (a Z-line is applied before any user@host exists) */
            int exempt = 0;
            for (kline_entry_t *e = srv->klines; e && !exempt; e = e->next)
                if (e->line_type[0] == 'E' && line_hits_cloak(e->mask, "K", ip, user, host, ident_confirmed, cloak)) exempt = 1;
            if (exempt) continue;
        }
        snprintf(reason_buf, sizeof reason_buf, "%s-Lined: %s", k->line_type, k->reason);
        return reason_buf;
    }
    return NULL;
}

/* SHUN: a connected client matching an 'S' line keeps its connection but its
 * messaging commands are dropped (see cmd.c). Cached per client, keyed on
 * kline_gen, so it's one integer compare per command unless the list changed. */
int server_is_shunned(server_t *srv, client_t *cl) {
    if (cl->shun_gen != srv->kline_gen + 1) {
        cl->shun_gen = srv->kline_gen + 1;
        cl->shunned = 0;
        for (kline_entry_t *k = srv->klines; k && !cl->shunned; k = k->next)
            if (k->line_type[0] == 'S' && server_client_line_hits(k->mask, "K", cl)) cl->shunned = 1;
    }
    return cl->shunned;
}

void server_free_tables(server_t *srv) {
    server_kline_flush(srv);
    xline_flush(srv);
    xline_free(srv);
    classes_free(srv);
    netsync_free(srv);
    history_maybe_save(srv, 1);
    history_free(srv);
    server_watch_index_free(srv);
    textfile_free(&srv->motd);
    textfile_free(&srv->smotd);
    textfile_free(&srv->bot_motd);
    textfile_free(&srv->oper_motd);
    textfile_free(&srv->rules);
    for (int i = 0; i < WHOWAS_MAX; i++) free((void *)srv->whowas[i].nick);
    spam_free(srv);
    protection_free(srv);
    { marker_t *mk, *mt; HASH_ITER(hh, srv->markers, mk, mt) { HASH_DEL(srv->markers, mk); free(mk); } }
    kline_entry_t *k = srv->klines;
    while (k) { kline_entry_t *next = k->next; free(k); k = next; }
    srv->klines = NULL;
    ipcount_t *e, *tmp;
    HASH_ITER(hh, srv->ip_counts, e, tmp) { HASH_DEL(srv->ip_counts, e); free(e); }
}

int server_defcon(server_t *srv) {
    if (srv->defcon_level && srv->defcon_until && time(NULL) >= srv->defcon_until) {
        srv->defcon_level = 0;
        srv->defcon_until = 0;
        server_notify_opers(srv, "DEFCON expired: back to level 5 (normal)");
        log_info("defcon", "expired: back to level 5");
    }
    return srv->defcon_level ? srv->defcon_level : 5;
}

/* --- WHOWAS -------------------------------------------------------------- */

void server_whowas_record(server_t *srv, const client_t *cl) {
    enum { N = 7 };
    const char *in[N] = {cl->nick, client_ident(cl), cl->host, cl->realname, cl->ip, cl->account, netsync_server_name_of(srv, cl)};
    size_t len[N], total = 0;
    for (int i = 0; i < N; i++) { len[i] = strlen(in[i]); total += len[i] + 1; }
    int ring = srv->cfg.limits.whowas_entries; /* [limits] whowas_entries; 0 keeps no WHOWAS at all */
    if (ring <= 0) return;
    char *blob = malloc(total), *p = blob;
    if (!blob) return;
    if (srv->whowas_head >= ring) srv->whowas_head = 0;
    whowas_entry_t *e = &srv->whowas[srv->whowas_head];
    free((void *)e->nick); /* the entry this overwrites (NULL the first time round) */
    const char **dst[N] = {&e->nick, &e->user, &e->host, &e->realname, &e->ip, &e->account, &e->server};
    e->when = time(NULL);
    for (int i = 0; i < N; i++) {
        memcpy(p, in[i], len[i] + 1);
        *dst[i] = p;
        p += len[i] + 1;
    }
    srv->whowas_head = (srv->whowas_head + 1) % ring;
    if (srv->whowas_count < ring) srv->whowas_count++;
}

/* --- MONITOR --------------------------------------------------------------- */

struct watch_entry { char nick[NICKLEN]; client_t **w; int n; UT_hash_handle hh; };

static struct watch_entry **watch_head(server_t *srv, int legacy) { return legacy ? &srv->watch_idx : &srv->mon_idx; }

void server_watch_index_add(server_t *srv, int legacy, client_t *cl, const char *cf) {
    struct watch_entry **head = watch_head(srv, legacy), *e;
    HASH_FIND_STR(*head, cf, e);
    if (!e) {
        e = calloc(1, sizeof *e);
        if (!e) return;
        snprintf(e->nick, sizeof e->nick, "%s", cf);
        HASH_ADD_STR(*head, nick, e);
    }
    for (int i = 0; i < e->n; i++) if (e->w[i] == cl) return;
    client_t **nw = realloc(e->w, sizeof *nw * (size_t)(e->n + 1));
    if (!nw) {
        if (e->n == 0) { HASH_DEL(*head, e); free(e); }
        return;
    }
    e->w = nw;
    e->w[e->n++] = cl;
}

int server_watch_index_count(server_t *srv, const char *cf) { /* how many have this nick in their WATCH list */
    struct watch_entry *e;
    HASH_FIND_STR(srv->watch_idx, cf, e);
    return e ? e->n : 0;
}

void server_watch_index_del(server_t *srv, int legacy, client_t *cl, const char *cf) {
    struct watch_entry **head = watch_head(srv, legacy), *e;
    HASH_FIND_STR(*head, cf, e);
    if (!e) return;
    for (int i = 0; i < e->n; i++) {
        if (e->w[i] != cl) continue;
        e->w[i] = e->w[--e->n];
        break;
    }
    if (e->n == 0) { HASH_DEL(*head, e); free(e->w); free(e); }
}

void server_watch_index_drop(server_t *srv, client_t *cl) {
    for (int i = 0; i < cl->n_monitor; i++) server_watch_index_del(srv, 0, cl, cl->monitor[i]);
    for (int i = 0; i < cl->n_watch; i++) server_watch_index_del(srv, 1, cl, cl->watch[i]);
}

void server_watch_index_free(server_t *srv) {
    for (int k = 0; k < 2; k++) {
        struct watch_entry **head = watch_head(srv, k), *e, *tmp;
        HASH_ITER(hh, *head, e, tmp) { HASH_DEL(*head, e); free(e->w); free(e); }
    }
}

void server_monitor_extend(server_t *srv, client_t *cl, const char *line, unsigned int cap) {
    if (srv->n_watchers == 0) return;
    char cf[NICKLEN];
    irc_casefold(cf, sizeof cf, cl->nick);
    struct watch_entry *e;
    HASH_FIND_STR(srv->mon_idx, cf, e);
    if (!e) return;
    for (int i = 0; i < e->n; i++) {
        client_t *w = e->w[i];
        if (w == cl || w->fd < 0 || w->quitting) continue;
        if (cap != CAP_META_AVATAR && !(w->caps & CAP_EXTENDED_MONITOR)) continue; /* metadata reaches plain MONITOR users too */
        if (cap && !(w->caps & cap)) continue;
        if (w->fanout_mark == srv->fanout_gen) continue; /* already got it via a shared channel */
        client_send(w, line);
    }
}

void server_monitor_notify(server_t *srv, client_t *cl, int online) {
    if (srv->n_watchers == 0) return;
    char cf[NICKLEN];
    irc_casefold(cf, sizeof cf, cl->nick);
    struct watch_entry *e;
    HASH_FIND_STR(srv->mon_idx, cf, e);
    if (!e) return;
    char prefix[320];
    client_prefix(cl, prefix, sizeof prefix);
    const char *code = online ? N_MONONLINE : N_MONOFFLINE;
    const char *val = online ? prefix : cl->nick;
    for (int i = 0; i < e->n; i++)
        if (e->w[i] != cl) {
            client_reply(e->w[i], code, NULL, 0, val);
            if (online) metadata_send(e->w[i], cl);
        }
}

/* --- WATCH (legacy pre-MONITOR watch-list, numerics 600-607) --------------- */

void server_watch_notify(server_t *srv, client_t *cl, int online) {
    if (srv->n_watchers == 0) return;
    char cf[NICKLEN];
    irc_casefold(cf, sizeof cf, cl->nick);
    struct watch_entry *e;
    HASH_FIND_STR(srv->watch_idx, cf, e);
    if (!e) return;
    char timebuf[32];
    snprintf(timebuf, sizeof timebuf, "%ld", (long)(online ? cl->signon_time : time(NULL)));
    const char *p[] = {cl->nick, client_ident(cl), cl->host, timebuf};
    for (int i = 0; i < e->n; i++)
        if (e->w[i] != cl) client_reply(e->w[i], online ? N_LOGON : N_LOGOFF, p, 4, online ? "logged online" : "logged offline");
}
