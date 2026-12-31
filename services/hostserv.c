/* HostServ -- vhosts people can ask for (REQUEST, approved by staff) or help themselves to (OFFER / TAKE). The command set is
 * the union people know from Atheme (REQUEST, WAITING, ACTIVATE, REJECT, OFFER, UNOFFER, OFFERLIST, TAKE with $account and
 * !group offers, ON, OFF, DROP, LISTVHOST) and Anope (SET, DEL, LIST, offer expiry, request cooldown), on top of the
 * account vhosts NickServ already keeps: everything is per account, an account may hold several and switches freely, and
 * the vhost follows every login on every server. Needs NickServ.
 *
 * Who is staff: [nickserv] admins, and [[opers]] accounts with the `host` privilege.
 *
 * On the account record (accounts.json): "vhosts"/"vhost" (accounts.c), "vhost_request" + "vhost_requested_at" (pending),
 * "vhost_changed_at" (cooldown). Offers have their own file (hostserv.json beside services.toml, the same kind of store):
 *   {"name": "$account.users.example.org", "created_at": ..., "by": "alice", "desc": "...", "group": "!staff", "expires": ...} */
#include "svc.h"

#include "../src/log.h"

#include <ctype.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

#define HS_HOST_MAX 63 /* what clients and other services allow (HOSTLEN); also the offer store's key length */
#define HS_ALERT_EVERY 600 /* seconds between two alerts to staff about one account's requests */
#define HS_SHOWN 50    /* lines one listing prints */

typedef struct {
    int enabled;
    char nick[64], user[64], host[256], realname[256];
    char store_file[512];
    int backup_count;
    int requests;  /* REQUEST allowed (false = offers and staff grants only) */
    long cooldown; /* seconds between a TAKE, or a decision on a REQUEST, and the next one (0 = none) */
} hs_cfg_t;
static hs_cfg_t H;
static account_store_t g_offers;
static int g_loaded;     /* hostserv.json loaded */
static int g_introduced; /* the bot is on the network this link session */

/* --- config and lifecycle ------------------------------------------------------------------------------------------ */

int hs_config(toml_node_t *raw, const char *config_path, char *err, size_t errsz) {
    memset(&H, 0, sizeof H);
    toml_node_t *t = tx_table(raw, "hostserv"), *d;
    H.enabled = !(t && (d = tx_bool(t, "enabled")) && !d->u.boolean);
    H.requests = !(t && (d = tx_bool(t, "requests")) && !d->u.boolean);
    snprintf(H.nick, sizeof H.nick, "HostServ");
    snprintf(H.user, sizeof H.user, "HostServ");
    snprintf(H.host, sizeof H.host, "services.sekurircd.local");
    svc_toml_str(tx_table(raw, "chanserv"), "host", H.host, sizeof H.host); /* same services host as ChanServ unless set */
    snprintf(H.realname, sizeof H.realname, "Virtual Host Service");
    svc_toml_str(t, "nick", H.nick, sizeof H.nick);
    svc_toml_str(t, "user", H.user, sizeof H.user);
    svc_toml_str(t, "host", H.host, sizeof H.host);
    svc_toml_str(t, "realname", H.realname, sizeof H.realname);
    H.backup_count = 5;
    if (t && (d = tx_int(t, "backup_count"))) H.backup_count = d->u.int64 < 0 ? 0 : d->u.int64 > 50 ? 50 : (int)d->u.int64;
    char cool[32] = "1d";
    svc_toml_str(t, "cooldown", cool, sizeof cool);
    H.cooldown = irc_parse_duration(cool);
    if (H.cooldown < 0) { snprintf(err, errsz, "[hostserv] cooldown must be a time like \"1d\", \"12h\" or \"0\""); return -1; }
    if (!irc_valid_nick(H.nick, 30)) { snprintf(err, errsz, "[hostserv] nick is not a valid nickname"); return -1; }
    char rel[512] = "hostserv.json";
    svc_toml_str(t, "store_file", rel, sizeof rel);
    const char *slash = strrchr(config_path, '/');
    if (rel[0] == '/' || !slash) snprintf(H.store_file, sizeof H.store_file, "%s", rel);
    else snprintf(H.store_file, sizeof H.store_file, "%.*s/%s", (int)(slash - config_path), config_path, rel);
    return 0;
}

void *hs_save(void) {
    hs_cfg_t *o = malloc(sizeof *o);
    if (o) *o = H;
    return o;
}
void hs_restore(void *old) { if (old) H = *(hs_cfg_t *)old; free(old); }
void hs_rehashed(void *old, char *kept, size_t keptsz) {
    hs_cfg_t *o = old;
    if (!o) return;
    /* On/off, the bot's identity and the file: introduced and loaded at start. requests and cooldown apply at once. */
    if (o->enabled != H.enabled || strcmp(o->nick, H.nick) || strcmp(o->user, H.user) || strcmp(o->host, H.host) ||
        strcmp(o->realname, H.realname) || strcmp(o->store_file, H.store_file)) {
        H.enabled = o->enabled;
        memcpy(H.nick, o->nick, sizeof H.nick);
        memcpy(H.user, o->user, sizeof H.user);
        memcpy(H.host, o->host, sizeof H.host);
        memcpy(H.realname, o->realname, sizeof H.realname);
        memcpy(H.store_file, o->store_file, sizeof H.store_file);
        size_t l = strlen(kept);
        snprintf(kept + l, keptsz - l, "%s[hostserv] enabled/nick/user/host/realname/store_file", l ? ", " : "");
    }
    g_offers.backup_count = H.backup_count;
    free(o);
}

int hs_start(char *err, size_t errsz) {
    if (!H.enabled) return 0;
    if (!ns_accounts()) { log_warn("hostserv", "[hostserv] is on but NickServ is off -- vhosts belong to accounts, HostServ stays off"); return 0; }
    char note[700];
    if (accounts_load(&g_offers, H.store_file, H.backup_count, note, sizeof note) != 0) { snprintf(err, errsz, "%s", note); return -1; }
    if (note[0]) log_warn("hostserv", "%s", note);
    g_loaded = 1;
    log_info("hostserv", "offer database %s (%d offers)", H.store_file, accounts_count(&g_offers));
    return 0;
}

int hs_enabled(void) { return g_loaded; }

void hs_session_start(void) {
    g_introduced = 0;
    if (!g_loaded) return;
    char line[600];
    irc_build(line, sizeof line, NULL, 0, NULL, "NICK", (const char *[]){H.nick, H.user, H.host}, 3, H.realname);
    svc_queue_line(line);
    g_introduced = 1;
}

void hs_shutdown(void) { if (g_loaded) accounts_free(&g_offers); g_loaded = 0; }

/* --- helpers ------------------------------------------------------------------------------------------------------- */

static void say(const char *to, const char *text) {
    char prefix[400], line[IRC_LINE_SZ];
    irc_prefix_for(prefix, sizeof prefix, H.nick, H.user, H.host);
    irc_build(line, sizeof line, NULL, 0, prefix, "NOTICE", (const char *[]){to}, 1, text);
    svc_queue_line(line);
}

static void sayf(const char *to, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void sayf(const char *to, const char *fmt, ...) {
    char m[600];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(m, sizeof m, fmt, ap);
    va_end(ap);
    say(to, m);
}

static account_store_t *acc(void) { return ns_accounts(); }

static const char *j_str(cJSON *rec, const char *k) {
    cJSON *v = cJSON_GetObjectItemCaseSensitive(rec, k);
    return cJSON_IsString(v) ? v->valuestring : "";
}
static long j_num(cJSON *rec, const char *k) {
    cJSON *v = cJSON_GetObjectItemCaseSensitive(rec, k);
    return cJSON_IsNumber(v) ? (long)v->valuedouble : 0;
}
static void j_set_num(cJSON *rec, const char *k, long v) {
    cJSON_DeleteItemFromObjectCaseSensitive(rec, k);
    cJSON_AddNumberToObject(rec, k, (double)v);
}

struct tell_ctx { const char *text; int heard; };
static void tell_one(const char *nick, void *vctx) {
    struct tell_ctx *c = vctx;
    say(nick, c->text);
    c->heard++;
}
/* A notice to every login of `account`; a memo when nobody is logged in to it. */
static void tell(const char *account, const char *text) {
    struct tell_ctx c = {text, 0};
    ns_each_login(account, tell_one, &c);
    if (!c.heard) ms_system_memo(H.nick, account, text);
}

static void clear_request(cJSON *rec) {
    cJSON_DeleteItemFromObjectCaseSensitive(rec, "vhost_request");
    cJSON_DeleteItemFromObjectCaseSensitive(rec, "vhost_requested_at");
    cJSON_DeleteItemFromObjectCaseSensitive(rec, "vhost_request_seen");
}

/* Staff were shown the request as it stands. A changed one alerts nobody (that could be repeated to flood them), so ACTIVATE
 * checks this: what it approves is what staff last saw, not what the user swapped in since. */
static void mark_seen(cJSON *rec) {
    const char *host = j_str(rec, "vhost_request");
    if (strcmp(j_str(rec, "vhost_request_seen"), host) == 0) return;
    cJSON *seen = cJSON_CreateString(host);
    cJSON_DeleteItemFromObjectCaseSensitive(rec, "vhost_request_seen");
    cJSON_AddItemToObject(rec, "vhost_request_seen", seen);
    accounts_changed(acc(), rec);
}

/* Seconds the account still has to wait before its next REQUEST or TAKE. */
static long wait_left(cJSON *rec) {
    long left = j_num(rec, "vhost_changed_at") + H.cooldown - (long)time(NULL);
    return H.cooldown && left > 0 ? left : 0;
}
static void say_wait(const char *to, long s) {
    if (s >= 3600) sayf(to, "Please wait %ld more hour(s) before changing vhosts again", (s + 3599) / 3600);
    else sayf(to, "Please wait %ld more minute(s) before changing vhosts again", (s + 59) / 60);
}

static void stamp(const char *account) {
    cJSON *rec = accounts_record(acc(), account);
    if (!rec) return;
    j_set_num(rec, "vhost_changed_at", (long)time(NULL));
    accounts_changed(acc(), rec);
}

/* Why `host` can't be asked for, or NULL if it can. */
static const char *bad_host(const char *host) {
    const char *slash = strrchr(host, '/');
    if (strlen(host) > HS_HOST_MAX) return "it is longer than 63 characters";
    if (!irc_valid_vhost(host)) return "letters, digits, . - : and / only";
    if (slash && isdigit((unsigned char)slash[1])) return "it looks like a CIDR mask";
    if (!strchr(host, '.') && !strchr(host, '/')) return "it needs a dot, so nobody takes it for a nick";
    return NULL;
}

/* Another account that already has `host`, or NULL. ponytail: walks every account; a reverse index if it ever shows. */
static const char *holder_of(const char *host, const char *not_account) {
    cJSON *rec, *h;
    cJSON_ArrayForEach(rec, acc()->data) {
        if (strcasecmp(j_str(rec, "name"), not_account) == 0) continue;
        cJSON_ArrayForEach(h, cJSON_GetObjectItemCaseSensitive(rec, "vhosts"))
            if (cJSON_IsString(h) && strcasecmp(h->valuestring, host) == 0) return j_str(rec, "name");
    }
    return NULL;
}

static int pending_count(void) {
    int n = 0;
    cJSON *rec;
    cJSON_ArrayForEach(rec, acc()->data) n += j_str(rec, "vhost_request")[0] != '\0';
    return n;
}

void hs_login(const char *nick, const char *account) {
    if (!g_introduced || !ns_is_vhost_staff(account)) return;
    int n = pending_count();
    if (n) sayf(nick, "%d vhost request%s waiting -- /msg %s WAITING", n, n == 1 ? " is" : "s are", H.nick);
}

/* --- offers -------------------------------------------------------------------------------------------------------- */

void hs_group_dropped(const char *group) {
    if (!g_loaded) return;
    for (cJSON *o = g_offers.data->child, *next; o; o = next) {
        next = o->next;
        if (strcasecmp(j_str(o, "group"), group) == 0) {
            char name[HS_HOST_MAX + 1];
            snprintf(name, sizeof name, "%s", j_str(o, "name"));
            accounts_drop(&g_offers, name);
        }
    }
}

void hs_tick(void) {
    if (!g_loaded) return;
    long now = (long)time(NULL);
    for (cJSON *o = g_offers.data->child, *next; o; o = next) {
        next = o->next;
        long at = j_num(o, "expires");
        if (at && at <= now) {
            char name[HS_HOST_MAX + 1];
            snprintf(name, sizeof name, "%s", j_str(o, "name"));
            log_info("hostserv", "offer %s expired", name);
            accounts_drop(&g_offers, name);
        }
    }
    accounts_flush(&g_offers);
}

/* May `me` see and take this offer? A !group offer is for the group's members (and staff, who manage them). */
static int offer_open(cJSON *o, const char *me) {
    const char *g = j_str(o, "group");
    return !g[0] || (me[0] && (ns_is_vhost_staff(me) || (gs_enabled() && gs_role(g, me) > 0)));
}

/* The offer `what` (its number in `me`'s OFFERLIST, the pattern, or the host it makes for them), or NULL. */
static cJSON *find_offer(const char *me, const char *what) {
    char *end;
    long want = strtol(what, &end, 10);
    int n = 0;
    cJSON *o;
    cJSON_ArrayForEach(o, g_offers.data) {
        if (!offer_open(o, me)) continue;
        n++;
        if (!*end && want == n) return o;
        char mine[300] = "";
        if (me[0]) ns_vhost_expand(j_str(o, "name"), me, mine, sizeof mine);
        if (strcasecmp(j_str(o, "name"), what) == 0 || strcasecmp(mine, what) == 0) return o;
    }
    return NULL;
}

static void cmd_offerlist(const char *to, const char *me) {
    int n = 0;
    cJSON *o;
    cJSON_ArrayForEach(o, g_offers.data) {
        if (!offer_open(o, me)) continue;
        if (++n > HS_SHOWN) { say(to, "  (more offers not shown)"); break; }
        char mine[300] = "", extra[300] = "";
        const char *name = j_str(o, "name"), *g = j_str(o, "group"), *desc = j_str(o, "desc");
        if (me[0]) ns_vhost_expand(name, me, mine, sizeof mine);
        if (mine[0] && strcmp(mine, name)) snprintf(extra + strlen(extra), sizeof extra - strlen(extra), " -> %s", mine);
        if (g[0]) snprintf(extra + strlen(extra), sizeof extra - strlen(extra), " (%s only)", g);
        long at = j_num(o, "expires");
        if (at) snprintf(extra + strlen(extra), sizeof extra - strlen(extra), " (%ld day(s) left)", (at - (long)time(NULL) + 86399) / 86400);
        if (desc[0]) snprintf(extra + strlen(extra), sizeof extra - strlen(extra), " -- %s", desc);
        sayf(to, "  %d. %s%s", n, name, extra);
    }
    if (n) sayf(to, "/msg %s TAKE <number> wears one", H.nick);
    else say(to, "Nothing is on offer right now");
}

/* OFFER [+<time>] [!group] <vhost> [description] */
static void cmd_offer(const char *to, const char *me, const char *args) {
    char buf[420];
    snprintf(buf, sizeof buf, "%s", args);
    char *save = NULL, *w = strtok_r(buf, " ", &save);
    long expires = 0;
    const char *group = NULL;
    if (w && w[0] == '+') {
        long d = irc_parse_duration(w + 1);
        if (d <= 0) { say(to, "The expiry is +<time>, e.g. +30d"); return; }
        expires = (long)time(NULL) + d;
        w = strtok_r(NULL, " ", &save);
    }
    if (w && w[0] == '!') {
        group = gs_enabled() ? gs_display_name(w) : NULL;
        if (!group) { sayf(to, "%s is not a registered group", w); return; }
        w = strtok_r(NULL, " ", &save);
    }
    if (!w) { say(to, "Syntax: OFFER [+30d] [!group] <vhost> [description] -- $account in it becomes the taker's account"); return; }
    char sample[300];
    ns_vhost_expand(w, "a", sample, sizeof sample);
    if (strlen(w) > HS_HOST_MAX || bad_host(sample)) {
        sayf(to, "%s can't be a vhost: %s", w, strlen(w) > HS_HOST_MAX ? "it is longer than 63 characters" : bad_host(sample));
        return;
    }
    if (accounts_record(&g_offers, w)) { sayf(to, "%s is already offered", w); return; }
    cJSON *o = accounts_create(&g_offers, w);
    cJSON_AddStringToObject(o, "by", me);
    if (group) cJSON_AddStringToObject(o, "group", group);
    if (expires) j_set_num(o, "expires", expires);
    while (save && *save == ' ') save++;
    if (save && *save) cJSON_AddStringToObject(o, "desc", save);
    accounts_changed(&g_offers, o);
    sayf(to, "%s is now on offer%s%s", w, group ? " to " : "", group ? group : "");
    log_info("hostserv", "%s offered %s%s%s", me, w, group ? " to " : "", group ? group : "");
}

static void cmd_unoffer(const char *to, const char *me, const char *what) {
    cJSON *o = what ? find_offer(me, what) : NULL;
    if (!o) { say(to, "No such offer -- OFFERLIST numbers them"); return; }
    char name[HS_HOST_MAX + 1];
    snprintf(name, sizeof name, "%s", j_str(o, "name"));
    accounts_drop(&g_offers, name);
    sayf(to, "%s is no longer offered (who already took it keeps it; DEL takes it away)", name);
    log_info("hostserv", "%s unoffered %s", me, name);
}

/* --- users ---------------------------------------------------------------------------------------------------------- */

static void cmd_take(const char *to, const char *me, const char *what) {
    cJSON *o = NULL;
    if (what) o = find_offer(me, what);
    else { /* only one on offer: that one */
        cJSON *x;
        int n = 0;
        cJSON_ArrayForEach(x, g_offers.data) if (offer_open(x, me)) { o = x; n++; }
        if (n != 1) { say(to, "Syntax: TAKE <number|vhost> -- OFFERLIST shows what is on offer"); return; }
    }
    if (!o) { say(to, "That isn't on offer -- OFFERLIST shows what is"); return; }
    cJSON *rec = accounts_record(acc(), me);
    long left = wait_left(rec);
    if (left && !ns_is_vhost_staff(me)) { say_wait(to, left); return; }
    char host[300];
    ns_vhost_expand(j_str(o, "name"), me, host, sizeof host);
    if (bad_host(host)) { sayf(to, "%s can't be a vhost: %s", host, bad_host(host)); return; }
    const char *pat = j_str(o, "name");
    if ((strstr(pat, "$account") || strstr(pat, "{account}")) && !ns_vhost_has(me, host) && holder_of(host, me)) {
        sayf(to, "%s already belongs to someone else", host); /* a_b and a-b expand to the same host */
        return;
    }
    int had = ns_vhost_wear(me, host) != NULL;
    if (!had && (accounts_vhost_add(acc(), me, host) != 0 || !ns_vhost_wear(me, host))) {
        sayf(to, "Your account has the most vhosts it can (%d) -- DROP one first", ACCOUNT_MAX_VHOSTS);
        return;
    }
    stamp(me);
    sayf(to, "Your vhost is now %s (it is applied at every login; OFF stops that)", host);
    log_info("hostserv", "%s took %s", me, host);
}

static void cmd_request(const char *to, const char *me, const char *host) {
    if (!H.requests) { say(to, "Vhost requests are off on this network -- OFFERLIST shows what you can TAKE"); return; }
    if (!host) { say(to, "Syntax: REQUEST <vhost> -- e.g. REQUEST coffee.addict.example"); return; }
    const char *why = bad_host(host);
    if (!why && (!isalnum((unsigned char)host[0]) || !isalnum((unsigned char)host[strlen(host) - 1]) || strstr(host, "..")))
        why = "it must start and end with a letter or digit, without two dots in a row";
    if (why) { sayf(to, "%s can't be a vhost: %s", host, why); return; }
    cJSON *rec = accounts_record(acc(), me);
    if (ns_vhost_has(me, host)) { sayf(to, "You already have %s -- ON %s wears it", host, host); return; }
    if (holder_of(host, me)) { sayf(to, "%s already belongs to someone else", host); return; }
    long left = wait_left(rec);
    if (left && !ns_is_vhost_staff(me)) { say_wait(to, left); return; }
    /* a changed request is one WAITING entry still, and CANCEL keeps the time: neither can be repeated to flood staff */
    int alert = !j_str(rec, "vhost_request")[0] && time(NULL) - j_num(rec, "vhost_requested_at") >= HS_ALERT_EVERY;
    cJSON_DeleteItemFromObjectCaseSensitive(rec, "vhost_request");
    cJSON_AddStringToObject(rec, "vhost_request", host);
    j_set_num(rec, "vhost_requested_at", (long)time(NULL));
    accounts_changed(acc(), rec);
    sayf(to, "%s requested -- you'll hear from staff (CANCEL withdraws it)", host);
    log_info("hostserv", "%s requested %s", me, host);
    if (alert) {
        char m[300];
        snprintf(m, sizeof m, "%s requests vhost %s -- /msg %s ACTIVATE %s, or REJECT %s [reason]", me, host, H.nick, me, me);
        struct tell_ctx c = {m, 0};
        ns_each_vhost_staff(tell_one, &c);
        if (c.heard) mark_seen(rec);
    }
}

static void cmd_list_own(const char *to, const char *me) {
    char list[600];
    ns_vhost_list(me, list, sizeof list);
    sayf(to, "Your vhosts: %s", list[0] ? list : "none -- REQUEST one, or TAKE one from OFFERLIST");
    const char *req = j_str(accounts_record(acc(), me), "vhost_request");
    if (req[0]) sayf(to, "Waiting for approval: %s", req);
}

static void cmd_on(const char *to, const char *me, const char *host) {
    if (!host) {
        cJSON *rec = accounts_record(acc(), me);
        host = accounts_vhost(acc(), me);
        if (!host && ns_vhost_has(me, j_str(rec, "vhost_last"))) host = j_str(rec, "vhost_last");
        if (!host && !accounts_vhost_at(acc(), me, 1)) host = accounts_vhost_at(acc(), me, 0);
        if (!host) { cmd_list_own(to, me); say(to, "ON <vhost> wears one"); return; }
    }
    char h[300];
    snprintf(h, sizeof h, "%s", host); /* wearing it rewrites the record `host` may point into */
    if (!ns_vhost_wear(me, h)) { sayf(to, "Your account has no vhost %s -- LIST shows yours", host); return; }
    sayf(to, "Your vhost is now %s", h);
}

/* --- staff ----------------------------------------------------------------------------------------------------------- */

/* The account `name` (nick or account), copied into out. 0 after telling `to`. */
static int account_named(const char *to, const char *name, char *out, size_t outsz) {
    const char *own = name ? accounts_owner_of_nick(acc(), name) : NULL;
    if (!own) { say(to, "No such account"); return 0; }
    snprintf(out, outsz, "%s", own);
    return 1;
}

static void cmd_waiting(const char *to) {
    int n = 0;
    cJSON *rec;
    cJSON_ArrayForEach(rec, acc()->data) {
        const char *host = j_str(rec, "vhost_request");
        if (!host[0]) continue;
        if (++n > HS_SHOWN) continue;
        time_t at = (time_t)j_num(rec, "vhost_requested_at");
        char when[32];
        strftime(when, sizeof when, "%b %d %H:%M UTC", gmtime(&at));
        sayf(to, "  %s: %s (%s)", j_str(rec, "name"), host, when);
        mark_seen(rec);
    }
    if (n) sayf(to, "%d waiting -- ACTIVATE <account|*> or REJECT <account|*> [reason]", n);
    else say(to, "No vhost requests are waiting");
}

/* ACTIVATE / REJECT one account's pending request. 0 = it had none. */
static int decide(const char *to, const char *me, const char *account, int approve, const char *reason) {
    cJSON *rec = accounts_record(acc(), account);
    if (!j_str(rec, "vhost_request")[0]) return 0;
    char host[300], who[64], m[500];
    snprintf(host, sizeof host, "%s", j_str(rec, "vhost_request"));
    snprintf(who, sizeof who, "%s", j_str(rec, "name"));
    if (approve && strcmp(j_str(rec, "vhost_request_seen"), host)) {
        sayf(to, "%s now asks for %s, which staff weren't shown yet -- ACTIVATE %s again to approve it", who, host, who);
        mark_seen(rec);
        return 1;
    }
    const char *holder = approve ? holder_of(host, who) : NULL; /* given to someone else while this one waited */
    if (holder) {
        sayf(to, "%s: %s already belongs to %s -- REJECT it, or SET it to share", who, host, holder);
        return 1;
    }
    if (approve && !ns_vhost_has(who, host) && accounts_vhost_add(acc(), who, host) != 0) {
        sayf(to, "%s has the most vhosts an account can (%d) -- DEL one first", who, ACCOUNT_MAX_VHOSTS);
        return 1;
    }
    clear_request(rec);
    accounts_changed(acc(), rec);
    stamp(who);
    int silent = reason && strcasecmp(reason, "SILENT") == 0;
    if (approve) {
        ns_vhost_wear(who, host);
        snprintf(m, sizeof m, "Your vhost %s was approved and is now on", host);
    } else snprintf(m, sizeof m, "Your vhost %s was rejected%s%.*s", host, reason ? ": " : "", reason ? irc_cut(reason, 200) : 0, reason ? reason : "");
    if (!silent) tell(who, m);
    sayf(to, "%s: %s %s", who, host, approve ? "approved" : "rejected");
    log_info("hostserv", "%s %s %s for %s%s%s", me, approve ? "approved" : "rejected", host, who, reason ? ": " : "", reason ? reason : "");
    return 1;
}

static void cmd_decide(const char *to, const char *me, const char *who, int approve, const char *reason) {
    if (!who) { say(to, approve ? "Syntax: ACTIVATE <account|*>" : "Syntax: REJECT <account|*> [reason|SILENT]"); return; }
    if (strcmp(who, "*") == 0) {
        int n = 0;
        cJSON *rec;
        cJSON_ArrayForEach(rec, acc()->data) n += decide(to, me, j_str(rec, "name"), approve, reason);
        if (!n) say(to, "No vhost requests are waiting");
        return;
    }
    char account[64];
    if (account_named(to, who, account, sizeof account) && !decide(to, me, account, approve, reason))
        sayf(to, "%s has no vhost request waiting", account);
}

static void cmd_set(const char *to, const char *me, const char *who, const char *host) {
    char account[64], m[400];
    if (!who || !host) { say(to, "Syntax: SET <account> <vhost>"); return; }
    if (!account_named(to, who, account, sizeof account)) return;
    if (strlen(host) > HS_HOST_MAX || !irc_valid_vhost(host)) { sayf(to, "%s is not a valid vhost", host); return; }
    if (!ns_vhost_has(account, host) && accounts_vhost_add(acc(), account, host) != 0) {
        sayf(to, "%s has the most vhosts an account can (%d) -- DEL one first", account, ACCOUNT_MAX_VHOSTS);
        return;
    }
    ns_vhost_wear(account, host);
    snprintf(m, sizeof m, "%s gave you the vhost %s", me, host);
    if (strcasecmp(account, me)) tell(account, m);
    sayf(to, "%s now has %s on", account, host);
    log_info("hostserv", "%s set %s for %s", me, host, account);
}

static void cmd_del(const char *to, const char *me, const char *who, const char *host) {
    char account[64];
    if (!who) { say(to, "Syntax: DEL <account> [vhost] -- without a vhost, all of them"); return; }
    if (!account_named(to, who, account, sizeof account)) return;
    int n = 0;
    if (host) n = ns_vhost_remove(account, host) == 0;
    else
        for (const char *h; (h = accounts_vhost_at(acc(), account, 0)); n++) {
            char one[300];
            snprintf(one, sizeof one, "%s", h);
            if (ns_vhost_remove(account, one) != 0) break;
        }
    if (!n) { sayf(to, "%s has no vhost %s", account, host ? host : "at all"); return; }
    sayf(to, "%s: removed %s", account, host ? host : "every vhost");
    log_info("hostserv", "%s removed %s from %s", me, host ? host : "every vhost", account);
}

static void cmd_listvhost(const char *to, const char *pat) {
    int n = 0;
    cJSON *rec;
    cJSON_ArrayForEach(rec, acc()->data) {
        const char *name = j_str(rec, "name");
        cJSON *h, *all = cJSON_GetObjectItemCaseSensitive(rec, "vhosts");
        cJSON_ArrayForEach(h, all) {
            if (!cJSON_IsString(h) || (pat && !irc_glob_match(pat, h->valuestring) && !irc_glob_match(pat, name))) continue;
            if (++n > HS_SHOWN) continue;
            sayf(to, "  %-16s %s%s", name, h->valuestring, strcasecmp(j_str(rec, "vhost"), h->valuestring) ? "" : " [in use]");
        }
    }
    if (n > HS_SHOWN) sayf(to, "  (%d more -- narrow the pattern)", n - HS_SHOWN);
    else if (!n) say(to, "No vhosts match");
}

/* --- HELP ----------------------------------------------------------------------------------------------------------- */

static const svc_help_t HS_HELP[] = {
    {"REQUEST", "ask staff for a vhost of your own",
     "Syntax: REQUEST <vhost>\n"
     "Asks for a vhost; staff approve or reject it, and you hear either way (by memo if you are away). It needs a\n"
     "dot, at most 63 characters, and can't be one that someone else has. Asking again replaces a waiting request.\n"
     "Example: /msg HostServ REQUEST coffee.addict.example", 0},
    {"CANCEL", "withdraw your waiting request",
     "Syntax: CANCEL\n"
     "Example: /msg HostServ CANCEL", 0},
    {"OFFERLIST", "vhosts you may take right away",
     "Syntax: OFFERLIST\n"
     "The vhosts on offer, numbered, and what each would be for you.\n"
     "Example: /msg HostServ OFFERLIST", 0},
    {"TAKE", "wear an offered vhost, no approval needed",
     "Syntax: TAKE <number|vhost>\n"
     "Gives your account an offered vhost and puts it on. The number is the one OFFERLIST shows you; with only one\n"
     "offer open to you, TAKE alone takes it.\n"
     "Example: /msg HostServ TAKE 1", 0},
    {"ON", "put your vhost on",
     "Syntax: ON [vhost]\n"
     "Wears one of your vhosts (without one: the last you wore), at once and at every login, on every server.\n"
     "Example: /msg HostServ ON coffee.addict.example", 0},
    {"OFF", "show your usual host again",
     "Syntax: OFF\n"
     "Takes your vhost off; you keep it, and ON puts it back.\n"
     "Example: /msg HostServ OFF", 0},
    {"LIST", "your vhosts and waiting request",
     "Syntax: LIST\n"
     "The vhosts your account has, the one in use, and any request still waiting.\n"
     "Example: /msg HostServ LIST", 0},
    {"DROP", "give up one of your vhosts",
     "Syntax: DROP <vhost>\n"
     "Removes it from your account for good.\n"
     "Example: /msg HostServ DROP coffee.addict.example", 0},
    {"HELP", "this list, or HELP <command>",
     "Syntax: HELP [command]\n"
     "Example: /msg HostServ HELP TAKE", 0},
    {"WAITING", "(staff) requests waiting for an answer",
     "Syntax: WAITING\n"
     "Who asked for which vhost, and when. Answer with ACTIVATE or REJECT.\n"
     "Example: /msg HostServ WAITING", 1},
    {"ACTIVATE|APPROVE", "(staff) approve a request",
     "Syntax: ACTIVATE <account|*>\n"
     "Gives the requested vhost and puts it on; APPROVE is the same. * approves every waiting request. One changed\n"
     "since staff last saw it (the alert, or WAITING) is shown first, and approved the second time.\n"
     "Example: /msg HostServ ACTIVATE alice", 1},
    {"REJECT|DENY", "(staff) turn a request down",
     "Syntax: REJECT <account|*> [reason|SILENT]\n"
     "The user is told, with your reason if you give one; SILENT tells nobody. DENY is the same, * rejects all.\n"
     "Example: /msg HostServ REJECT bob pretends to be staff", 1},
    {"OFFER", "(staff) offer a vhost to TAKE",
     "Syntax: OFFER [+30d] [!group] <vhost> [description]\n"
     "$account in the vhost becomes the taker's account ({network} the network). With !group only that GroupServ\n"
     "group's members may take it; +30d makes the offer expire.\n"
     "Examples: /msg HostServ OFFER $account.users.example.org\n"
     "          /msg HostServ OFFER +7d !helpers helper.example.org Thanks for helping", 1},
    {"UNOFFER", "(staff) withdraw an offer",
     "Syntax: UNOFFER <number|vhost>\n"
     "Who already took it keeps it; DEL takes it away.\n"
     "Example: /msg HostServ UNOFFER 2", 1},
    {"SET|VHOST", "(staff) give a user a vhost",
     "Syntax: SET <account> <vhost>\n"
     "Adds the vhost to the account and puts it on. VHOST is the same (VHOST <account> alone removes all).\n"
     "Example: /msg HostServ SET alice vip.example.org", 1},
    {"DEL", "(staff) take vhosts away",
     "Syntax: DEL <account> [vhost]\n"
     "Removes one vhost from the account, or all of them.\n"
     "Example: /msg HostServ DEL alice vip.example.org", 1},
    {"LISTVHOST|LIST", "(staff) who has which vhost",
     "Syntax: LIST <pattern>\n"
     "        LISTVHOST [pattern]\n"
     "Accounts and their vhosts matching a * and ? pattern, by vhost or account; at most 50.\n"
     "Example: /msg HostServ LIST *.example.org", 1},
};

/* --- dispatch ------------------------------------------------------------------------------------------------------- */

static int is_one_of(const char *cmd, const char *list) {
    size_t n = strlen(cmd);
    for (const char *p = list; p; p = strchr(p, ' '), p = p ? p + 1 : NULL)
        if (strncasecmp(p, cmd, n) == 0 && (p[n] == ' ' || !p[n])) return 1;
    return 0;
}

int hs_privmsg(const char *target, const char *from_nick, const char *text) {
    if (!g_introduced || strcasecmp(target, H.nick) != 0) return 0;
    if (text[0] == '\001') {
        if (strncasecmp(text + 1, "VERSION", 7) == 0)
            sayf(from_nick, "\001VERSION HostServ v%s -- SekurIRCd services, https://github.com/gcanosa/SekurIRCd\001", SERVICES_VERSION);
        return 1;
    }
    char buf[420];
    snprintf(buf, sizeof buf, "%s", text);
    char *save = NULL, *cmd = strtok_r(buf, " ", &save);
    char *a = cmd ? strtok_r(NULL, " ", &save) : NULL, *b = cmd ? strtok_r(NULL, " ", &save) : NULL;
    char me[64] = "";
    const char *logged = ns_account_of(from_nick);
    if (logged) snprintf(me, sizeof me, "%s", logged);
    int staff = me[0] && ns_is_vhost_staff(me);
    if (!cmd || strcasecmp(cmd, "HELP") == 0) {
        svc_help(H.nick, "  A vhost is shown instead of your host, on every server. REQUEST your own, or TAKE one from\n"
                         "  OFFERLIST. Needs you logged in to NickServ. Staff are [nickserv] admins and\n"
                         "  [[opers]] with the host privilege.",
                 HS_HELP, sizeof HS_HELP / sizeof *HS_HELP, cmd ? svc_skip_words(text, 1) : "", staff, say, from_nick);
        return 1;
    }
    if (!strcasecmp(cmd, "OFFERLIST")) { cmd_offerlist(from_nick, me); return 1; }
    int staff_cmd = is_one_of(cmd, "WAITING ACTIVATE APPROVE REJECT DENY OFFER UNOFFER SET DEL LISTVHOST VHOST") ||
                    (!strcasecmp(cmd, "LIST") && a);
    if (!staff_cmd && !is_one_of(cmd, "REQUEST CANCEL TAKE ON OFF LIST DROP")) {
        sayf(from_nick, "Unknown command %s -- /msg %s HELP lists them", cmd, H.nick);
        return 1;
    }
    if (!me[0]) { say(from_nick, "You must be logged in to NickServ for that -- /msg NickServ IDENTIFY <password>"); return 1; }
    if (staff_cmd && !staff) { say(from_nick, "Permission denied -- that is for staff ([nickserv] admins, or [[opers]] with host)"); return 1; }

    if (!strcasecmp(cmd, "REQUEST")) cmd_request(from_nick, me, a);
    else if (!strcasecmp(cmd, "CANCEL")) {
        cJSON *rec = accounts_record(acc(), me);
        if (!j_str(rec, "vhost_request")[0]) say(from_nick, "You have no request waiting");
        else { cJSON_DeleteItemFromObjectCaseSensitive(rec, "vhost_request"); accounts_changed(acc(), rec); say(from_nick, "Request withdrawn"); }
    } else if (!strcasecmp(cmd, "TAKE")) cmd_take(from_nick, me, a);
    else if (!strcasecmp(cmd, "ON")) cmd_on(from_nick, me, a);
    else if (!strcasecmp(cmd, "OFF")) {
        if (!accounts_vhost(acc(), me)) say(from_nick, "You have no vhost on");
        else { ns_vhost_wear(me, NULL); say(from_nick, "Vhost off -- ON puts it back"); }
    }
    else if (!strcasecmp(cmd, "DROP")) {
        if (!a || ns_vhost_remove(me, a) != 0) say(from_nick, "Syntax: DROP <vhost>, one of yours (LIST)");
        else sayf(from_nick, "%s dropped", a);
    } else if (!strcasecmp(cmd, "LIST") && !a) cmd_list_own(from_nick, me);
    else if (is_one_of(cmd, "LIST LISTVHOST")) cmd_listvhost(from_nick, a);
    else if (!strcasecmp(cmd, "WAITING")) cmd_waiting(from_nick);
    else if (is_one_of(cmd, "ACTIVATE APPROVE")) cmd_decide(from_nick, me, a, 1, NULL);
    else if (is_one_of(cmd, "REJECT DENY")) cmd_decide(from_nick, me, a, 0, b ? svc_skip_words(text, 2) : NULL);
    else if (!strcasecmp(cmd, "OFFER")) cmd_offer(from_nick, me, svc_skip_words(text, 1));
    else if (!strcasecmp(cmd, "UNOFFER")) cmd_unoffer(from_nick, me, a);
    else if (!strcasecmp(cmd, "SET") || (!strcasecmp(cmd, "VHOST") && b)) cmd_set(from_nick, me, a, b);
    else cmd_del(from_nick, me, a, b); /* DEL, or VHOST <account> alone (Atheme: deletes) */
    return 1;
}
