/* GroupServ -- groups of accounts ("!staff") that act as one name: a single ChanServ ACCESS entry (ACCESS #chan ADD !staff o)
 * gives every member that level in that channel, and MemoServ SEND !staff reaches them all. Membership is managed in one
 * place, so adding someone to the team gives them access in every channel that lists the team. The lean part of Atheme's
 * GroupServ: three roles instead of its flag set, no open/JOIN groups, no group AKICKs or vhosts.
 *
 * Roles: founder (one; everything, including DROP and SET FOUNDER), manager (adds/removes members, SET DESC/URL), member.
 * Services admins ([nickserv] admins) act as founder on every group.
 *
 * Groups live in their own file (groupserv.json beside services.toml), the same kind of store as the account database
 * (src/accounts.c: atomic writes, rotating backups, never started empty over a corrupt file). One record per group:
 *   {"name": "!staff", "created_at": ..., "members": {"alice": 3, "bob": 2, "carol": 1}, "desc": "...", "url": "..."}
 * members maps the account (as registered) to its role (GS_ROLE_*), oldest first. Needs NickServ. */
#include "svc.h"

#include "../src/log.h"

#include <ctype.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

#define GS_NAME_MAX 30 /* characters after the '!' */
#define GS_MEMBERS_CEIL 200 /* max_members' ceiling: ChanServ expands a group into at most this many accounts */

typedef struct {
    int enabled;
    char nick[64], user[64], host[256], realname[256];
    char store_file[512];
    int backup_count;
    int max_groups;  /* groups one account may found (services admins: no limit) */
    int max_members; /* accounts in one group */
} gs_cfg_t;
static gs_cfg_t G;
static account_store_t g_gs;
static int g_loaded;      /* groupserv.json loaded: groups exist and match in ChanServ */
static int g_introduced;  /* the bot is on the network this link session */

static int t_int(toml_node_t *t, const char *k, int def, int lo, int hi, const char *what, char *err, size_t errsz) {
    toml_node_t *d = t ? tx_int(t, k) : NULL;
    if (!d) return def;
    if (d->u.int64 < lo || d->u.int64 > hi) { snprintf(err, errsz, "[groupserv] %s must be %d-%d", what, lo, hi); return -1; }
    return (int)d->u.int64;
}

int gs_config(toml_node_t *raw, const char *config_path, char *err, size_t errsz) {
    memset(&G, 0, sizeof G);
    toml_node_t *t = tx_table(raw, "groupserv"), *d;
    G.enabled = !(t && (d = tx_bool(t, "enabled")) && !d->u.boolean);
    snprintf(G.nick, sizeof G.nick, "GroupServ");
    snprintf(G.user, sizeof G.user, "GroupServ");
    snprintf(G.host, sizeof G.host, "services.sekurircd.local");
    svc_toml_str(tx_table(raw, "chanserv"), "host", G.host, sizeof G.host); /* same services host as ChanServ unless set */
    snprintf(G.realname, sizeof G.realname, "Group Service");
    svc_toml_str(t, "nick", G.nick, sizeof G.nick);
    svc_toml_str(t, "user", G.user, sizeof G.user);
    svc_toml_str(t, "host", G.host, sizeof G.host);
    svc_toml_str(t, "realname", G.realname, sizeof G.realname);
    if ((G.backup_count = t_int(t, "backup_count", 5, 0, 50, "backup_count", err, errsz)) < 0) return -1;
    if ((G.max_groups = t_int(t, "max_groups", 5, 1, 100, "max_groups", err, errsz)) < 0) return -1;
    if ((G.max_members = t_int(t, "max_members", 100, 2, GS_MEMBERS_CEIL, "max_members", err, errsz)) < 0) return -1;
    if (!irc_valid_nick(G.nick, 30)) { snprintf(err, errsz, "[groupserv] nick is not a valid nickname"); return -1; }
    char rel[512] = "groupserv.json";
    svc_toml_str(t, "store_file", rel, sizeof rel);
    const char *slash = strrchr(config_path, '/');
    if (rel[0] == '/' || !slash) snprintf(G.store_file, sizeof G.store_file, "%s", rel);
    else snprintf(G.store_file, sizeof G.store_file, "%.*s/%s", (int)(slash - config_path), config_path, rel);
    return 0;
}

void *gs_save(void) {
    gs_cfg_t *o = malloc(sizeof *o);
    if (o) *o = G;
    return o;
}
void gs_restore(void *old) { if (old) G = *(gs_cfg_t *)old; free(old); }
void gs_rehashed(void *old, char *kept, size_t keptsz) {
    gs_cfg_t *o = old;
    if (!o) return;
    /* On/off, the bot's identity and the file: introduced and loaded at start. The limits apply at once. */
    if (o->enabled != G.enabled || strcmp(o->nick, G.nick) || strcmp(o->user, G.user) || strcmp(o->host, G.host) ||
        strcmp(o->realname, G.realname) || strcmp(o->store_file, G.store_file)) {
        G.enabled = o->enabled;
        memcpy(G.nick, o->nick, sizeof G.nick);
        memcpy(G.user, o->user, sizeof G.user);
        memcpy(G.host, o->host, sizeof G.host);
        memcpy(G.realname, o->realname, sizeof G.realname);
        memcpy(G.store_file, o->store_file, sizeof G.store_file);
        size_t l = strlen(kept);
        snprintf(kept + l, keptsz - l, "%s[groupserv] enabled/nick/user/host/realname/store_file", l ? ", " : "");
    }
    g_gs.backup_count = G.backup_count;
    free(o);
}

int gs_start(char *err, size_t errsz) {
    if (!G.enabled) return 0;
    if (!ns_accounts()) { log_warn("groupserv", "[groupserv] is on but NickServ is off -- groups are made of accounts, GroupServ stays off"); return 0; }
    char note[700];
    if (accounts_load(&g_gs, G.store_file, G.backup_count, note, sizeof note) != 0) { snprintf(err, errsz, "%s", note); return -1; }
    if (note[0]) log_warn("groupserv", "%s", note);
    g_loaded = 1;
    log_info("groupserv", "group database %s (%d groups)", G.store_file, accounts_count(&g_gs));
    return 0;
}

void gs_session_start(void) {
    g_introduced = 0;
    if (!g_loaded) return;
    char line[600];
    irc_build(line, sizeof line, NULL, 0, NULL, "NICK", (const char *[]){G.nick, G.user, G.host}, 3, G.realname);
    svc_queue_line(line);
    g_introduced = 1;
}

void gs_tick(void) { if (g_loaded) accounts_flush(&g_gs); }
void gs_shutdown(void) { if (g_loaded) accounts_free(&g_gs); g_loaded = 0; }
int gs_enabled(void) { return g_loaded; }

/* --- the store ------------------------------------------------------------------------------------------------------ */

static cJSON *group(const char *name) { return g_loaded && name && name[0] == '!' ? accounts_record(&g_gs, name) : NULL; }
static const char *g_str(cJSON *rec, const char *k) {
    cJSON *v = cJSON_GetObjectItemCaseSensitive(rec, k);
    return cJSON_IsString(v) ? v->valuestring : "";
}
static cJSON *members(cJSON *rec) { return cJSON_GetObjectItemCaseSensitive(rec, "members"); }

static cJSON *member(cJSON *rec, const char *account) {
    cJSON *m;
    cJSON_ArrayForEach(m, members(rec)) if (m->string && strcasecmp(m->string, account) == 0) return m;
    return NULL;
}
static int role_of(cJSON *rec, const char *account) {
    cJSON *m = account && account[0] ? member(rec, account) : NULL;
    return cJSON_IsNumber(m) ? m->valueint : 0;
}

int gs_exists(const char *name) { return group(name) != NULL; }
const char *gs_display_name(const char *name) { cJSON *g = group(name); return g ? g_str(g, "name") : NULL; }
int gs_role(const char *name, const char *account) { cJSON *g = group(name); return g ? role_of(g, account) : 0; }

int gs_members(const char *name, char (*out)[64], int max) {
    cJSON *g = group(name), *m;
    int n = 0;
    if (g) cJSON_ArrayForEach(m, members(g)) if (n < max && m->string) snprintf(out[n++], 64, "%s", m->string);
    return n;
}

static cJSON *founder(cJSON *rec) {
    cJSON *m;
    cJSON_ArrayForEach(m, members(rec)) if (cJSON_IsNumber(m) && m->valueint == GS_ROLE_FOUNDER) return m;
    return NULL;
}

static void set_role(cJSON *rec, const char *account, int role) {
    cJSON *ms = members(rec);
    if (!cJSON_IsObject(ms)) { cJSON_DeleteItemFromObjectCaseSensitive(rec, "members"); ms = cJSON_AddObjectToObject(rec, "members"); }
    cJSON *m = member(rec, account);
    if (m) cJSON_SetNumberValue(m, role);
    else cJSON_AddNumberToObject(ms, account, role);
}

static void drop_group(const char *name) {
    char keep[64];
    snprintf(keep, sizeof keep, "%s", name);
    cs_group_dropped(keep);
    hs_group_dropped(keep);
    bs_group_dropped(keep);
    accounts_drop(&g_gs, keep);
}

void gs_account_renamed(const char *was, const char *now) {
    cJSON *rec;
    if (g_loaded) cJSON_ArrayForEach(rec, g_gs.data) {
        cJSON *m = member(rec, was);
        if (!m) continue;
        cJSON *n = cJSON_CreateNumber(m->valueint); /* in the same place: the oldest member may inherit the group */
        n->string = strdup(now);
        cJSON_ReplaceItemViaPointer(members(rec), m, n);
        accounts_changed(&g_gs, rec);
    }
}

void gs_account_dropped(const char *account) {
    if (!g_loaded) return;
    char dead[64][64];
    int nd = 0;
    cJSON *rec;
    cJSON_ArrayForEach(rec, g_gs.data) {
        cJSON *m = member(rec, account);
        if (!m) continue;
        int was_founder = cJSON_IsNumber(m) && m->valueint == GS_ROLE_FOUNDER;
        cJSON_Delete(cJSON_DetachItemViaPointer(members(rec), m));
        if (was_founder) { /* the oldest manager takes over, else the oldest member, else the group goes */
            cJSON *heir = NULL, *x;
            cJSON_ArrayForEach(x, members(rec)) if (cJSON_IsNumber(x) && x->valueint == GS_ROLE_MANAGER) { heir = x; break; }
            if (!heir) heir = members(rec) ? members(rec)->child : NULL;
            if (heir) {
                cJSON_SetNumberValue(heir, GS_ROLE_FOUNDER);
                log_info("groupserv", "%s: founder account %s is gone -- %s is the founder now", g_str(rec, "name"), account, heir->string);
            } else if (nd < 64) snprintf(dead[nd++], sizeof dead[0], "%s", g_str(rec, "name"));
        }
        accounts_changed(&g_gs, rec);
    }
    for (int i = 0; i < nd; i++) {
        log_info("groupserv", "%s: its last member %s is gone -- group dropped", dead[i], account);
        drop_group(dead[i]);
    }
}

/* --- helpers ------------------------------------------------------------------------------------------------------ */

static void say(const char *to, const char *text) {
    char prefix[400], line[IRC_LINE_SZ];
    irc_prefix_for(prefix, sizeof prefix, G.nick, G.user, G.host);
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

struct tell_ctx { const char *text; };
static void tell_one(const char *nick, void *ctx) { say(nick, ((struct tell_ctx *)ctx)->text); }
/* A notice to every connection logged in to `account`. */
static void tell(const char *account, const char *text) { ns_each_login(account, tell_one, &(struct tell_ctx){text}); }

static const char *role_name(int r) { return r == GS_ROLE_FOUNDER ? "founder" : r == GS_ROLE_MANAGER ? "manager" : "member"; }

static int valid_name(const char *n) {
    size_t len = strlen(n);
    if (n[0] != '!' || len < 3 || len > GS_NAME_MAX + 1) return 0;
    for (const char *p = n + 1; *p; p++) if (!isalnum((unsigned char)*p) && !strchr("-_.", *p)) return 0;
    return 1;
}

/* The group named in a command, or NULL after telling `to` why not. */
static cJSON *need_group(const char *to, const char *name, const char *cmd) {
    if (!name) { sayf(to, "Syntax: %s !group ... -- HELP %s shows the details", cmd, cmd); return NULL; }
    cJSON *g = name[0] == '!' ? group(name) : NULL;
    if (!g) sayf(to, "%s is not a registered group -- group names start with ! (LIST shows them)", name);
    return g;
}

/* The caller's role: services admins count as founder everywhere. */
static int my_role(cJSON *g, const char *me) { return ns_is_admin_account(me) ? GS_ROLE_FOUNDER : role_of(g, me); }

static int count_members(cJSON *g) { return cJSON_GetArraySize(members(g)); }

/* --- commands ------------------------------------------------------------------------------------------------------ */

static void cmd_register(const char *to, const char *me, const char *name, const char *desc) {
    if (!name) { say(to, "Syntax: REGISTER !name [description] -- e.g. /msg GroupServ REGISTER !staff Network staff"); return; }
    if (!valid_name(name)) { sayf(to, "A group name is ! and then 2-%d letters, digits, - _ or . (e.g. !staff, !web-team)", GS_NAME_MAX); return; }
    if (group(name)) { sayf(to, "%s is already registered -- INFO %s shows who founded it", name, name); return; }
    int mine = 0;
    cJSON *rec;
    cJSON_ArrayForEach(rec, g_gs.data) mine += role_of(rec, me) == GS_ROLE_FOUNDER;
    if (mine >= G.max_groups && !ns_is_admin_account(me)) { sayf(to, "You already founded %d groups, the most allowed here", mine); return; }
    rec = accounts_create(&g_gs, name);
    set_role(rec, me, GS_ROLE_FOUNDER);
    if (desc && desc[0]) cJSON_AddStringToObject(rec, "desc", desc);
    accounts_changed(&g_gs, rec);
    sayf(to, "Group %s registered -- you are its founder. Next: /msg %s ADD %s <account> to add members, then "
             "/msg ChanServ ACCESS #channel ADD %s o to give them all ops there", name, G.nick, name, name);
    log_info("groupserv", "%s registered %s", me, name);
}

static void cmd_drop(const char *to, const char *me, const char *name) {
    cJSON *g = need_group(to, name, "DROP");
    if (!g) return;
    if (my_role(g, me) < GS_ROLE_FOUNDER) { say(to, "Only the group's founder can DROP it"); return; }
    char keep[64];
    snprintf(keep, sizeof keep, "%s", g_str(g, "name"));
    drop_group(keep);
    sayf(to, "Group %s dropped -- it is gone from every channel access list", keep);
    log_info("groupserv", "%s dropped %s", me, keep);
}

static void cmd_add(const char *to, const char *me, const char *name, const char *who, const char *rolearg) {
    cJSON *g = need_group(to, name, "ADD");
    if (!g) return;
    if (!who) { sayf(to, "Syntax: ADD %s <nick|account> [member|manager]", g_str(g, "name")); return; }
    int mine = my_role(g, me), want = GS_ROLE_MEMBER;
    if (rolearg && strcasecmp(rolearg, "manager") == 0) want = GS_ROLE_MANAGER;
    else if (rolearg && strcasecmp(rolearg, "member") != 0) { say(to, "The role is member or manager (the founder changes with SET FOUNDER)"); return; }
    if (mine < GS_ROLE_MANAGER) { say(to, "Only the founder and the group's managers can add members"); return; }
    if (want == GS_ROLE_MANAGER && mine < GS_ROLE_FOUNDER) { say(to, "Only the founder can make managers"); return; }
    const char *own = accounts_owner_of_nick(ns_accounts(), who);
    if (!own) { sayf(to, "%s is not a registered nick or account -- only accounts can join groups", who); return; }
    char account[64];
    snprintf(account, sizeof account, "%s", own);
    int cur = role_of(g, account);
    if (cur == GS_ROLE_FOUNDER) { sayf(to, "%s is the founder of %s", account, g_str(g, "name")); return; }
    if (cur == want) { sayf(to, "%s is already a %s of %s", account, role_name(want), g_str(g, "name")); return; }
    if (cur == GS_ROLE_MANAGER && mine < GS_ROLE_FOUNDER) { say(to, "Only the founder can change a manager's role"); return; }
    if (!cur && strcasecmp(account, me) != 0 && ns_refuses(account, NS_NEVERGROUP)) {
        sayf(to, "%s doesn't want to be added to groups (NickServ SET NEVERGROUP), so only they can change that", account);
        return;
    }
    if (!cur && count_members(g) >= G.max_members) { sayf(to, "%s is full (%d members)", g_str(g, "name"), G.max_members); return; }
    set_role(g, account, want);
    accounts_changed(&g_gs, g);
    cs_group_changed(g_str(g, "name"));
    sayf(to, "%s is now a %s of %s", account, role_name(want), g_str(g, "name"));
    char m[300];
    snprintf(m, sizeof m, "%s made you a %s of %s -- /msg %s INFO %s", me, role_name(want), g_str(g, "name"), G.nick, g_str(g, "name"));
    if (strcasecmp(account, me)) tell(account, m);
    log_info("groupserv", "%s: %s made %s a %s", g_str(g, "name"), me, account, role_name(want));
}

static void cmd_del(const char *to, const char *me, const char *name, const char *who) {
    cJSON *g = need_group(to, name, who ? "DEL" : "LEAVE");
    if (!g) return;
    char gname[64];
    snprintf(gname, sizeof gname, "%s", g_str(g, "name"));
    const char *own = who ? accounts_owner_of_nick(ns_accounts(), who) : me;
    cJSON *m = own ? member(g, own) : NULL;
    if (!m) { sayf(to, "%s is not a member of %s", who ? who : me, gname); return; }
    char account[64];
    snprintf(account, sizeof account, "%s", m->string);
    int self = strcasecmp(account, me) == 0, mine = my_role(g, me), theirs = m->valueint;
    if (theirs == GS_ROLE_FOUNDER) { say(to, "The founder can't be removed -- SET FOUNDER hands the group over first, or DROP it"); return; }
    if (!self && !(mine == GS_ROLE_FOUNDER || (mine == GS_ROLE_MANAGER && theirs == GS_ROLE_MEMBER))) {
        say(to, "Managers remove members, the founder removes anyone; you can always remove yourself (LEAVE)");
        return;
    }
    cJSON_Delete(cJSON_DetachItemViaPointer(members(g), m));
    accounts_changed(&g_gs, g);
    cs_group_changed(gname);
    if (self) sayf(to, "You left %s", gname);
    else {
        sayf(to, "%s removed from %s", account, gname);
        char t[200];
        snprintf(t, sizeof t, "%s removed you from %s", me, gname);
        tell(account, t);
    }
    log_info("groupserv", "%s: %s removed %s", gname, me, account);
}

static void cmd_set(const char *to, const char *me, const char *name, const char *opt, const char *val) {
    cJSON *g = need_group(to, name, "SET");
    if (!g) return;
    const char *gname = g_str(g, "name");
    int mine = my_role(g, me);
    if (!opt || (strcasecmp(opt, "DESC") && strcasecmp(opt, "URL") && strcasecmp(opt, "FOUNDER"))) {
        sayf(to, "Syntax: SET %s DESC|URL <text>, or SET %s FOUNDER <account>", gname, gname);
        return;
    }
    if (!strcasecmp(opt, "FOUNDER")) {
        if (mine < GS_ROLE_FOUNDER) { say(to, "Only the founder can hand the group over"); return; }
        if (!val || !val[0]) { sayf(to, "Syntax: SET %s FOUNDER <account>", gname); return; }
        const char *own = accounts_owner_of_nick(ns_accounts(), val);
        if (!own || !role_of(g, own)) { sayf(to, "The new founder must already be a member of %s (ADD them first)", gname); return; }
        char account[64];
        snprintf(account, sizeof account, "%s", own);
        cJSON *old = founder(g);
        if (old) cJSON_SetNumberValue(old, GS_ROLE_MANAGER);
        set_role(g, account, GS_ROLE_FOUNDER);
        accounts_changed(&g_gs, g);
        sayf(to, "%s is the founder of %s now%s", account, gname, old ? " (the old founder stays on as a manager)" : "");
        log_info("groupserv", "%s: %s handed it to %s", gname, me, account);
        return;
    }
    if (mine < GS_ROLE_MANAGER) { say(to, "Only the founder and the group's managers can change it"); return; }
    const char *key = strcasecmp(opt, "DESC") == 0 ? "desc" : "url";
    cJSON_DeleteItemFromObjectCaseSensitive(g, key);
    if (val && val[0] && strcmp(val, "-")) cJSON_AddStringToObject(g, key, val);
    accounts_changed(&g_gs, g);
    sayf(to, val && val[0] && strcmp(val, "-") ? "%s of %s set" : "%s of %s cleared", strcasecmp(opt, "DESC") ? "URL" : "Description", gname);
}

static void cmd_info(const char *to, const char *me, const char *name) {
    cJSON *g = need_group(to, name, "INFO");
    if (!g) return;
    time_t at = (time_t)cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(g, "created_at"));
    char when[48];
    strftime(when, sizeof when, "%Y-%m-%d %H:%M UTC", gmtime(&at));
    cJSON *f = founder(g);
    sayf(to, "Group %s, registered %s, founder %s, %d member%s", g_str(g, "name"), when, f ? f->string : "(none)", count_members(g),
         count_members(g) == 1 ? "" : "s");
    if (g_str(g, "desc")[0]) sayf(to, "  Description: %s", g_str(g, "desc"));
    if (g_str(g, "url")[0]) sayf(to, "  URL: %s", g_str(g, "url"));
    if (!me || !my_role(g, me)) { say(to, "  (members see the member list, and with LISTCHANS where it has access)"); return; }
    cJSON *m;
    char line[450] = "";
    cJSON_ArrayForEach(m, members(g)) {
        char one[100];
        snprintf(one, sizeof one, "%s%s (%s)", line[0] ? ", " : "", m->string, role_name(m->valueint));
        if (strlen(line) + strlen(one) >= 400) { sayf(to, "  Members: %s", line); line[0] = '\0'; snprintf(one, sizeof one, "%s (%s)", m->string, role_name(m->valueint)); }
        strncat(line, one, sizeof line - strlen(line) - 1);
    }
    if (line[0]) sayf(to, "  Members: %s", line);
}

static void cmd_list(const char *to, const char *pat) {
    int shown = 0;
    cJSON *g;
    sayf(to, "Registered groups%s%s:", pat ? " matching " : "", pat ? pat : "");
    cJSON_ArrayForEach(g, g_gs.data) {
        const char *n = g_str(g, "name");
        if (pat && !irc_glob_match(pat, n)) continue;
        if (shown++ >= 50) { say(to, "  (more groups match -- narrow the pattern, e.g. LIST !web*)"); break; }
        sayf(to, "  %-20s %3d member%s  %s", n, count_members(g), count_members(g) == 1 ? " " : "s", g_str(g, "desc"));
    }
    if (!shown) say(to, "  (none)");
}

static void cmd_mygroups(const char *to, const char *me) {
    int n = 0;
    cJSON *g;
    cJSON_ArrayForEach(g, g_gs.data) {
        int r = role_of(g, me);
        if (r) { sayf(to, "  %-20s %s", g_str(g, "name"), role_name(r)); n++; }
    }
    if (n) sayf(to, "%d group%s -- INFO !group shows its members", n, n == 1 ? "" : "s");
    else sayf(to, "You are in no group -- REGISTER !name starts one, or ask a group's founder to ADD you");
}

struct chans_ctx { const char *to; int n; };
static void chans_one(const char *chan, const char *level, void *vctx) {
    struct chans_ctx *c = vctx;
    sayf(c->to, "  %-24s %s", chan, level);
    c->n++;
}
static void cmd_listchans(const char *to, const char *me, const char *name) {
    cJSON *g = need_group(to, name, "LISTCHANS");
    if (!g) return;
    if (!my_role(g, me)) { sayf(to, "Only members of %s see where it has access", g_str(g, "name")); return; } /* as ChanServ ACCESS LIST */
    struct chans_ctx c = {to, 0};
    cs_group_chans(g_str(g, "name"), chans_one, &c);
    if (c.n) sayf(to, "%s is on the access list of %d channel%s (level shown)", g_str(g, "name"), c.n, c.n == 1 ? "" : "s");
    else sayf(to, "%s is on no channel's access list -- a channel's admin adds it: /msg ChanServ ACCESS #channel ADD %s o",
              g_str(g, "name"), g_str(g, "name"));
}

/* --- HELP --------------------------------------------------------------------------------------------------------- */

static const svc_help_t GS_HELP[] = {
    {"REGISTER", "start a group, with you as its founder",
     "Syntax: REGISTER !name [description]\n"
     "Creates a group of accounts and makes you its founder. The name is ! and then letters, digits, - _ or .\n"
     "Then ADD the people, and give the group access in channels through ChanServ: one ACCESS entry for the\n"
     "group covers every member, now and later. You must be logged in to NickServ.\n"
     "Example: /msg GroupServ REGISTER !staff Network staff\n"
     "Tip: /msg ChanServ ACCESS #help ADD !staff o -- every member of !staff gets ops in #help.", 0},
    {"ADD", "add a member, or make one a manager",
     "Syntax: ADD !group <nick|account> [member|manager]\n"
     "Adds an account to the group (as a member unless you say manager), or changes its role. Managers can\n"
     "add and remove members; only the founder can make managers. The person must be registered with NickServ.\n"
     "The group's channel access applies to them from their next join or login, and at once in channels where\n"
     "they already are.\n"
     "Examples: /msg GroupServ ADD !staff alice\n"
     "          /msg GroupServ ADD !staff bob manager", 0},
    {"DEL|LEAVE", "remove a member (LEAVE: yourself)",
     "Syntax: DEL !group <nick|account>\n"
     "        LEAVE !group\n"
     "Removes someone from the group: managers remove members, the founder removes anyone. Anyone can LEAVE a\n"
     "group they are in, except the founder (SET FOUNDER hands it over first). They lose the group's channel\n"
     "access with it.\n"
     "Examples: /msg GroupServ DEL !staff alice\n"
     "          /msg GroupServ LEAVE !staff", 0},
    {"INFO", "about a group (members see the member list)",
     "Syntax: INFO !group\n"
     "When the group was registered, its founder, description, URL and size; its members (with their roles)\n"
     "are shown to members and services admins.\n"
     "Example: /msg GroupServ INFO !staff", 0},
    {"LIST", "registered groups",
     "Syntax: LIST [pattern]\n"
     "Lists groups matching a * and ? pattern (all without one) with their size and description; at most 50.\n"
     "Examples: /msg GroupServ LIST\n"
     "          /msg GroupServ LIST !web*", 0},
    {"MYGROUPS", "the groups you are in",
     "Syntax: MYGROUPS\n"
     "Every group your account is in, with your role.\n"
     "Example: /msg GroupServ MYGROUPS", 0},
    {"LISTCHANS", "channels where a group has access",
     "Syntax: LISTCHANS !group\n"
     "Every registered channel whose ChanServ access list has the group, with its level there. For the group's\n"
     "members and services admins.\n"
     "Example: /msg GroupServ LISTCHANS !staff", 0},
    {"SET DESC|SET URL|DESC|URL", "description and URL (founder, managers)",
     "Syntax: SET !group DESC <text>\n"
     "        SET !group URL <url>\n"
     "Shown by INFO (the description by LIST too). - clears it.\n"
     "Examples: /msg GroupServ SET !staff DESC People who run this network\n"
     "          /msg GroupServ SET !staff URL https://example.org/staff", 0},
    {"SET FOUNDER|FOUNDER", "hand the group over (founder)",
     "Syntax: SET !group FOUNDER <account>\n"
     "Makes another member the founder; you stay on as a manager. The new founder must already be a member.\n"
     "Example: /msg GroupServ SET !staff FOUNDER bob", 0},
    {"DROP", "delete a group for good (founder)",
     "Syntax: DROP !group\n"
     "Deletes the group and removes it from every channel's access list, so its members lose that access.\n"
     "Cannot be undone.\n"
     "Example: /msg GroupServ DROP !oldteam", 0},
    {"HELP", "this list, or HELP <command>",
     "Syntax: HELP [command]\n"
     "Examples: /msg GroupServ HELP ADD\n"
     "          /msg GroupServ HELP SET", 0},
};

/* --- dispatch ------------------------------------------------------------------------------------------------------- */

int gs_privmsg(const char *target, const char *from_nick, const char *text) {
    if (!g_introduced || strcasecmp(target, G.nick) != 0) return 0;
    if (text[0] == '\001') {
        if (strncasecmp(text + 1, "VERSION", 7) == 0)
            sayf(from_nick, "\001VERSION GroupServ v%s -- SekurIRCd services, https://github.com/gcanosa/SekurIRCd\001", SERVICES_VERSION);
        return 1;
    }
    char buf[420];
    snprintf(buf, sizeof buf, "%s", text);
    char *save = NULL, *cmd = strtok_r(buf, " ", &save);
    char *a = cmd ? strtok_r(NULL, " ", &save) : NULL, *b = cmd ? strtok_r(NULL, " ", &save) : NULL;
    char *c3 = cmd ? strtok_r(NULL, " ", &save) : NULL;
    char me[64] = "";
    const char *acc = ns_account_of(from_nick);
    if (acc) snprintf(me, sizeof me, "%s", acc);
    if (!cmd || strcasecmp(cmd, "HELP") == 0) {
        svc_help(G.nick, "  A group (!name) is a set of accounts that acts as one: put the group on a channel's ChanServ access\n"
                         "  list once, and every member has that access -- add or remove people in one place. MemoServ SEND\n"
                         "  !group reaches every member. Needs you logged in to NickServ.",
                 GS_HELP, sizeof GS_HELP / sizeof *GS_HELP, cmd ? svc_skip_words(text, 1) : "", 0, say, from_nick);
        return 1;
    }
    if (!strcasecmp(cmd, "INFO")) { cmd_info(from_nick, me[0] ? me : NULL, a); return 1; }
    if (!strcasecmp(cmd, "LIST")) { cmd_list(from_nick, a); return 1; }
    int known = !strcasecmp(cmd, "REGISTER") || !strcasecmp(cmd, "DROP") || !strcasecmp(cmd, "ADD") || !strcasecmp(cmd, "DEL") ||
                !strcasecmp(cmd, "LEAVE") || !strcasecmp(cmd, "SET") || !strcasecmp(cmd, "MYGROUPS") || !strcasecmp(cmd, "LISTCHANS");
    if (!known) { sayf(from_nick, "Unknown command %s -- /msg %s HELP lists them", cmd, G.nick); return 1; }
    if (!me[0]) { say(from_nick, "You must be logged in to NickServ for that -- /msg NickServ IDENTIFY <password>"); return 1; }
    if (!strcasecmp(cmd, "REGISTER")) cmd_register(from_nick, me, a, a ? svc_skip_words(text, 2) : NULL);
    else if (!strcasecmp(cmd, "DROP")) cmd_drop(from_nick, me, a);
    else if (!strcasecmp(cmd, "ADD")) cmd_add(from_nick, me, a, b, c3);
    else if (!strcasecmp(cmd, "DEL")) { if (!b) say(from_nick, "Syntax: DEL !group <nick|account> (LEAVE !group removes yourself)"); else cmd_del(from_nick, me, a, b); }
    else if (!strcasecmp(cmd, "LISTCHANS")) cmd_listchans(from_nick, me, a);
    else if (!strcasecmp(cmd, "LEAVE")) cmd_del(from_nick, me, a, NULL);
    else if (!strcasecmp(cmd, "SET")) cmd_set(from_nick, me, a, b, b ? svc_skip_words(text, 3) : NULL);
    else cmd_mygroups(from_nick, me);
    return 1;
}
