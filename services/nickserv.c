/* NickServ -- the account service, hosted by the services daemon next to ChanServ (see chanserv.c for the link, config
 * and main loop). It owns the account database (src/accounts.c's JSON store, the same file the ircd's built-in NickServ
 * used to keep, so an upgrade reads it in place) and is the network's only authority for it: logins happen here (SASL
 * relayed by every server, IDENTIFY, PASS) and reach the user's server as SVSLOGIN.
 *
 * What the hub tells us (src/link.c):
 *   SVCINFO <hub> :<network>  (first, after our SVCWATCH)
 *   SVCUSER <uid> <nick> <user> <realhost> <ip> <account|*> <certfp|*> <server> <new>   (connect / update)
 *   SVCNICK <uid> <newnick>    SVCQUIT <uid>    SVCACCOUNT <uid> <account|*>
 *   SVCSASL <cid> S <mech> <certfp|*> <ip>  |  SVCSASL <cid> C <data>  |  SVCSASL <cid> D A
 *   SVCREGISTER <cid> <ip> <account> <email|*> :<password>
 *   SVCVHOST <uid> ADD|DEL|LIST <account> [host]   (an IRC operator's /VHOST ADD|DEL|LIST, checked on their server)
 * What we send: SVSLOGIN <id> <account|*> [regts [always-on secs]], SVSOPER <uid> <privileges|-> <account> ([[opers]]: IRC operator
 * status for a logged-in account, or "-" to take it back), SVSHOST <uid> <host|-> (the account's chosen vhost, "-" = the usual host),
 * SVSJOIN <id> <#chan,...> (SET AJOIN, after a login), SVSNICK <id> <nick>,
 * KILL <id> :reason, SVCSASL <cid> C|D ...,
 * SVCREGRESULT <cid> SUCCESS|FAIL <code> <account> :text. <id> is a UID or a SASL client id (see link.h). */
#include "svc.h"

#include "../src/accounts.h"
#include "../src/crypto.h"
#include "../src/log.h"
#include "../src/scram.h"
#include "../src/vendor/uthash.h"

#include <ctype.h>
#include <errno.h>
#include <stdarg.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <openssl/crypto.h>
#include <openssl/evp.h>

#define NS_MAX_ADMINS 32
#define NS_MAX_OPERS 32

/* [[opers]]: an account whose logged-in users get IRC operator status (SVSOPER) on whichever server they are on. */
typedef struct {
    char account[64];
    char privs[96];     /* OPER_PRIV names, comma-separated, as the ircd's oper_priv_from_csv reads them */
    char certfp[72];    /* SHA-256 hex of the TLS client certificate that must come with the login ("" with password_only) */
    int password_only;  /* no certificate needed: the account's password is enough */
} ns_oper_t;

typedef struct {
    int enabled;
    char nick[64], user[64], host[256], realname[256];
    char store_file[512];
    int backup_count;
    int max_accounts;
    int max_per_email;     /* accounts one email address may have (0 = no limit) */
    int max_logins;        /* connections logged in to one account at the same time (0 = no limit) */
    char email_command[512];
    char network[128];
    int network_set; /* [nickserv] network given (else the hub's SVCINFO names it) */
    int enforce_nicks, enforce_grace; /* enforce_nicks: for accounts that didn't choose (SET PROTECT) */
    int always_on;         /* SET ALWAYS-ON allowed on this network */
    long always_on_expire; /* seconds a detached always-on nick is kept (0 = never expires) */
    int expire_days;       /* drop an account nobody logged in to for this long (0 = never) */
    int expire_warn_days;  /* email its verified address this long before (0 = no warning; needs email_command) */
    int require_email;     /* REGISTER needs an email, and the account works once it is verified */
    long verify_window;    /* seconds an unverified registration waits for VERIFY before it is dropped */
    int account_cloak;     /* a logged-in user without a chosen vhost shows account_cloak_format instead of the usual host */
    char account_cloak_format[128]; /* {account} and {network}, e.g. "users/{account}" */
    char admins[NS_MAX_ADMINS][64];
    int n_admins;
    ns_oper_t opers[NS_MAX_OPERS];
    int n_opers;
} ns_cfg_t;
static ns_cfg_t C;

static account_store_t g_acc;
static void opers_resync(void); /* [[opers]] below */
static void vhost_resync_all(void); /* every user's SVSHOST again, where it changed */
static void vhost_resync_account(const char *account, int force);
static void vhost_admin(const char *to, const char *sub, const char *name, const char *host); /* VHOST below */

/* --- config ---------------------------------------------------------------------------------------------------- */

static int t_int(toml_node_t *t, const char *k, int def) {
    if (!t) return def;
    toml_node_t *d = tx_int(t, k);
    return d && d->u.int64 >= INT_MIN && d->u.int64 <= INT_MAX ? (int)d->u.int64 : def;
}
static int t_bool(toml_node_t *t, const char *k, int def) {
    if (!t) return def;
    toml_node_t *d = tx_bool(t, k);
    return d ? d->u.boolean : def;
}

/* `rel` resolved against the directory `base` (a file path) lives in. */
static void beside(const char *base, const char *rel, char *out, size_t outsz) {
    if (rel[0] == '/') { snprintf(out, outsz, "%s", rel); return; }
    const char *slash = strrchr(base, '/');
    if (!slash) snprintf(out, outsz, "%s", rel);
    else snprintf(out, outsz, "%.*s/%s", (int)(slash - base), base, rel);
}

static int file_exists(const char *p) { struct stat st; return stat(p, &st) == 0; }

/* A rehash: ns_save() before load_app_config re-runs ns_config, then ns_rehashed() keeps what can't change live and
 * names it in `kept`, or ns_restore() if the new file was refused. */
void *ns_save(void) {
    ns_cfg_t *o = malloc(sizeof *o);
    if (o) *o = C;
    return o;
}
void ns_restore(void *old) { if (old) C = *(ns_cfg_t *)old; free(old); }
void ns_rehashed(void *old, char *kept, size_t keptsz) {
    ns_cfg_t *o = old;
    if (!o) return;
    /* On or off, its nick and host, and its database: the bot is introduced and the accounts are loaded at start. */
#define KEEP(cond, what, restore) do { if (cond) { restore; size_t l_ = strlen(kept); snprintf(kept + l_, keptsz - l_, "%s" what, l_ ? ", " : ""); } } while (0)
    KEEP(o->enabled != C.enabled, "[nickserv] enabled", C.enabled = o->enabled);
    KEEP(strcmp(o->nick, C.nick) || strcmp(o->user, C.user) || strcmp(o->host, C.host) || strcmp(o->realname, C.realname),
         "[nickserv] nick/user/host/realname",
         (memcpy(C.nick, o->nick, sizeof C.nick), memcpy(C.user, o->user, sizeof C.user), memcpy(C.host, o->host, sizeof C.host),
          memcpy(C.realname, o->realname, sizeof C.realname)));
    KEEP(strcmp(o->store_file, C.store_file), "[nickserv] store_file", memcpy(C.store_file, o->store_file, sizeof C.store_file));
#undef KEEP
    if (!C.network_set) memcpy(C.network, o->network, sizeof C.network); /* the one the hub's SVCINFO named */
    g_acc.backup_count = C.backup_count;
    free(o);
    opers_resync(); /* [[opers]] entries added or removed: logged-in users get (or lose) oper status now */
    vhost_resync_all(); /* account_cloak turned on/off or its format changed */
}

int ns_config(toml_node_t *raw, const char *config_path, char *err, size_t errsz) {
    memset(&C, 0, sizeof C);
    toml_node_t *t = tx_table(raw, "nickserv");
    C.enabled = t_bool(t, "enabled", 1);
    snprintf(C.nick, sizeof C.nick, "NickServ");
    snprintf(C.user, sizeof C.user, "NickServ");
    snprintf(C.host, sizeof C.host, "services.sekurircd.local");
    toml_node_t *cs = tx_table(raw, "chanserv"); /* same services host as ChanServ unless set */
    svc_toml_str(cs, "host", C.host, sizeof C.host);
    snprintf(C.realname, sizeof C.realname, "Nickname and Account Service");
    svc_toml_str(t, "nick", C.nick, sizeof C.nick);
    svc_toml_str(t, "user", C.user, sizeof C.user);
    svc_toml_str(t, "host", C.host, sizeof C.host);
    svc_toml_str(t, "realname", C.realname, sizeof C.realname);
    C.backup_count = t_int(t, "backup_count", 5);
    if (C.backup_count < 0) C.backup_count = 0;
    if (C.backup_count > 50) C.backup_count = 50;
    C.max_accounts = t_int(t, "max_accounts", 0);
    C.max_per_email = t_int(t, "max_accounts_per_email", 0);
    C.max_logins = t_int(t, "max_logins", 0);
    svc_toml_str(t, "email_command", C.email_command, sizeof C.email_command);
    svc_toml_str(t, "network", C.network, sizeof C.network);
    C.network_set = C.network[0] != '\0';
    C.enforce_nicks = t_bool(t, "enforce_nicks", 0);
    C.enforce_grace = t_int(t, "enforce_grace", 60);
    if (C.enforce_grace < 5) C.enforce_grace = 5;
    if (C.enforce_grace > 600) C.enforce_grace = 600;
    C.always_on = t_bool(t, "always_on", 1);
    int days = t_int(t, "always_on_expire_days", 30);
    C.always_on_expire = days > 0 ? (long)days * 86400 : 0;
    C.expire_days = t_int(t, "expire_days", 0);
    if (C.expire_days < 0) C.expire_days = 0;
    if (C.expire_days > 3650) C.expire_days = 3650;
    C.require_email = t_bool(t, "require_email", 0);
    int vh = t_int(t, "verify_window_hours", 24);
    C.verify_window = (long)(vh < 1 ? 1 : vh > 168 ? 168 : vh) * 3600;
    C.expire_warn_days = t_int(t, "expire_warn_days", 0);
    C.account_cloak = t_bool(t, "account_cloak", 1);
    snprintf(C.account_cloak_format, sizeof C.account_cloak_format, "users/{account}");
    svc_toml_str(t, "account_cloak_format", C.account_cloak_format, sizeof C.account_cloak_format);
    if (C.account_cloak && !strstr(C.account_cloak_format, "{account}")) {
        snprintf(err, errsz, "[nickserv] account_cloak_format must contain {account} (e.g. \"users/{account}\")");
        return -1;
    }
    if (C.expire_warn_days < 0 || C.expire_warn_days >= C.expire_days) C.expire_warn_days = 0;
    toml_node_t *ad = t ? tx_array(t, "admins") : NULL;
    for (int i = 0; ad && i < tx_len(ad) && C.n_admins < NS_MAX_ADMINS; i++) {
        toml_node_t *d = tx_at(ad, i, TOML_STRING);
        if (d) snprintf(C.admins[C.n_admins++], sizeof C.admins[0], "%s", d->u.s);
    }
    /* [[opers]]: keep the names in step with config.c's OPER_PRIV_NAMES */
    static const char *const PRIVS[] = {"kill", "kline", "sa", "host", "wallops", "rehash", "die", "link", "override", "auspex", "immune", "all"};
    toml_node_t *ol = tx_array(raw, "opers");
    for (int i = 0; ol && i < tx_len(ol); i++) {
        toml_node_t *o = tx_at(ol, i, TOML_TABLE);
        if (!o) continue;
        if (C.n_opers >= NS_MAX_OPERS) { snprintf(err, errsz, "too many [[opers]] entries (max %d)", NS_MAX_OPERS); return -1; }
        ns_oper_t *e = &C.opers[C.n_opers];
        svc_toml_str(o, "account", e->account, sizeof e->account);
        if (!e->account[0]) { snprintf(err, errsz, "[[opers]] entry %d needs an account", i + 1); return -1; }
        toml_node_t *pr = tx_array(o, "privileges");
        if (!pr) snprintf(e->privs, sizeof e->privs, "all");
        for (int k = 0; pr && k < tx_len(pr); k++) {
            toml_node_t *d = tx_at(pr, k, TOML_STRING);
            int known = 0;
            for (size_t q = 0; d && q < sizeof PRIVS / sizeof *PRIVS; q++) known |= strcasecmp(d->u.s, PRIVS[q]) == 0;
            if (!known) { snprintf(err, errsz, "[[opers]] %s: unknown privilege '%s' (kill, kline, sa, host, wallops, rehash, die, link, override, auspex, immune, all)", e->account, d ? d->u.s : "?"); return -1; }
            size_t l = strlen(e->privs);
            snprintf(e->privs + l, sizeof e->privs - l, "%s%s", l ? "," : "", d->u.s);
        }
        if (!e->privs[0]) { snprintf(err, errsz, "[[opers]] %s: privileges is empty", e->account); return -1; }
        e->password_only = t_bool(o, "password_only", 0);
        char fp[160] = "";
        svc_toml_str(o, "certfp", fp, sizeof fp);
        size_t n = 0;
        for (const char *c = fp; *c; c++) if (*c != ':' && *c != ' ' && n + 1 < sizeof e->certfp) e->certfp[n++] = (char)tolower((unsigned char)*c);
        e->certfp[n] = '\0';
        if (e->certfp[0] && (n != 64 || strspn(e->certfp, "0123456789abcdef") != 64)) {
            snprintf(err, errsz, "[[opers]] %s: certfp must be the 64 hex digits of the certificate's SHA-256 fingerprint", e->account);
            return -1;
        }
        if (!e->certfp[0] && !e->password_only) {
            snprintf(err, errsz, "[[opers]] %s: needs certfp (the SHA-256 fingerprint of their TLS client certificate) or password_only = true", e->account);
            return -1;
        }
        C.n_opers++;
    }
    if (!irc_valid_nick(C.nick, 30)) { snprintf(err, errsz, "[nickserv] nick is not a valid nickname"); return -1; }
    if (C.email_command[0] && C.email_command[0] != '/') { snprintf(err, errsz, "[nickserv] email_command must be an absolute path"); return -1; }
    if (C.require_email && !C.email_command[0]) {
        snprintf(err, errsz, "[nickserv] require_email = true needs email_command (the codes that activate new accounts are mailed)");
        return -1;
    }

    /* Where the accounts live. Unset = find the database the ircd's built-in NickServ kept (an upgrade then uses it in
     * place, nothing copied or converted): the git-clone layout first, then a make-install one, else a new file. */
    char set[512] = "";
    svc_toml_str(t, "store_file", set, sizeof set);
    if (set[0]) beside(config_path, set, C.store_file, sizeof C.store_file);
    else {
        static const char *cands[] = {"../config/accounts.json", "accounts.json"};
        for (size_t i = 0; i < sizeof cands / sizeof cands[0] && !C.store_file[0]; i++) {
            char p[512];
            beside(config_path, cands[i], p, sizeof p);
            if (file_exists(p)) snprintf(C.store_file, sizeof C.store_file, "%s", p);
        }
        if (!C.store_file[0]) beside(config_path, "nickserv.json", C.store_file, sizeof C.store_file);
    }
    return 0;
}

int ns_enabled(void) { return C.enabled; }
int ns_account_count(void) { return C.enabled ? accounts_count(&g_acc) : -1; }

int ns_start(char *err, size_t errsz) {
    if (!C.enabled) return 0;
    char note[700];
    if (accounts_load(&g_acc, C.store_file, C.backup_count, note, sizeof note) != 0) {
        snprintf(err, errsz, "%s", note);
        return -1;
    }
    if (note[0]) log_warn("nickserv", "%s", note);
    log_info("nickserv", "account database %s (%d accounts)", C.store_file, accounts_count(&g_acc));
    return 0;
}

void ns_shutdown(void) {
    if (C.enabled) accounts_free(&g_acc);
}

/* --- the network's users (from the hub's SVCUSER feed) ----------------------------------------------------------- */

typedef struct nsuser {
    char uid[16], nick[64], cf[64], user[32], host[128], ip[64], account[64], certfp[72], server[128];
    char oper_sent[96];    /* the SVSOPER privileges last sent for this user ("" = none): resent only when they change */
    char vhost_sent[256];  /* the SVSHOST host last sent for this user ("" = none), same idea */
    time_t enforce_at;     /* rename deadline for an unidentified user on a registered nick (0 = none) */
    char enforce_owner[64];
    UT_hash_handle hh;     /* by uid */
    UT_hash_handle hn;     /* by casefolded nick */
} nsuser_t;

static nsuser_t *g_by_uid, *g_by_nick;

static nsuser_t *user_by_uid(const char *uid) { nsuser_t *u; HASH_FIND(hh, g_by_uid, uid, strlen(uid), u); return u; }
static nsuser_t *user_by_nick(const char *nick) {
    char cf[64];
    irc_casefold(cf, sizeof cf, nick);
    nsuser_t *u;
    HASH_FIND(hn, g_by_nick, cf, strlen(cf), u);
    return u;
}

const char *ns_account_of(const char *nick) {
    nsuser_t *u = user_by_nick(nick);
    return u && u->account[0] ? u->account : NULL;
}

account_store_t *ns_accounts(void) { return C.enabled ? &g_acc : NULL; }

int ns_autoop(const char *account) {
    return !C.enabled || !cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(accounts_record(&g_acc, account), "noautoop"));
}

/* On the record as true; absent = off. */
static const struct { const char *opt, *key, *on, *off; } REFUSE[] = {
    [NS_NEVEROP] = {"NEVEROP", "neverop", "Nobody but you can give your account access to a channel now, or make it founder. What you have stays: ACCESS #channel DEL =account in ChanServ gives it up",
                    "Channel owners can give your account access again"},
    [NS_NEVERGROUP] = {"NEVERGROUP", "nevergroup", "Nobody can add your account to a GroupServ group now. The groups you are in stay: LEAVE !group in GroupServ",
                       "Your account can be added to groups again"},
};
int ns_refuses(const char *account, int what) {
    return C.enabled && cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(accounts_record(&g_acc, account), REFUSE[what].key));
}

int ns_online(const char *nick) { return !C.enabled || user_by_nick(nick) != NULL; }

const char *ns_nick_of_uid(const char *uid) {
    nsuser_t *u = user_by_uid(uid);
    return u ? u->nick : NULL;
}

int ns_is_admin_account(const char *account) {
    for (int i = 0; account && i < C.n_admins; i++) if (strcasecmp(C.admins[i], account) == 0) return 1;
    return 0;
}

void ns_each_login(const char *account, void (*cb)(const char *nick, void *ctx), void *ctx) {
    nsuser_t *u, *tmp;
    HASH_ITER(hh, g_by_uid, u, tmp) if (u->account[0] && strcasecmp(u->account, account) == 0) cb(u->nick, ctx);
}

static void user_set_nick(nsuser_t *u, const char *nick) {
    nsuser_t *f = NULL;
    if (u->cf[0]) { HASH_FIND(hn, g_by_nick, u->cf, strlen(u->cf), f); if (f == u) HASH_DELETE(hn, g_by_nick, u); }
    snprintf(u->nick, sizeof u->nick, "%s", nick);
    irc_casefold(u->cf, sizeof u->cf, nick);
    HASH_ADD(hn, g_by_nick, cf, strlen(u->cf), u);
}

static void user_free(nsuser_t *u) {
    HASH_DELETE(hh, g_by_uid, u);
    nsuser_t *f = NULL;
    HASH_FIND(hn, g_by_nick, u->cf, strlen(u->cf), f);
    if (f == u) HASH_DELETE(hn, g_by_nick, u);
    free(u);
}

static void users_clear(void) {
    nsuser_t *u, *tmp;
    HASH_ITER(hh, g_by_uid, u, tmp) user_free(u);
}

/* --- wire helpers -------------------------------------------------------------------------------------------------- */

static void say(const char *to, const char *text) {
    char prefix[400], line[IRC_LINE_SZ];
    irc_prefix_for(prefix, sizeof prefix, C.nick, C.user, C.host);
    irc_build(line, sizeof line, NULL, 0, prefix, "NOTICE", (const char *[]){to}, 1, text);
    svc_queue_line(line);
}

static void sayf(const char *to, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void sayf(const char *to, const char *fmt, ...) {
    char m[500];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(m, sizeof m, fmt, ap);
    va_end(ap);
    say(to, m);
}

static void wire(const char *cmd, const char **p, int n, const char *trailing) {
    char line[700];
    irc_build(line, sizeof line, NULL, 0, NULL, cmd, p, n, trailing);
    svc_queue_line(line);
}

/* SET AJOIN: the channels an account joins at every login -- one comma-separated list, so it fits one SVSJOIN line. */
#define AJOIN_MAX 10
#define AJOIN_LEN 200

/* The account's AJOIN list to the hub, which joins `uid` through its normal JOIN checks (SVSJOIN, cmd_svsjoin). Sent from
 * SVCACCOUNT (IDENTIFY, REGISTER, SASL re-auth), and from SVCUSER for a SASL login made before registration -- the hub
 * sends no SVCACCOUNT for those. Never from login() too, or a refused channel is announced twice. */
static void ajoin_send(const char *uid, const char *account) {
    const char *list = accounts_ajoin(&g_acc, account);
    if (list && list[0]) wire("SVSJOIN", (const char *[]){uid, list}, 2, NULL);
}

/* What an [[opers]] entry makes of this user: the entry for the account they are logged in to, if its certificate condition holds. */
static const ns_oper_t *oper_entry(const nsuser_t *u) {
    if (!C.enabled || !u->account[0]) return NULL;
    for (int i = 0; i < C.n_opers; i++) {
        const ns_oper_t *e = &C.opers[i];
        if (strcasecmp(e->account, u->account) != 0) continue;
        if (e->password_only || (u->certfp[0] && strcasecmp(u->certfp, e->certfp) == 0)) return e;
        return NULL; /* the right account without the right certificate: no oper */
    }
    return NULL;
}

/* Tell the user's server what oper status they should have (SVSOPER), when it differs from what we last said. "-" takes it back. */
static void oper_sync(nsuser_t *u) {
    const ns_oper_t *e = oper_entry(u);
    const char *want = e ? e->privs : "";
    if (strcmp(want, u->oper_sent) == 0) return;
    wire("SVSOPER", (const char *[]){u->uid, want[0] ? want : "-", u->account[0] ? u->account : "-"}, 3, NULL);
    snprintf(u->oper_sent, sizeof u->oper_sent, "%s", want);
    if (want[0]) log_info("nickserv", "%s (account %s) is a network oper (%s)", u->nick, u->account, want);
    else log_info("nickserv", "%s is no longer a network oper", u->nick);
}

/* `fmt` for `account` (account_cloak_format, a HostServ offer): {account} and {network}, every character a host can't hold made '-'. */
void ns_vhost_expand(const char *fmt, const char *account, char *out, size_t outsz) {
    size_t n = 0;
    for (const char *f = fmt; *f && n + 1 < outsz; ) {
        const char *val = NULL;
        int lower = 0; /* the network is lowercased; the account keeps its case */
        if (!strncmp(f, "{account}", 9)) { val = account; f += 9; }
        else if (!strncmp(f, "$account", 8)) { val = account; f += 8; } /* Atheme's spelling */
        else if (!strncmp(f, "{network}", 9)) { val = C.network[0] ? C.network : "network"; lower = 1; f += 9; }
        if (!val) { out[n++] = *f++; continue; }
        for (; *val && n + 1 < outsz; val++) {
            unsigned char ch = (unsigned char)*val;
            out[n++] = isalnum(ch) || ch == '.' || ch == '-' ? (char)(lower ? tolower(ch) : ch) : '-';
        }
    }
    out[n] = '\0';
}

/* The vhost the user's account chose, as SVSHOST (the user's server shows it network-wide like a CHGHOST), when it differs from
 * what we last said; "-" puts the real/cloaked host back (logged out, or the choice is gone). `force` says it again anyway: the
 * user asked just now, and may have changed their host on the server since (/VHOST off, /SETHOST). */
static void vhost_sync(nsuser_t *u, int force) {
    const char *want = u->account[0] ? accounts_vhost(&g_acc, u->account) : NULL;
    char cloak[256];
    if (!want && u->account[0] && C.account_cloak) { ns_vhost_expand(C.account_cloak_format, u->account, cloak, sizeof cloak); want = cloak; }
    if (!want) want = "";
    if (!force && strcmp(want, u->vhost_sent) == 0) return;
    wire("SVSHOST", (const char *[]){u->uid, want[0] ? want : "-"}, 2, NULL);
    snprintf(u->vhost_sent, sizeof u->vhost_sent, "%s", want);
}

static void vhost_resync_all(void) {
    nsuser_t *x, *xt;
    HASH_ITER(hh, g_by_uid, x, xt) vhost_sync(x, 0);
}

/* "a.example, b.example [in use]" -- the hosts granted to `account`. */
void ns_vhost_list(const char *account, char *out, size_t outsz) {
    const char *chosen = accounts_vhost(&g_acc, account), *h;
    out[0] = '\0';
    for (int i = 0; (h = accounts_vhost_at(&g_acc, account, i)); i++) {
        size_t l = strlen(out);
        snprintf(out + l, outsz - l, "%s%s%s", i ? ", " : "", h, chosen && strcasecmp(chosen, h) == 0 ? " [in use]" : "");
    }
}

/* After a reload: say it all again to everyone who should be an oper (a server that now takes grants, or that restarted, hears it;
 * an unchanged one ignores it), and take it back from those whose entry is gone. */
static void opers_resync(void) {
    nsuser_t *u, *tmp;
    HASH_ITER(hh, g_by_uid, u, tmp) {
        if (oper_entry(u)) u->oper_sent[0] = '\0';
        oper_sync(u);
    }
}

/* Log `id` in as `account` (NULL = log out). The hub sets it on the user's own server, which announces it network-wide.
 * The 4th parameter is always-on: how many seconds the user's server keeps the nick after the connection drops (-1 =
 * until it restarts), "0" = off. Older servers ignore it. Sent again by SET ALWAYS-ON to update a live login. */
static void login(const char *id, const char *account) {
    char ts[24], ao[24] = "0";
    snprintf(ts, sizeof ts, "%ld", account ? accounts_created_at(&g_acc, account) : 0L);
    if (account && C.always_on && accounts_always_on(&g_acc, account)) snprintf(ao, sizeof ao, "%ld", C.always_on_expire ? C.always_on_expire : -1L);
    if (account) wire("SVSLOGIN", (const char *[]){id, account, ts, ao}, 4, NULL);
    else wire("SVSLOGIN", (const char *[]){id, "*"}, 2, NULL);
    nsuser_t *u = user_by_uid(id);
    if (u) {
        if (account && strcasecmp(u->account, account) != 0) u->oper_sent[0] = '\0'; /* the old account's grant went with the SVSLOGIN */
        snprintf(u->account, sizeof u->account, "%s", account ? account : "");
        if (account) u->enforce_at = 0;
        oper_sync(u);
        vhost_sync(u, 0);
    }
}

/* "Last login from: ..." to `u`, then record this login as the new last one. */
static void last_login_note(nsuser_t *u) {
    long at;
    const char *prev = accounts_last_login(&g_acc, u->account, &at);
    if (prev && at) {
        time_t t = (time_t)at;
        char when[48];
        strftime(when, sizeof when, "%b %d %H:%M:%S %Y +0000", gmtime(&t));
        sayf(u->nick, "Last login from: %s on %s.", prev, when);
    }
    char mask[200];
    snprintf(mask, sizeof mask, "%s@%s", u->user, u->host);
    accounts_set_last_login(&g_acc, u->account, mask);
}

/* SASL logins land before the user is on the network (or arrive as SVCACCOUNT): remember (account, ip) for a minute
 * so the matching SVCUSER/SVCACCOUNT gets the note -- and the resend-everyone burst after a services restart doesn't. */
#define SASL_SEEN 64
static struct { char account[64], ip[64]; time_t at; } g_sasl_seen[SASL_SEEN];
static int g_sasl_seen_next;

static void sasl_seen_add(const char *account, const char *ip) {
    int i = g_sasl_seen_next++ % SASL_SEEN; /* ponytail: ring of 64, a burst of >64 SASL logins/min loses some notes */
    snprintf(g_sasl_seen[i].account, sizeof g_sasl_seen[i].account, "%s", account);
    snprintf(g_sasl_seen[i].ip, sizeof g_sasl_seen[i].ip, "%s", ip);
    g_sasl_seen[i].at = time(NULL);
}

/* 1 if `u` matches a SASL login from the last minute (consumed): a real login, not a services-restart resend. */
static int sasl_seen_check(nsuser_t *u) {
    if (!u->account[0]) return 0;
    time_t now = time(NULL);
    for (int i = 0; i < SASL_SEEN; i++)
        if (g_sasl_seen[i].at && now - g_sasl_seen[i].at <= 60 && strcmp(g_sasl_seen[i].ip, u->ip) == 0 &&
            strcasecmp(g_sasl_seen[i].account, u->account) == 0) {
            g_sasl_seen[i].at = 0;
            last_login_note(u);
            return 1;
        }
    return 0;
}

static void logout_all(const char *account) {
    nsuser_t *u, *tmp;
    HASH_ITER(hh, g_by_uid, u, tmp)
        if (u->account[0] && strcasecmp(u->account, account) == 0) { login(u->uid, NULL); say(u->nick, "You have been logged out"); }
}

/* --- failed-password throttle, per IP (IDENTIFY and every password-checked command) ----------------------------- */

#define FAIL_SLOTS 256
#define FAIL_MAX 5
#define FAIL_WINDOW 60
static struct { char ip[64]; time_t start; int n; } g_fail[FAIL_SLOTS];

static int fail_throttled(const char *ip) {
    for (int i = 0; i < FAIL_SLOTS; i++)
        if (strcmp(g_fail[i].ip, ip) == 0) return time(NULL) - g_fail[i].start <= FAIL_WINDOW && g_fail[i].n >= FAIL_MAX;
    return 0;
}

static void fail_record(const char *ip) {
    time_t now = time(NULL);
    int slot = -1, oldest = 0;
    for (int i = 0; i < FAIL_SLOTS; i++) {
        if (strcmp(g_fail[i].ip, ip) == 0) { slot = i; break; }
        if (!g_fail[i].ip[0] || g_fail[i].start < g_fail[oldest].start) oldest = i;
    }
    if (slot < 0) slot = oldest;
    if (strcmp(g_fail[slot].ip, ip) != 0 || now - g_fail[slot].start > FAIL_WINDOW) {
        snprintf(g_fail[slot].ip, sizeof g_fail[slot].ip, "%s", ip);
        g_fail[slot].start = now;
        g_fail[slot].n = 0;
    }
    g_fail[slot].n++;
}

/* An unknown account still costs one full scrypt verify, so its reply time doesn't tell it apart from a wrong password. */
static const char *decoy_hash(void) {
    static char buf[160];
    if (!buf[0]) crypto_hash_password("sekurircd-timing-decoy, not a real password", buf, sizeof buf);
    return buf;
}

/* Checks `password` for `account` (a name or one of its grouped nicks). Returns the stored account name, or NULL. */
static const char *check_password(const char *account, const char *password) {
    const char *owner = accounts_owner_of_nick(&g_acc, account);
    if (owner) account = owner;
    const char *hash = accounts_hash(&g_acc, account);
    /* ponytail: scrypt (~30 ms) runs on the services loop -- a burst of a few hundred logins queues a few seconds;
     * a worker thread is the fix if that is ever felt. */
    int ok = crypto_verify_password(password, hash ? hash : decoy_hash());
    if (!ok || !hash) return NULL;
    const char *name = accounts_display_name(&g_acc, account);
    if (!accounts_scram(&g_acc, name)) { /* an account from before SCRAM: derive its verifier now the password is known */
        scram_verifier_t sv;
        char vs[160];
        if (scram_make_verifier(password, &sv) == 0) { scram_verifier_to_string(&sv, vs, sizeof vs); accounts_set_scram(&g_acc, name, vs); }
    }
    return name;
}

static void set_password(const char *account, const char *password, char *hash, size_t hashsz) {
    crypto_hash_password(password, hash, hashsz);
    accounts_set_hash(&g_acc, account, hash);
    scram_verifier_t sv;
    char vs[160];
    if (scram_make_verifier(password, &sv) == 0) { scram_verifier_to_string(&sv, vs, sizeof vs); accounts_set_scram(&g_acc, account, vs); }
}

static int is_admin(const nsuser_t *u) { return u && u->account[0] && ns_is_admin_account(u->account); }

/* [nickserv] max_logins: how many connections are logged in to `account` now. */
static int count_logins(const char *account) {
    int n = 0;
    nsuser_t *x, *tmp;
    HASH_ITER(hh, g_by_uid, x, tmp) n += x->account[0] && strcasecmp(x->account, account) == 0;
    return n;
}

/* A SASL login is accepted before the user is on the network, so its limit is applied when they arrive: 1 = logged out again. (Picking
 * up a detached always-on nick is no new user, and never gets here.) */
static int one_login_too_many(nsuser_t *u) {
    if (C.max_logins <= 0 || count_logins(u->account) <= C.max_logins) return 0;
    char account[64];
    snprintf(account, sizeof account, "%s", u->account);
    login(u->uid, NULL);
    sayf(u->nick, "%s already has %d connections logged in, the most allowed here, so this one was logged out. LISTLOGINS on one of them shows them all.",
         account, C.max_logins);
    return 1;
}

/* --- email ---------------------------------------------------------------------------------------------------------- */

static int valid_email(const char *e) {
    size_t n = strlen(e);
    if (n < 3 || n > 120 || e[0] == '-' || e[0] == '@') return 0;
    int at = 0;
    for (const char *p = e; *p; p++) {
        unsigned char c = (unsigned char)*p;
        if (c == '@') { if (++at > 1) return 0; continue; }
        if (!(isalnum(c) || c == '.' || c == '_' || c == '%' || c == '+' || c == '-')) return 0; /* never a shell metacharacter */
    }
    return at == 1 && e[n - 1] != '@';
}

/* `cmd addr code account network purpose`, fully detached (double fork), no shell. */
static void spawn_email(const char *addr, const char *code, const char *account, const char *purpose) {
    pid_t p1 = fork();
    if (p1 < 0) return;
    if (p1 == 0) {
        if (fork() == 0) {
            int dn = open("/dev/null", O_RDWR);
            if (dn >= 0) { dup2(dn, 0); dup2(dn, 1); dup2(dn, 2); }
            execl(C.email_command, C.email_command, addr, code, account, C.network, purpose, (char *)NULL);
            _exit(127);
        }
        _exit(0);
    }
    waitpid(p1, NULL, 0);
}

/* A code for `email`, valid `ttl` seconds, mailed for VERIFY. "verify_sent" spaces the mails out (RESEND, SET EMAIL). */
static void mail_code(const char *account, const char *email, long ttl) {
    char code[12], to[128];
    snprintf(to, sizeof to, "%s", email); /* RESEND passes the pending address, which is replaced here */
    crypto_random_hex(code, sizeof code, 4);
    accounts_set_pending_email(&g_acc, account, to, code, (long)time(NULL) + ttl);
    cJSON *rec = accounts_record(&g_acc, account);
    if (rec) {
        cJSON_DeleteItemFromObjectCaseSensitive(rec, "verify_sent");
        cJSON_AddNumberToObject(rec, "verify_sent", (double)time(NULL));
    }
    spawn_email(to, code, account, "verify");
}

/* The address an unanswered code was mailed to, or NULL; `*ago` = seconds since that mail. */
static const char *pending_email(const char *account, long *ago) {
    cJSON *rec = accounts_record(&g_acc, account), *sent = cJSON_GetObjectItemCaseSensitive(rec, "verify_sent");
    *ago = cJSON_IsNumber(sent) ? (long)time(NULL) - (long)sent->valuedouble : LONG_MAX;
    return cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(rec, "pending_email"));
}

/* [nickserv] max_accounts_per_email: does `email` belong to that many accounts already, not counting `self`? Addresses still waiting
 * for their code count too: without that, a script could start any number of registrations with one address. */
static int email_full(const char *email, const char *self) {
    if (C.max_per_email <= 0) return 0;
    int n = 0;
    long now = (long)time(NULL);
    cJSON *rec;
    cJSON_ArrayForEach(rec, g_acc.data) {
        const char *name = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(rec, "name"));
        const char *has = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(rec, "email"));
        const char *wants = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(rec, "pending_email"));
        cJSON *until = cJSON_GetObjectItemCaseSensitive(rec, "verify_expires");
        if (self && name && strcasecmp(name, self) == 0) continue;
        n += (has && strcasecmp(has, email) == 0) || (wants && strcasecmp(wants, email) == 0 && cJSON_IsNumber(until) && until->valuedouble > (double)now);
    }
    return n >= C.max_per_email;
}
#define EMAIL_FULL "That email address already has the most accounts allowed here"

static void begin_email(const char *to, const char *account, const char *email) {
    long ago;
    if (!valid_email(email)) { say(to, "That does not look like a valid email address"); return; }
    if (email_full(email, account)) { say(to, EMAIL_FULL); return; }
    if (pending_email(account, &ago) && ago < 60) { say(to, "A code was mailed a moment ago -- wait a minute before the next one"); return; }
    if (!C.email_command[0]) {
        accounts_set_email(&g_acc, account, email, 0);
        say(to, "Email saved (this network does not verify addresses)");
        return;
    }
    mail_code(account, email, 3600);
    say(to, "A verification code was sent -- finish with /msg NickServ VERIFY <code> within an hour");
}

/* RESEND [account]: the mail with the code again (a new code), for one that didn't arrive. Anybody can ask, so the answer doesn't
 * say whether there is such a registration, and one account gets a mail every 5 minutes at most. */
#define RESEND_SPACING 300
static void cmd_resend(nsuser_t *u, const char *a) {
    if (!C.email_command[0]) { say(u->nick, "This network does not mail codes"); return; }
    const char *owner = u->account[0] && !a ? u->account : accounts_owner_of_nick(&g_acc, a ? a : u->nick);
    long ago = 0, ttl = 3600;
    const char *email = owner ? pending_email(owner, &ago) : NULL;
    if (email && accounts_unverified(&g_acc, owner)) ttl = accounts_created_at(&g_acc, owner) + C.verify_window - (long)time(NULL); /* then the registration goes */
    if (email && ago >= RESEND_SPACING && ttl > 0) {
        char account[64];
        snprintf(account, sizeof account, "%s", owner);
        mail_code(account, email, ttl);
        log_info("nickserv", "%s had the verification code of %s mailed again", u->nick, account);
    }
    sayf(u->nick, "If %s is waiting for a code, and none was mailed in the last 5 minutes, a new one is on its way (the old one stops working). "
                  "Then: /msg %s VERIFY %s <code>", owner && u->account[0] && !a ? "your address" : a ? a : u->nick, C.nick, a ? a : u->nick);
}

/* --- registration (NickServ REGISTER and the ircd's REGISTER command) ------------------------------------------- */

/* NULL = registered (and *ts set), else the failure as "CODE text". */
static const char *do_register(const char *account, const char *password, const char *ip) {
    static char why[200];
    if (!irc_valid_user(account, 30)) { snprintf(why, sizeof why, "BAD_ACCOUNT_NAME %s is not a valid account name", account); return why; }
    if (accounts_exists(&g_acc, account) || accounts_owner_of_nick(&g_acc, account)) {
        snprintf(why, sizeof why, "ACCOUNT_EXISTS Account %s already exists", account);
        return why;
    }
    if (bs_is_bot(account)) { snprintf(why, sizeof why, "BAD_ACCOUNT_NAME %s is the name of a channel bot", account); return why; }
    if (strlen(password) < 6 || strlen(password) >= 200) return "UNACCEPTABLE_PASSWORD The password must be 6-199 characters"; /* as SET PASSWORD/RESETPASS */
    if (C.max_accounts > 0 && accounts_count(&g_acc) >= C.max_accounts)
        return "TEMPORARILY_UNAVAILABLE This network has reached its account limit -- ask an operator";
    if (fail_throttled(ip)) return "TEMPORARILY_UNAVAILABLE Too many attempts -- wait a minute";
    fail_record(ip); /* registrations count against the same per-IP budget, so one host can't create accounts in a loop */
    char hash[200];
    crypto_hash_password(password, hash, sizeof hash);
    accounts_register_hashed(&g_acc, account, hash);
    scram_verifier_t sv;
    char vs[160];
    if (scram_make_verifier(password, &sv) == 0) { scram_verifier_to_string(&sv, vs, sizeof vs); accounts_set_scram(&g_acc, account, vs); }
    log_info("nickserv", "account %s registered (from %s)", account, ip);
    return NULL;
}

/* VERIFY of a registration waiting for its email (require_email): the account becomes usable and its email verified.
 * NULL = activated (*name set), else why not. Wrong codes count against the IP like wrong passwords. */
static const char *activate(const char *account, const char *code, const char *ip, const char **name) {
    if (fail_throttled(ip)) return "Too many attempts -- wait a minute";
    const char *owner = accounts_owner_of_nick(&g_acc, account);
    if (!owner || !accounts_unverified(&g_acc, owner)) return "No registration of that name is waiting for verification";
    if (!accounts_check_verify(&g_acc, owner, code)) { fail_record(ip); return "That code is wrong or has expired"; }
    accounts_set_unverified(&g_acc, owner, 0);
    *name = accounts_display_name(&g_acc, owner);
    log_info("nickserv", "account %s verified its email and is active (from %s)", *name, ip);
    return NULL;
}

/* SVCVERIFY <cid> <ip> <account> :<code> -- the ircd's VERIFY (draft/account-registration). Answered as SVCREGRESULT VERIFIED
 * or VERIFYFAIL (an older ircd shows those as a failed REGISTER). */
static void ev_verify(irc_message_t *m) {
    if (m->nparams < 4) return;
    const char *cid = m->params[0], *name = NULL;
    const char *why = activate(m->params[2], m->params[3], m->params[1], &name);
    if (why) { wire("SVCREGRESULT", (const char *[]){cid, "VERIFYFAIL", "INVALID_CODE", m->params[2]}, 4, why); return; }
    char keep[64], msg[200];
    snprintf(keep, sizeof keep, "%s", name);
    login(cid, keep);
    snprintf(msg, sizeof msg, "Email verified -- account %s is active and you are logged in", keep);
    wire("SVCREGRESULT", (const char *[]){cid, "VERIFIED", "*", keep}, 4, msg);
}

/* SVCREGISTER <cid> <ip> <account> <email|*> :<password> */
static void ev_register(irc_message_t *m) {
    if (m->nparams < 5) return;
    const char *cid = m->params[0], *ip = m->params[1], *account = m->params[2], *email = m->params[3], *pw = m->params[4];
    if (C.require_email && (strcmp(email, "*") == 0 || !valid_email(email))) {
        wire("SVCREGRESULT", (const char *[]){cid, "FAIL", "INVALID_EMAIL", account}, 4, "This network needs a valid email address to register");
        return;
    }
    if (email_full(email, NULL)) { wire("SVCREGRESULT", (const char *[]){cid, "FAIL", "UNACCEPTABLE_EMAIL", account}, 4, EMAIL_FULL); return; }
    const char *why = do_register(account, pw, ip);
    if (why) {
        char code[40];
        const char *sp = strchr(why, ' ');
        snprintf(code, sizeof code, "%.*s", (int)(sp - why), why);
        wire("SVCREGRESULT", (const char *[]){cid, "FAIL", code, account}, 4, sp + 1);
        return;
    }
    const char *name = accounts_display_name(&g_acc, account);
    if (C.require_email) {
        char keep[64], msg[300];
        snprintf(keep, sizeof keep, "%s", name);
        accounts_set_unverified(&g_acc, keep, 1);
        mail_code(keep, email, C.verify_window);
        snprintf(msg, sizeof msg, "A code was sent to %s -- the account works once you VERIFY %s <code> (within %ld hours)", email, keep,
                 C.verify_window / 3600);
        wire("SVCREGRESULT", (const char *[]){cid, "VERIFICATION_REQUIRED", "*", keep}, 4, msg);
        return;
    }
    login(cid, name);
    char msg[200];
    snprintf(msg, sizeof msg, "Account %s registered -- you are now logged in as it", name);
    wire("SVCREGRESULT", (const char *[]){cid, "SUCCESS", "*", name}, 4, msg);
    if (strcmp(email, "*") != 0 && valid_email(email)) { /* no nick to send the notice to yet: store it unverified */
        accounts_set_email(&g_acc, name, email, 0);
    }
}

/* --- SASL (relayed by the client's server) ------------------------------------------------------------------------ */

#define SASL_SLOTS 128
typedef struct {
    char cid[40], mech[16], certfp[72], ip[64];
    time_t started;
    int step;                      /* SCRAM: 0 = expecting client-first, 1 = client-final, 2 = the final "+" */
    char account[64], first_bare[300], server_first[300];
    scram_verifier_t v;
} sasl_t;
static sasl_t g_sasl[SASL_SLOTS];

static sasl_t *sasl_find(const char *cid, int create) {
    sasl_t *free_slot = NULL, *oldest = &g_sasl[0];
    for (int i = 0; i < SASL_SLOTS; i++) {
        if (g_sasl[i].cid[0] && strcmp(g_sasl[i].cid, cid) == 0) return &g_sasl[i];
        if (!g_sasl[i].cid[0] && !free_slot) free_slot = &g_sasl[i];
        if (g_sasl[i].started < oldest->started) oldest = &g_sasl[i];
    }
    if (!create) return NULL;
    sasl_t *s = free_slot ? free_slot : oldest;
    OPENSSL_cleanse(s, sizeof *s);
    snprintf(s->cid, sizeof s->cid, "%s", cid);
    s->started = time(NULL);
    return s;
}

static void sasl_send(const char *cid, const char *kind, const char *data) { wire("SVCSASL", (const char *[]){cid, kind, data}, 3, NULL); }

static void sasl_done(sasl_t *s, const char *account) {
    if (account) {
        login(s->cid, account);
        sasl_seen_add(account, s->ip);
        sasl_send(s->cid, "D", "S");
        log_info("nickserv", "SASL %s login as %s (%s)", s->mech, account, s->ip);
    } else {
        fail_record(s->ip);
        sasl_send(s->cid, "D", "F");
    }
    OPENSSL_cleanse(s, sizeof *s);
}

static int scram_attr(const char *msg, char key, char *out, size_t outsz) {
    for (const char *p = msg; *p;) {
        const char *end = strchr(p, ',');
        size_t len = end ? (size_t)(end - p) : strlen(p);
        if (len >= 2 && p[0] == key && p[1] == '=') {
            if (len - 2 >= outsz) return 0;
            memcpy(out, p + 2, len - 2);
            out[len - 2] = '\0';
            return 1;
        }
        p = end ? end + 1 : p + len;
    }
    return 0;
}

static void sasl_scram(sasl_t *s, const char *data) {
    unsigned char raw[320];
    char msg[320];
    if (strcmp(data, "+") == 0) msg[0] = '\0';
    else {
        int n = strlen(data) > 400 ? -1 : scram_b64_decode(data, raw, sizeof raw - 1);
        if (n < 0) { sasl_done(s, NULL); return; }
        memcpy(msg, raw, (size_t)n);
        msg[n] = '\0';
    }
    if (s->step == 0) { /* client-first: "n,,n=<user>,r=<cnonce>" (no channel binding) */
        if (strncmp(msg, "n,,", 3) != 0 && strncmp(msg, "y,,", 3) != 0) { sasl_done(s, NULL); return; }
        const char *bare = msg + 3;
        char user[64], cnonce[96];
        if (!scram_attr(bare, 'n', user, sizeof user) || !scram_attr(bare, 'r', cnonce, sizeof cnonce) || strchr(user, '=')) { sasl_done(s, NULL); return; }
        const char *owner = accounts_owner_of_nick(&g_acc, user);
        const char *name = owner ? owner : user;
        const char *stored = accounts_scram(&g_acc, name);
        if (accounts_suspended(&g_acc, name, NULL, NULL) || accounts_unverified(&g_acc, name) || !stored || scram_verifier_from_string(stored, &s->v) != 0) { sasl_done(s, NULL); return; }
        snprintf(s->account, sizeof s->account, "%s", accounts_display_name(&g_acc, name));
        snprintf(s->first_bare, sizeof s->first_bare, "%s", bare);
        char snonce[24], saltb[64], out[500];
        crypto_random_hex(snonce, sizeof snonce, 11);
        scram_b64_encode(s->v.salt, (size_t)s->v.saltlen, saltb, sizeof saltb);
        snprintf(s->server_first, sizeof s->server_first, "r=%s%s,s=%s,i=%d", cnonce, snonce, saltb, s->v.iter);
        if (scram_b64_encode((const unsigned char *)s->server_first, strlen(s->server_first), out, sizeof out) < 0) { sasl_done(s, NULL); return; }
        s->step = 1;
        sasl_send(s->cid, "C", out);
        return;
    }
    if (s->step == 1) { /* client-final: "c=biws,r=<nonce>,p=<proof>" */
        char chan[16], nonce[200], proofb[64], expect[200];
        if (!scram_attr(msg, 'c', chan, sizeof chan) || (strcmp(chan, "biws") != 0 && strcmp(chan, "eSws") != 0) ||
            !scram_attr(msg, 'r', nonce, sizeof nonce) || !scram_attr(msg, 'p', proofb, sizeof proofb) ||
            !scram_attr(s->server_first, 'r', expect, sizeof expect) || strcmp(nonce, expect) != 0) { sasl_done(s, NULL); return; }
        const char *pp = strstr(msg, ",p=");
        unsigned char proof[64], sig[SCRAM_KEYLEN];
        if (!pp || scram_b64_decode(proofb, proof, sizeof proof) != SCRAM_KEYLEN) { sasl_done(s, NULL); return; }
        char authmsg[900];
        snprintf(authmsg, sizeof authmsg, "%s,%s,%.*s", s->first_bare, s->server_first, (int)(pp - msg), msg);
        if (!scram_check_proof(&s->v, authmsg, proof, sig)) { sasl_done(s, NULL); return; }
        char sigb[64], final[100], out[200];
        scram_b64_encode(sig, SCRAM_KEYLEN, sigb, sizeof sigb);
        snprintf(final, sizeof final, "v=%s", sigb);
        scram_b64_encode((const unsigned char *)final, strlen(final), out, sizeof out);
        s->step = 2;
        sasl_send(s->cid, "C", out);
        return;
    }
    char account[64];
    snprintf(account, sizeof account, "%s", s->account);
    sasl_done(s, account); /* the client's "+" after the server signature */
}

static void sasl_plain(sasl_t *s, const char *data) {
    unsigned char blob[600];
    size_t inlen = strlen(data);
    if (inlen == 0 || inlen > 400 || inlen % 4) { sasl_done(s, NULL); return; }
    int n = EVP_DecodeBlock(blob, (const unsigned char *)data, (int)inlen);
    if (n < 0) { sasl_done(s, NULL); return; }
    if (data[inlen - 1] == '=') n--;
    if (inlen >= 2 && data[inlen - 2] == '=') n--;
    unsigned char *end = blob + n, *nul1 = memchr(blob, '\0', (size_t)n);
    unsigned char *ac = nul1 ? nul1 + 1 : NULL, *nul2 = ac ? memchr(ac, '\0', (size_t)(end - ac)) : NULL;
    if (!nul2 || nul2 == ac || end - (nul2 + 1) <= 0 || end - (nul2 + 1) >= 256 || nul2 - ac >= 64) { sasl_done(s, NULL); return; }
    char account[64], password[256];
    snprintf(account, sizeof account, "%.*s", (int)(nul2 - ac), ac);
    snprintf(password, sizeof password, "%.*s", (int)(end - (nul2 + 1)), nul2 + 1);
    OPENSSL_cleanse(blob, sizeof blob);
    const char *name = fail_throttled(s->ip) ? NULL : check_password(account, password);
    OPENSSL_cleanse(password, sizeof password);
    if (name && (accounts_suspended(&g_acc, name, NULL, NULL) || accounts_unverified(&g_acc, name))) name = NULL;
    char keep[64] = "";
    if (name) snprintf(keep, sizeof keep, "%s", name);
    sasl_done(s, name ? keep : NULL);
}

/* SVCSASL <cid> S <mech> <certfp|*> <ip>  |  <cid> C <data>  |  <cid> D A */
static void ev_sasl(irc_message_t *m) {
    if (m->nparams < 3) return;
    const char *cid = m->params[0], *kind = m->params[1];
    if (strcmp(kind, "S") == 0) {
        sasl_t *s = sasl_find(cid, 1);
        snprintf(s->mech, sizeof s->mech, "%s", m->params[2]);
        if (m->nparams > 3 && strcmp(m->params[3], "*") != 0) snprintf(s->certfp, sizeof s->certfp, "%s", m->params[3]);
        if (m->nparams > 4) snprintf(s->ip, sizeof s->ip, "%s", m->params[4]);
        return;
    }
    sasl_t *s = sasl_find(cid, 0);
    if (!s) { if (strcmp(kind, "C") == 0) sasl_send(cid, "D", "F"); return; }
    if (strcmp(kind, "D") == 0) { OPENSSL_cleanse(s, sizeof *s); return; } /* the client aborted */
    if (strcmp(kind, "C") != 0) return;
    const char *data = m->params[2];
    if (strcasecmp(s->mech, "PLAIN") == 0) sasl_plain(s, data);
    else if (strcasecmp(s->mech, "SCRAM-SHA-256") == 0) sasl_scram(s, data);
    else if (strcasecmp(s->mech, "EXTERNAL") == 0) {
        const char *acct = s->certfp[0] ? accounts_find_by_fingerprint(&g_acc, s->certfp) : NULL;
        if (acct && (accounts_suspended(&g_acc, acct, NULL, NULL) || accounts_unverified(&g_acc, acct))) acct = NULL;
        char keep[64] = "";
        if (acct) snprintf(keep, sizeof keep, "%s", acct);
        sasl_done(s, acct ? keep : NULL);
    } else sasl_done(s, NULL);
}

/* --- enforcement ([nickserv] enforce_nicks) -------------------------------------------------------------------------- */

static void guest_nick(char *out, size_t outsz) {
    for (int tries = 0; tries < 20; tries++) {
        char rh[9];
        crypto_random_hex(rh, sizeof rh, 4);
        snprintf(out, outsz, "Guest%u", 10000 + (unsigned)(strtoul(rh, NULL, 16) % 90000));
        if (!user_by_nick(out)) return;
    }
}

/* SET PROTECT ("protect" on the account's record), else [nickserv] enforce_nicks. */
static int is_protected(const char *account) {
    cJSON *p = cJSON_GetObjectItemCaseSensitive(accounts_record(&g_acc, account), "protect");
    return cJSON_IsBool(p) ? cJSON_IsTrue(p) : C.enforce_nicks;
}

static void enforce_check(nsuser_t *u) {
    u->enforce_at = 0;
    if (!C.enabled) return;
    const char *owner = accounts_owner_of_nick(&g_acc, u->nick);
    if (!owner || !is_protected(owner) || (u->account[0] && strcasecmp(u->account, owner) == 0) || accounts_unverified(&g_acc, owner)) return; /* not active yet: protects nothing */
    snprintf(u->enforce_owner, sizeof u->enforce_owner, "%s", owner);
    u->enforce_at = time(NULL) + C.enforce_grace;
    sayf(u->nick, "This nickname is registered. Log in (SASL, or /msg %s IDENTIFY <password>) within %d seconds or you "
                  "will be renamed.", C.nick, C.enforce_grace);
}

static void rename_user(nsuser_t *u, const char *newnick) { wire("SVSNICK", (const char *[]){u->uid, newnick}, 2, NULL); }

/* The nick of one of BotServ's bots, taken while services were away: the bot gets it back. */
static void bot_nick_check(nsuser_t *u) {
    if (!bs_nick_taken(u->nick)) return;
    char guest[32];
    guest_nick(guest, sizeof guest);
    sayf(u->nick, "%s is the nick of a channel bot on this network -- you are now %s. Choose another with /nick.", u->nick, guest);
    rename_user(u, guest);
}

/* --- user feed ------------------------------------------------------------------------------------------------------ */

static int g_marks_new;
int ns_hub_marks_new(void) { return g_marks_new; }

/* SVCUSER <uid> <nick> <user> <realhost> <ip> <account|*> <certfp|*> <server> [new]: `new` is 1 when they have just connected, 0 when
 * the hub repeats who is there (services came back, a netsplit healed). An older hub doesn't send it. */
static void ev_user(irc_message_t *m) {
    if (m->nparams < 8) return;
    g_marks_new = m->nparams > 8;
    nsuser_t *u = user_by_uid(m->params[0]);
    int fresh = !u;
    if (!u) {
        if (!(u = calloc(1, sizeof *u))) return;
        snprintf(u->uid, sizeof u->uid, "%s", m->params[0]);
        HASH_ADD(hh, g_by_uid, uid, strlen(u->uid), u);
    }
    int renamed = fresh || strcasecmp(u->nick, m->params[1]) != 0;
    char was[64];
    snprintf(was, sizeof was, "%s", u->nick);
    if (renamed && !fresh) cs_user_nick(u->nick, m->params[1]);
    if (renamed) user_set_nick(u, m->params[1]);
    if (renamed && !fresh) bs_nick_freed(was);
    snprintf(u->user, sizeof u->user, "%s", m->params[2]);
    snprintf(u->host, sizeof u->host, "%s", m->params[3]);
    snprintf(u->ip, sizeof u->ip, "%s", m->params[4]);
    snprintf(u->account, sizeof u->account, "%s", strcmp(m->params[5], "*") ? m->params[5] : "");
    snprintf(u->certfp, sizeof u->certfp, "%s", strcmp(m->params[6], "*") ? m->params[6] : "");
    snprintf(u->server, sizeof u->server, "%s", m->params[7]);
    if (fresh && g_marks_new && strcmp(m->params[8], "1") == 0) ms_connected(u->nick);
    if (renamed) { enforce_check(u); bot_nick_check(u); }
    if (fresh && sasl_seen_check(u) && !one_login_too_many(u)) { ajoin_send(u->uid, u->account); ms_login(u->nick, u->account); hs_login(u->nick, u->account); } /* SASL: no SVCACCOUNT follows */
    oper_sync(u); /* a SASL login made before registration, or a user the hub resent after a services restart */
    vhost_sync(u, 0);
}

/* SVCVHOST <uid> ADD|DEL|LIST <account> [host] -- an IRC operator's /VHOST ADD|DEL|LIST, from whichever server they are on. Their server
 * checked the `host` privilege (and oper_scope); the hub vouches for the line like it does for SVCREGISTER. */
static void ev_vhost(irc_message_t *m) {
    nsuser_t *u = m->nparams >= 3 ? user_by_uid(m->params[0]) : NULL;
    const char *sub = u ? m->params[1] : "";
    if (!u || (strcasecmp(sub, "ADD") && strcasecmp(sub, "DEL") && strcasecmp(sub, "LIST"))) return;
    vhost_admin(u->nick, sub, m->params[2], m->nparams > 3 ? m->params[3] : NULL);
}

int ns_event(irc_message_t *m) {
    const char *c = m->command;
    if (!strcmp(c, "SVCUSER")) { ev_user(m); return 1; }
    if (!strcmp(c, "SVCNICK")) {
        nsuser_t *u = m->nparams >= 2 ? user_by_uid(m->params[0]) : NULL;
        if (u) {
            char was[64];
            snprintf(was, sizeof was, "%s", u->nick);
            cs_user_nick(was, m->params[1]);
            user_set_nick(u, m->params[1]);
            if (strcasecmp(was, u->nick) != 0) bs_nick_freed(was);
            enforce_check(u);
            bot_nick_check(u);
        }
        return 1;
    }
    if (!strcmp(c, "SVCQUIT")) {
        nsuser_t *u = m->nparams >= 1 ? user_by_uid(m->params[0]) : NULL;
        if (u) {
            char was[64];
            snprintf(was, sizeof was, "%s", u->nick);
            cs_user_quit(was);
            user_free(u);
            bs_nick_freed(was);
        }
        return 1;
    }
    if (!strcmp(c, "SVCACCOUNT")) {
        nsuser_t *u = m->nparams >= 2 ? user_by_uid(m->params[0]) : NULL;
        if (u) {
            if (strcasecmp(u->account, strcmp(m->params[1], "*") ? m->params[1] : "") != 0) u->oper_sent[0] = '\0';
            snprintf(u->account, sizeof u->account, "%s", strcmp(m->params[1], "*") ? m->params[1] : "");
            if (u->account[0] && strcasecmp(u->account, u->enforce_owner) == 0) u->enforce_at = 0;
            if (u->account[0] && !(sasl_seen_check(u) && one_login_too_many(u))) { cs_user_login(u->nick); ajoin_send(u->uid, u->account); ms_login(u->nick, u->account); hs_login(u->nick, u->account); }
            oper_sync(u);
            vhost_sync(u, 0);
        }
        return 1;
    }
    if (!strcmp(c, "SVCINFO")) { /* SVCINFO <hub> :<network> -- names the network in mails unless [nickserv] network does */
        if (m->nparams >= 2 && !C.network_set) snprintf(C.network, sizeof C.network, "%s", m->params[1]);
        if (strstr(C.account_cloak_format, "{network}")) vhost_resync_all();
        return 1;
    }
    if (!C.enabled) return 0;
    if (!strcmp(c, "SVCSASL")) { ev_sasl(m); return 1; }
    if (!strcmp(c, "SVCREGISTER")) { ev_register(m); return 1; }
    if (!strcmp(c, "SVCVERIFY")) { ev_verify(m); return 1; }
    if (!strcmp(c, "SVCVHOST")) { ev_vhost(m); return 1; }
    return 0;
}

void ns_session_start(void) {
    users_clear(); /* the hub resends everyone after SVCWATCH */
    if (!C.enabled) { svc_queue_line("SVCWATCH USERS"); return; } /* ChanServ still wants the QUIT/NICK feed */
    memset(g_sasl, 0, sizeof g_sasl);
    memset(g_sasl_seen, 0, sizeof g_sasl_seen);
    char line[600];
    irc_build(line, sizeof line, NULL, 0, NULL, "NICK", (const char *[]){C.nick, C.user, C.host}, 3, C.realname);
    svc_queue_line(line);
    svc_queue_line("SVCWATCH USERS");
}

/* --- expiry ([nickserv] expire_days) --------------------------------------------------------------------------------- */

static int expire_exempt(const char *account) {
    for (int i = 0; i < C.n_admins; i++) if (strcasecmp(C.admins[i], account) == 0) return 1;
    for (int i = 0; i < C.n_opers; i++) if (strcasecmp(C.opers[i].account, account) == 0) return 1;
    return accounts_noexpire(&g_acc, account) || accounts_suspended(&g_acc, account, NULL, NULL); /* a suspension can't be waited out */
}

/* Hourly: accounts in use are stamped, an account nobody logged in to for expire_days is dropped (with its ChanServ founder
 * and access entries), and with expire_warn_days its verified address is mailed first. An account with no time on record
 * (an older store) starts its clock now, so upgrading can't expire anything at once. At most 32 drops an hour. */
static void expire_sweep(void) {
    static time_t last;
    time_t now = time(NULL);
    if (C.expire_days <= 0 || now - last < 3600) return;
    last = now;
    nsuser_t *u, *tmp;
    HASH_ITER(hh, g_by_uid, u, tmp) if (u->account[0]) accounts_touch(&g_acc, u->account, (long)now);
    long limit = (long)C.expire_days * 86400, warn = (long)C.expire_warn_days * 86400;
    char dead[32][64], warned[32][64];
    int nd = 0, nw = 0;
    cJSON *rec;
    cJSON_ArrayForEach(rec, g_acc.data) {
        const cJSON *nm = cJSON_GetObjectItemCaseSensitive(rec, "name");
        const char *name = cJSON_IsString(nm) ? nm->valuestring : rec->string;
        if (!name || expire_exempt(name)) continue;
        long seen = accounts_seen_at(&g_acc, name);
        if (!seen) { accounts_touch(&g_acc, name, (long)now); continue; }
        if (now - seen > limit) { if (nd < 32) snprintf(dead[nd++], sizeof dead[0], "%s", name); }
        else if (warn && C.email_command[0] && now - seen > limit - warn && accounts_expire_warned(&g_acc, name) < seen &&
                 accounts_email_verified(&g_acc, name) && nw < 32)
            snprintf(warned[nw++], sizeof warned[0], "%s", name);
    }
    for (int i = 0; i < nw; i++) {
        long left = (accounts_seen_at(&g_acc, warned[i]) + limit - (long)now + 86399) / 86400;
        char days[16];
        snprintf(days, sizeof days, "%ld", left);
        spawn_email(accounts_email(&g_acc, warned[i]), days, warned[i], "expire");
        accounts_set_expire_warned(&g_acc, warned[i], (long)now);
        log_info("nickserv", "account %s expires in %ld day(s): warning mailed", warned[i], left);
    }
    for (int i = 0; i < nd; i++) {
        accounts_drop(&g_acc, dead[i]);
        int ch = cs_account_dropped(dead[i]);
        log_info("nickserv", "account %s expired after %d days without a login%s", dead[i], C.expire_days,
                 ch ? " (removed from its channels' founder/access lists)" : "");
    }
}

/* Registrations that never verified their email within verify_window: dropped, so the name is free again. Every 5 minutes,
 * whether or not require_email is still on (it may have been turned off with some waiting). */
static void unverified_sweep(void) {
    static time_t last;
    time_t now = time(NULL);
    if (now - last < 300) return;
    last = now;
    char dead[64][64];
    int nd = 0;
    cJSON *rec;
    cJSON_ArrayForEach(rec, g_acc.data) {
        if (!cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(rec, "unverified")) || nd >= 64) continue;
        const cJSON *nm = cJSON_GetObjectItemCaseSensitive(rec, "name");
        const char *name = cJSON_IsString(nm) ? nm->valuestring : rec->string;
        if (name && accounts_created_at(&g_acc, name) + C.verify_window < (long)now) snprintf(dead[nd++], sizeof dead[0], "%s", name);
    }
    for (int i = 0; i < nd; i++) {
        accounts_drop(&g_acc, dead[i]);
        cs_account_dropped(dead[i]);
        log_info("nickserv", "registration %s dropped: its email was never verified", dead[i]);
    }
}

/* Suspensions whose time is up (before expire_sweep, which spares only suspended accounts). */
static void suspend_sweep(void) {
    static time_t last;
    time_t now = time(NULL);
    if (now - last < 10) return;
    last = now;
    cJSON *rec;
    cJSON_ArrayForEach(rec, g_acc.data) {
        cJSON *until = cJSON_GetObjectItemCaseSensitive(cJSON_GetObjectItemCaseSensitive(rec, "suspended"), "until");
        if (!cJSON_IsNumber(until) || until->valuedouble > (double)now || !rec->string) continue;
        accounts_set_suspended(&g_acc, rec->string, NULL, NULL, 0);
        log_info("nickserv", "the suspension of account %s is over", accounts_display_name(&g_acc, rec->string));
    }
}

void ns_tick(void) {
    if (!C.enabled) return;
    suspend_sweep();
    expire_sweep();
    unverified_sweep();
    time_t now = time(NULL);
    nsuser_t *u, *tmp;
    HASH_ITER(hh, g_by_uid, u, tmp) {
        if (!u->enforce_at || now < u->enforce_at) continue;
        u->enforce_at = 0;
        char guest[32];
        guest_nick(guest, sizeof guest);
        say(u->nick, "You did not identify in time -- changing your nickname.");
        rename_user(u, guest);
    }
    for (int i = 0; i < SASL_SLOTS; i++)
        if (g_sasl[i].cid[0] && now - g_sasl[i].started > 60) OPENSSL_cleanse(&g_sasl[i], sizeof g_sasl[i]); /* abandoned */
    accounts_flush(&g_acc);
}

/* --- commands ------------------------------------------------------------------------------------------------------ */

static int owns_nick(const nsuser_t *u, const char *nick) {
    const char *owner = accounts_owner_of_nick(&g_acc, nick);
    return u->account[0] && owner && strcasecmp(u->account, owner) == 0;
}

/* " until 2026-12-30 10:00 UTC", "" for a suspension without an end. */
static void suspended_until(const char *account, char *out, size_t outsz) {
    time_t t = (time_t)accounts_suspended_until(&g_acc, account);
    if (t) strftime(out, outsz, " until %Y-%m-%d %H:%M UTC", gmtime(&t));
    else out[0] = '\0';
}

#define RESET_TTL 3600
#define RESET_SPACING 300

static void cmd_identify(nsuser_t *u, const char *a, const char *b) {
    const char *account = b ? a : u->nick, *password = b ? b : a;
    if (!password) { say(u->nick, "Syntax: IDENTIFY [account] <password>"); return; }
    if (u->account[0]) { say(u->nick, "You are already identified"); return; }
    if (fail_throttled(u->ip)) { say(u->nick, "Too many failed attempts -- wait a minute"); return; }
    const char *owner = accounts_owner_of_nick(&g_acc, account);
    if (accounts_suspended(&g_acc, owner ? owner : account, NULL, NULL)) {
        char until[48];
        suspended_until(owner ? owner : account, until, sizeof until);
        sayf(u->nick, "That account is suspended%s -- contact a network operator", until);
        return;
    }
    const char *name = check_password(account, password);
    if (!name) { fail_record(u->ip); say(u->nick, "Invalid account or password"); return; }
    if (accounts_unverified(&g_acc, name)) {
        sayf(u->nick, "Account %s is not active yet: confirm the email it was registered with -- /msg %s VERIFY %s <code from the mail>",
             name, C.nick, name);
        return;
    }
    if (C.max_logins > 0 && count_logins(name) >= C.max_logins) {
        sayf(u->nick, "%s already has %d connections logged in, the most allowed here. LISTLOGINS on one of them shows them all.", name, C.max_logins);
        return;
    }
    char keep[64];
    snprintf(keep, sizeof keep, "%s", name);
    login(u->uid, keep);
    sayf(u->nick, "You are now identified for %s", keep);
    last_login_note(u);
    log_info("nickserv", "%s identified as %s", u->nick, keep);
}

static void cmd_regain(nsuser_t *u, const char *nick) {
    if (!u->account[0]) { say(u->nick, "You must IDENTIFY first"); return; }
    if (!owns_nick(u, nick)) { say(u->nick, "You do not own that nickname"); return; }
    nsuser_t *t = user_by_nick(nick);
    if (t == u) { say(u->nick, "You are already using that nickname"); return; }
    if (t && strcmp(t->server, u->server) != 0) { /* its server must let go of it first: disconnect that session */
        wire("KILL", (const char *[]){t->uid}, 1, "REGAIN command used");
        sayf(u->nick, "The session using %s was on another server and has been disconnected -- /NICK %s in a moment", nick, nick);
        return;
    }
    sayf(u->nick, "You have regained %s", nick); /* before the rename: the notice is addressed by the current nick */
    log_info("nickserv", "%s regained %s", u->nick, nick);
    if (t) {
        char guest[32];
        guest_nick(guest, sizeof guest);
        say(t->nick, "This nickname was reclaimed by its owner -- changing your nickname.");
        rename_user(t, guest);
    }
    rename_user(u, nick);
}

static void cmd_resetpass(nsuser_t *u, const char *a, const char *b, const char *c3) {
    if (a && !b) {
        if (!C.email_command[0]) { say(u->nick, "Password reset is not available here (no mail is configured) -- ask a network operator"); return; }
        const char *owner = accounts_owner_of_nick(&g_acc, a);
        const char *email = owner && accounts_email_verified(&g_acc, owner) ? accounts_email(&g_acc, owner) : NULL;
        long pending = owner ? accounts_reset_expires(&g_acc, owner) : 0;
        if (email && !(pending && pending - RESET_TTL + RESET_SPACING > time(NULL))) {
            char code[16];
            crypto_random_hex(code, sizeof code, 5);
            accounts_set_reset(&g_acc, owner, code, (long)time(NULL) + RESET_TTL);
            spawn_email(email, code, owner, "reset");
            log_info("nickserv", "%s requested a password reset for %s", u->nick, owner);
        }
        /* the same reply whether or not the account exists or has a verified address */
        say(u->nick, "If that account has a verified email address, a reset code has been sent -- then "
                     "/msg NickServ RESETPASS <account> <code> <new password> within an hour");
        return;
    }
    if (!a || !b || !c3) { say(u->nick, "Syntax: RESETPASS <account> (mails a code), then RESETPASS <account> <code> <new password>"); return; }
    const char *owner = accounts_owner_of_nick(&g_acc, a);
    if (fail_throttled(u->ip) || !owner || !accounts_check_reset(&g_acc, owner, b)) {
        fail_record(u->ip);
        say(u->nick, "That code is wrong or has expired");
        return;
    }
    if (strlen(c3) < 6 || strlen(c3) >= 200) { say(u->nick, "The new password must be 6-199 characters"); return; }
    char account[64], hash[200];
    snprintf(account, sizeof account, "%s", owner);
    set_password(account, c3, hash, sizeof hash);
    logout_all(account); /* whoever knew the old password is out */
    if (!u->account[0] && !accounts_suspended(&g_acc, account, NULL, NULL)) login(u->uid, account);
    sayf(u->nick, "Password of %s reset%s", account, strcasecmp(u->account, account) == 0 ? " -- you are now identified" : "");
    log_info("nickserv", "%s reset the password of %s by email code", u->nick, account);
}

/* Notes of network staff on an account ("notes": [{by, at, text}] on its record). Its owner never sees them. */
#define NOTE_MAX 20
#define NOTE_LEN 250
static int notes_show(const char *to, const char *account) {
    int n = 0;
    cJSON *e;
    cJSON_ArrayForEach(e, cJSON_GetObjectItemCaseSensitive(accounts_record(&g_acc, account), "notes")) {
        const char *by = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(e, "by")), *text = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(e, "text"));
        cJSON *at = cJSON_GetObjectItemCaseSensitive(e, "at");
        time_t t = cJSON_IsNumber(at) ? (time_t)at->valuedouble : 0;
        char day[24];
        strftime(day, sizeof day, "%Y-%m-%d", gmtime(&t));
        sayf(to, "Staff note %d (%s, %s): %s", ++n, by ? by : "?", day, text ? text : "");
    }
    return n;
}

static void cmd_info(nsuser_t *u, const char *a) {
    const char *who = a ? accounts_owner_of_nick(&g_acc, a) : (u->account[0] ? u->account : NULL);
    if (!who) { say(u->nick, a ? "No such account" : "You are not identified -- INFO <account>"); return; }
    time_t reg = (time_t)accounts_created_at(&g_acc, who);
    char when[64];
    strftime(when, sizeof when, "%Y-%m-%d %H:%M:%S UTC", gmtime(&reg));
    sayf(u->nick, "Account %s, registered %s", who, when);
    if (accounts_unverified(&g_acc, who)) {
        long left = accounts_created_at(&g_acc, who) + C.verify_window - (long)time(NULL);
        sayf(u->nick, "Not active yet: waiting for its email to be verified (dropped in %ld hour(s) otherwise)", left > 0 ? (left + 3599) / 3600 : 0);
    }
    const char *sby, *sreason;
    if (accounts_suspended(&g_acc, who, &sby, &sreason)) {
        char until[48];
        suspended_until(who, until, sizeof until);
        if (is_admin(u)) sayf(u->nick, "Suspended by %s%s%s%s", sby, until, sreason[0] ? ": " : "", sreason);
        else sayf(u->nick, "This account is suspended%s", until);
    }
    int self = u->account[0] && strcasecmp(u->account, who) == 0;
    if (!self && !is_admin(u)) return; /* the owner (and services admins) also see the email and grouped nicks */
    const char *ajoin = accounts_ajoin(&g_acc, who);
    if (ajoin && ajoin[0]) sayf(u->nick, "Auto-join: %s", ajoin);
    char vh[600];
    ns_vhost_list(who, vh, sizeof vh);
    if (vh[0]) sayf(u->nick, "Vhosts: %s", vh);
    const char *em = accounts_email(&g_acc, who), *pe;
    long ago;
    sayf(u->nick, "Email: %s%s", em ? em : "(none)", em ? (accounts_email_verified(&g_acc, who) ? " (verified)" : " (unverified)") : "");
    if ((pe = pending_email(who, &ago))) sayf(u->nick, "Waiting for the code mailed to %s (RESEND mails a new one)", pe);
    sayf(u->nick, "Nick protection: %s", is_protected(who) ? "on" : "off");
    if (ns_refuses(who, NS_NEVEROP)) say(u->nick, "NEVEROP: nobody else can give this account channel access");
    if (ns_refuses(who, NS_NEVERGROUP)) say(u->nick, "NEVERGROUP: nobody can add this account to a group");
    int gn = accounts_group_count(&g_acc, who);
    if (gn) {
        char list[400] = ""; /* 10 nicks of up to 30 */
        for (int i = 0; i < gn; i++) {
            strncat(list, i ? ", " : "", sizeof list - strlen(list) - 1);
            strncat(list, accounts_group_nick(&g_acc, who, i), sizeof list - strlen(list) - 1);
        }
        sayf(u->nick, "Grouped nicks: %s", list);
    }
    const char *fp;
    for (int i = 0; (fp = accounts_cert_at(&g_acc, who, i)); i++) sayf(u->nick, "Certificate fingerprint: %s", fp);
    long at;
    const char *last = accounts_last_login(&g_acc, who, &at);
    if (last && at) {
        time_t t = (time_t)at;
        char lw[48];
        strftime(lw, sizeof lw, "%b %d %H:%M:%S %Y +0000", gmtime(&t));
        sayf(u->nick, "Last login from: %s on %s", last, lw);
    }
    if (C.expire_days > 0) {
        if (expire_exempt(who)) say(u->nick, "Expires: never");
        else {
            long seen = accounts_seen_at(&g_acc, who), left = seen ? seen + (long)C.expire_days * 86400 - (long)time(NULL) : (long)C.expire_days * 86400;
            sayf(u->nick, "Expires: in %ld day(s) without a login (after %d days unused)", left > 0 ? (left + 86399) / 86400 : 0, C.expire_days);
        }
    }
    if (is_admin(u)) notes_show(u->nick, who);
}

static void cmd_cert(nsuser_t *u, const char *sub, const char *arg) {
    if (!u->account[0]) { say(u->nick, "You must IDENTIFY first"); return; }
    int add = sub && strcasecmp(sub, "ADD") == 0, del = sub && strcasecmp(sub, "DEL") == 0, n = 0;
    const char *c, *only = accounts_cert_at(&g_acc, u->account, 0);
    char fp[72] = "";
    while (accounts_cert_at(&g_acc, u->account, n)) n++;
    if (!add && !del && !(sub && (strcasecmp(sub, "INFO") == 0 || strcasecmp(sub, "LIST") == 0))) { say(u->nick, "Syntax: CERT ADD [fingerprint] | DEL [fingerprint or its number] | INFO"); return; }
    if (!add && !n) { say(u->nick, "No certificate fingerprint is on file for this account"); return; }
    if (!add && !del) {
        for (int i = 0; (c = accounts_cert_at(&g_acc, u->account, i)); i++)
            sayf(u->nick, "Certificate fingerprint on file: %d. %s%s", i + 1, c, strcasecmp(c, u->certfp) == 0 ? " -- this connection" : "");
        return;
    }
    if (!arg) {
        if (add && !u->certfp[0]) {
            say(u->nick, "Your connection isn't presenting a TLS client certificate. Connect over TLS with one set in your client or bouncer, or name its SHA-256 fingerprint: CERT ADD <fingerprint>");
            say(u->nick, "If it is set already, the server you are on may not ask for it: tell its operators ([tls] request_client_cert), then reconnect");
            return;
        }
        if (del && n > 1) { say(u->nick, "Your account has several certificates: CERT INFO numbers them, then CERT DEL <number>"); return; }
        snprintf(fp, sizeof fp, "%s", add ? u->certfp : only);
    } else if (del && strlen(arg) < 4) {
        if (!(c = atoi(arg) > 0 ? accounts_cert_at(&g_acc, u->account, atoi(arg) - 1) : NULL)) { say(u->nick, "There is no certificate with that number -- CERT INFO lists them"); return; }
        snprintf(fp, sizeof fp, "%s", c);
    } else if (crypto_parse_fingerprint(arg, fp, sizeof fp) != 0) { /* plain, or as openssl prints it (AB:CD:...) */
        say(u->nick, "A fingerprint is the 64 hex digits of the certificate's SHA-256 (openssl x509 -in client.pem -noout -fingerprint -sha256)");
        return;
    }
    if (del) {
        if (accounts_cert_del(&g_acc, u->account, fp) != 0) { say(u->nick, "That fingerprint is not on your account -- CERT INFO lists them"); return; }
        if (n > 1) sayf(u->nick, "Certificate fingerprint %s removed -- it no longer logs you in", fp);
        else say(u->nick, "Certificate fingerprint removed -- SASL EXTERNAL is now disabled for this account");
    } else {
        const char *other = accounts_find_by_fingerprint(&g_acc, fp);
        if (other) { /* it logs in to one account */
            say(u->nick, strcasecmp(other, u->account) == 0 ? "That certificate is on your account already" : "That certificate already belongs to another account: CERT DEL it there first, or use another one");
            return;
        }
        if (accounts_cert_add(&g_acc, u->account, fp) != 0) { sayf(u->nick, "Your account has %d certificates, the most allowed: CERT DEL one first", ACCOUNT_MAX_CERTS); return; }
        sayf(u->nick, "Certificate fingerprint %s bound to %s -- SASL EXTERNAL will now log this certificate in", fp, u->account);
    }
    log_info("nickserv", "%s %s certificate %s of account %s", u->nick, add ? "added" : "removed", fp, u->account);
}

static int need_admin(const nsuser_t *u) {
    if (is_admin(u)) return 1;
    say(u->nick, "Permission denied -- that needs a services admin account ([nickserv] admins)");
    return 0;
}

/* LIST <pattern> [SUSPENDED|NOEXPIRE|UNVERIFIED]: accounts by name, or by email address and last login (user@host) when the
 * pattern has an @. */
#define LIST_MAX 50
static void cmd_list(nsuser_t *u, const char *pat, const char *only) {
    if (!need_admin(u)) return;
    int susp = only && !strcasecmp(only, "SUSPENDED"), keep = only && !strcasecmp(only, "NOEXPIRE"), wait = only && !strcasecmp(only, "UNVERIFIED");
    if (!pat || (only && !susp && !keep && !wait)) { say(u->nick, "Syntax: LIST <pattern> [SUSPENDED|NOEXPIRE|UNVERIFIED] -- e.g. LIST a*, LIST *@example.org"); return; }
    log_info("nickserv", "%s used LIST %s%s%s", u->nick, pat, only ? " " : "", only ? only : "");
    int n = 0;
    cJSON *rec;
    cJSON_ArrayForEach(rec, g_acc.data) {
        const char *name = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(rec, "name")), *em;
        long at;
        if (!name) continue;
        const char *from = accounts_last_login(&g_acc, name, &at);
        em = accounts_email(&g_acc, name);
        if (strchr(pat, '@') ? !(em && irc_glob_match(pat, em)) && !(from && irc_glob_match(pat, from)) : !irc_glob_match(pat, name)) continue;
        int is_susp = accounts_suspended(&g_acc, name, NULL, NULL), is_keep = accounts_noexpire(&g_acc, name), is_wait = accounts_unverified(&g_acc, name);
        if ((susp && !is_susp) || (keep && !is_keep) || (wait && !is_wait)) continue;
        if (++n > LIST_MAX) continue;
        time_t t = (time_t)accounts_seen_at(&g_acc, name);
        char day[24];
        if (!t) t = (time_t)accounts_created_at(&g_acc, name); /* registering logs in too */
        strftime(day, sizeof day, "%Y-%m-%d", gmtime(&t));
        sayf(u->nick, "  %s%s%s%s -- %s, last used %s%s%s", name, is_susp ? " [suspended]" : "", is_keep ? " [noexpire]" : "", is_wait ? " [unverified]" : "",
             em ? em : "no email", day, from ? " from " : "", from ? from : "");
    }
    if (n > LIST_MAX) sayf(u->nick, "%d accounts match, the first %d are shown -- use a narrower pattern", n, LIST_MAX);
    else sayf(u->nick, "%d account%s match%s", n, n == 1 ? "" : "s", n == 1 ? "es" : "");
}

/* NOTE <account> [ADD <text> | DEL <n>] */
static void cmd_note(nsuser_t *u, const char *a, const char *b, const char *c3, const char *text) {
    if (!need_admin(u)) return;
    int add = b && !strcasecmp(b, "ADD"), del = b && !strcasecmp(b, "DEL");
    if (!a || (b && ((!add && !del) || !c3))) { say(u->nick, "Syntax: NOTE <account>, NOTE <account> ADD <text>, NOTE <account> DEL <number>"); return; }
    const char *owner = accounts_owner_of_nick(&g_acc, a);
    cJSON *rec = owner ? accounts_record(&g_acc, owner) : NULL;
    if (!rec) { say(u->nick, "No such account"); return; }
    cJSON *notes = cJSON_GetObjectItemCaseSensitive(rec, "notes");
    int have = cJSON_GetArraySize(notes);
    if (!b) { if (!notes_show(u->nick, owner)) sayf(u->nick, "There are no notes on %s", owner); return; }
    if (add) {
        const char *t = svc_skip_words(text, 3);
        if (strlen(t) > NOTE_LEN) { sayf(u->nick, "A note has at most %d characters", NOTE_LEN); return; }
        if (have >= NOTE_MAX) { sayf(u->nick, "%s has %d notes, the most there can be: NOTE %s DEL <number>", owner, have, owner); return; }
        if (!notes) notes = cJSON_AddArrayToObject(rec, "notes");
        cJSON *e = cJSON_CreateObject();
        cJSON_AddStringToObject(e, "by", u->account);
        cJSON_AddNumberToObject(e, "at", (double)time(NULL));
        cJSON_AddStringToObject(e, "text", t);
        cJSON_AddItemToArray(notes, e);
        log_info("nickserv", "%s added a note to account %s: %s", u->nick, owner, t);
        sayf(u->nick, "Note %d added to %s. Services admins see it in INFO", have + 1, owner);
    } else {
        int i = atoi(c3);
        if (i < 1 || i > have) { sayf(u->nick, "%s has no note %s", owner, c3); return; }
        cJSON_DeleteItemFromArray(notes, i - 1);
        if (have == 1) cJSON_DeleteItemFromObjectCaseSensitive(rec, "notes");
        log_info("nickserv", "%s removed a note from account %s", u->nick, owner);
        sayf(u->nick, "Note %d removed from %s", i, owner);
    }
    accounts_changed(&g_acc, rec);
}

/* SUSPEND/UNSUSPEND/NOEXPIRE/ACTIVATE/FDROP/SASET -- services admins ([nickserv] admins, by account) only. */
static void cmd_admin(nsuser_t *u, const char *cmd, const char *a, const char *b, const char *c3, const char *text) {
    if (!need_admin(u)) return;
    int saset = strcasecmp(cmd, "SASET") == 0, email = saset && a && strcasecmp(a, "EMAIL") == 0;
    const char *name = saset ? b : a;
    if (saset && (!a || (!email && strcasecmp(a, "PASSWORD") != 0) || !b || !c3)) { say(u->nick, "Syntax: SASET PASSWORD <account> <new password>, SASET EMAIL <account> <address|OFF>"); return; }
    if (!name) { sayf(u->nick, "Syntax: %s <account>%s", cmd, strcasecmp(cmd, "SUSPEND") == 0 ? " [+time] [reason]" : strcasecmp(cmd, "NOEXPIRE") == 0 ? " ON|OFF" : ""); return; }
    const char *owner = accounts_owner_of_nick(&g_acc, name);
    if (!owner) { say(u->nick, "No such account"); return; }
    char account[64], m[400];
    snprintf(account, sizeof account, "%s", owner);
    if (strcasecmp(cmd, "SUSPEND") == 0) {
        long secs = svc_duration(b);
        const char *reason = svc_skip_words(text, secs ? 3 : 2);
        char until[48];
        accounts_set_suspended(&g_acc, account, u->nick, reason, secs ? (long)time(NULL) + secs : 0);
        logout_all(account);
        suspended_until(account, until, sizeof until);
        snprintf(m, sizeof m, "%s suspended account %s%s%s%s", u->nick, account, until, reason[0] ? ": " : "", reason);
    } else if (strcasecmp(cmd, "UNSUSPEND") == 0) {
        if (!accounts_suspended(&g_acc, account, NULL, NULL)) { say(u->nick, "That account is not suspended"); return; }
        accounts_set_suspended(&g_acc, account, NULL, NULL, 0);
        snprintf(m, sizeof m, "%s unsuspended account %s", u->nick, account);
    } else if (strcasecmp(cmd, "ACTIVATE") == 0) {
        if (!accounts_unverified(&g_acc, account)) { say(u->nick, "That account is already active"); return; }
        accounts_set_unverified(&g_acc, account, 0);
        snprintf(m, sizeof m, "%s activated account %s without email verification", u->nick, account);
    } else if (strcasecmp(cmd, "NOEXPIRE") == 0) {
        if (!b || (strcasecmp(b, "ON") != 0 && strcasecmp(b, "OFF") != 0)) { say(u->nick, "Syntax: NOEXPIRE <account> ON|OFF"); return; }
        accounts_set_noexpire(&g_acc, account, strcasecmp(b, "ON") == 0);
        snprintf(m, sizeof m, "%s set NOEXPIRE %s on account %s", u->nick, strcasecmp(b, "ON") == 0 ? "on" : "off", account);
    } else if (strcasecmp(cmd, "FDROP") == 0) {
        logout_all(account);
        accounts_drop(&g_acc, account);
        cs_account_dropped(account);
        snprintf(m, sizeof m, "%s force-dropped account %s", u->nick, account);
    } else if (email) { /* for someone who lost their mailbox: staff vouch for the address, so RESETPASS works with it at once */
        int off = strcasecmp(c3, "OFF") == 0;
        if (!off && !valid_email(c3)) { say(u->nick, "That does not look like a valid email address"); return; }
        accounts_set_email(&g_acc, account, off ? NULL : c3, 1);
        snprintf(m, sizeof m, "%s set the email of account %s to %s", u->nick, account, off ? "none" : c3);
    } else {
        if (strlen(c3) < 6 || strlen(c3) >= 200) { say(u->nick, "The new password must be 6-199 characters"); return; }
        char hash[200];
        set_password(account, c3, hash, sizeof hash);
        snprintf(m, sizeof m, "%s used SASET PASSWORD on account %s", u->nick, account);
    }
    say(u->nick, m);
    log_info("nickserv", "%s", m);
}

/* SET AJOIN <#chan[,#chan...]> | OFF -- the channels this account joins at every login. Names are checked here; the hub
 * still applies the usual JOIN checks (bans, +i, +k, +l, +R ...) when it joins them, so nothing is bypassed. */
static void cmd_set_ajoin(nsuser_t *u, const char *list) {
    if (strcasecmp(list, "OFF") == 0) {
        accounts_set_ajoin(&g_acc, u->account, NULL);
        say(u->nick, "Auto-join cleared");
        log_info("nickserv", "%s cleared the AJOIN list of %s", u->nick, u->account);
        return;
    }
    char buf[420], out[AJOIN_LEN] = "";
    snprintf(buf, sizeof buf, "%s", list);
    int n = 0;
    char *save = NULL;
    for (char *ch = strtok_r(buf, ", ", &save); ch; ch = strtok_r(NULL, ", ", &save)) {
        if (!irc_valid_channel(ch, 50)) { sayf(u->nick, "Not a valid channel name: %s", ch); return; }
        if (++n > AJOIN_MAX) { sayf(u->nick, "At most %d auto-join channels", AJOIN_MAX); return; }
        if (strlen(out) + strlen(ch) + 2 > sizeof out) { say(u->nick, "That channel list is too long"); return; }
        if (out[0]) strcat(out, ",");
        strcat(out, ch);
    }
    accounts_set_ajoin(&g_acc, u->account, out);
    sayf(u->nick, "Auto-join set to %s -- you will join these at every login", out);
    log_info("nickserv", "%s set the AJOIN list of %s to %s", u->nick, u->account, out);
}

/* SET AUTOOP ON | OFF: whether ChanServ gives this account its rank by itself ("noautoop" on its record, absent = it does). */
static void cmd_set_autoop(nsuser_t *u, const char *v) {
    cJSON *rec = accounts_record(&g_acc, u->account);
    int off = strcasecmp(v, "OFF") == 0;
    if (!rec) return;
    if (!off && strcasecmp(v, "ON") != 0) { say(u->nick, "Syntax: SET AUTOOP ON|OFF"); return; }
    cJSON_DeleteItemFromObjectCaseSensitive(rec, "noautoop");
    if (off) cJSON_AddTrueToObject(rec, "noautoop");
    accounts_changed(&g_acc, rec);
    say(u->nick, off ? "Auto-op is now off: ChanServ gives you no mode when you join. Take it when you need it: /msg ChanServ OP #channel (or HALFOP, VOICE ...)"
                     : "Auto-op is now on: ChanServ gives you your mode when you join a channel you have access to");
    log_info("nickserv", "%s turned auto-op %s for %s", u->nick, off ? "off" : "on", u->account);
}

/* SET NEVEROP | NEVERGROUP [ON | OFF] */
static void cmd_set_refuse(nsuser_t *u, int what, const char *v) {
    cJSON *rec = accounts_record(&g_acc, u->account);
    int on = v && strcasecmp(v, "ON") == 0;
    if (!rec) { say(u->nick, "You must IDENTIFY first"); return; }
    if (!on && (!v || strcasecmp(v, "OFF") != 0)) {
        sayf(u->nick, "%s is %s. Syntax: SET %s ON|OFF", REFUSE[what].opt, ns_refuses(u->account, what) ? "on" : "off", REFUSE[what].opt);
        return;
    }
    cJSON_DeleteItemFromObjectCaseSensitive(rec, REFUSE[what].key);
    if (on) cJSON_AddTrueToObject(rec, REFUSE[what].key);
    accounts_changed(&g_acc, rec);
    say(u->nick, on ? REFUSE[what].on : REFUSE[what].off);
    log_info("nickserv", "%s turned %s %s for %s", u->nick, REFUSE[what].opt, on ? "on" : "off", u->account);
}

/* SET PROTECT ON | OFF: rename whoever uses this account's nicks without logging in, whatever [nickserv] enforce_nicks says. */
static void cmd_set_protect(nsuser_t *u, const char *v) {
    cJSON *rec = accounts_record(&g_acc, u->account);
    int on = strcasecmp(v, "ON") == 0;
    if (!rec) return;
    if (!on && strcasecmp(v, "OFF") != 0) { say(u->nick, "Syntax: SET PROTECT ON|OFF"); return; }
    cJSON_DeleteItemFromObjectCaseSensitive(rec, "protect");
    cJSON_AddBoolToObject(rec, "protect", on);
    accounts_changed(&g_acc, rec);
    if (on) sayf(u->nick, "Nick protection is on: whoever uses one of your nicks has %d seconds to log in to your account, or is renamed", C.enforce_grace);
    else say(u->nick, "Nick protection is off: others can use your nicks while you don't (GHOST and REGAIN still take them back)");
    nsuser_t *x, *tmp;
    HASH_ITER(hh, g_by_uid, x, tmp) if (owns_nick(u, x->nick)) enforce_check(x); /* who has one right now */
    log_info("nickserv", "%s turned nick protection %s for %s", u->nick, on ? "on" : "off", u->account);
}

/* SET ACCOUNTNAME <nick>: the account goes by another of its grouped nicks; the old name stays grouped. Channels, groups, bots and
 * memos follow (the *_account_renamed functions). What this server doesn't keep is not renamed: ~account bans in channels, and the private
 * messages of draft/chathistory stay under the old name. */
static void cmd_set_accountname(nsuser_t *u, const char *to) {
    char was[64], now[64];
    snprintf(was, sizeof was, "%s", u->account);
    snprintf(now, sizeof now, "%s", to);
    const char *owner = accounts_owner_of_nick(&g_acc, now);
    if (strcmp(was, now) == 0) { say(u->nick, "That is its name already"); return; }
    if (!owner || strcasecmp(owner, was) != 0 || accounts_exists(&g_acc, now)) { sayf(u->nick, "%s is not one of your grouped nicks: /nick %s, then GROUP it first (INFO lists them)", now, now); return; }
    if (!irc_valid_user(now, 30)) { sayf(u->nick, "%s can't be an account name: only letters, digits and . _ - are allowed in one", now); return; }
    int listed = ns_is_admin_account(was);
    for (int i = 0; i < C.n_opers; i++) listed |= strcasecmp(C.opers[i].account, was) == 0;
    if (listed) { sayf(u->nick, "%s is named in services.toml ([nickserv] admins or [[opers]]), so it can't be renamed here", was); return; }
    if (accounts_rename(&g_acc, was, now) != 0) return;
    cs_account_renamed(was, now);
    gs_account_renamed(was, now);
    bs_account_renamed(was, now);
    ms_account_renamed(was, now);
    nsuser_t *x, *tmp;
    HASH_ITER(hh, g_by_uid, x, tmp) if (strcasecmp(x->account, was) == 0) login(x->uid, now);
    sayf(u->nick, "Your account is called %s now. %s stays one of your nicks, and you can log in with either", now, was);
    log_info("nickserv", "%s renamed account %s to %s", u->nick, was, now);
}

/* SET GREET <text> | OFF: what a BotServ bot says when this account joins a channel with greets on (the "greet" of its record). */
#define GREET_MAX 200
static void cmd_set_greet(nsuser_t *u, const char *text) {
    cJSON *rec = accounts_record(&g_acc, u->account);
    if (!rec) return;
    if (strlen(text) > GREET_MAX || strchr(text, '\001')) { sayf(u->nick, "A greet has at most %d characters", GREET_MAX); return; }
    int off = strcasecmp(text, "OFF") == 0;
    cJSON_DeleteItemFromObjectCaseSensitive(rec, "greet");
    if (!off) cJSON_AddStringToObject(rec, "greet", text);
    accounts_changed(&g_acc, rec);
    if (off) say(u->nick, "Greet cleared");
    else sayf(u->nick, "Greet set. The bot shows it when you join a channel that has greets on (BotServ SET GREET) and you on its access list: %s", text);
    log_info("nickserv", "%s %s the greet of %s", u->nick, off ? "cleared" : "set", u->account);
}

/* SET ALWAYS-ON ON|OFF: re-sent to every connection logged in to the account, so it takes effect at once. */
static void cmd_set_always_on(nsuser_t *u, const char *v) {
    int on = !strcasecmp(v, "ON") || !strcasecmp(v, "TRUE") || !strcmp(v, "1");
    if (!on && strcasecmp(v, "OFF") && strcasecmp(v, "FALSE") && strcmp(v, "0")) { say(u->nick, "Syntax: SET ALWAYS-ON ON|OFF"); return; }
    if (on && !C.always_on) { say(u->nick, "Always-on is disabled on this network"); return; }
    char account[64]; /* login() rewrites u->account: never hand it its own buffer */
    snprintf(account, sizeof account, "%s", u->account);
    accounts_set_always_on(&g_acc, account, on);
    nsuser_t *x, *tmp;
    HASH_ITER(hh, g_by_uid, x, tmp) if (strcasecmp(x->account, account) == 0) login(x->uid, account);
    if (on) sayf(u->nick, "Always-on enabled: your nick stays online when you disconnect%s. Reconnect with SASL to resume it.",
                 C.always_on_expire ? "" : " (no expiry)");
    else say(u->nick, "Always-on disabled");
    log_info("nickserv", "%s turned always-on %s for %s", u->nick, on ? "on" : "off", account);
}

/* Every connection logged in to `account` hears the account's current vhost (forced: somebody just chose or changed it). */
static void vhost_resync_account(const char *account, int force) {
    nsuser_t *x, *tmp;
    HASH_ITER(hh, g_by_uid, x, tmp) if (x->account[0] && strcasecmp(x->account, account) == 0) vhost_sync(x, force);
}

static const char *vhost_of(const char *account, const char *host) {
    const char *h;
    for (int i = 0; host && (h = accounts_vhost_at(&g_acc, account, i)); i++)
        if (strcasecmp(h, host) == 0) return h;
    return NULL;
}
int ns_vhost_has(const char *account, const char *host) { return vhost_of(account, host) != NULL; }

const char *ns_vhost_wear(const char *account, const char *host) {
    const char *h = vhost_of(account, host);
    if (host && !h) return NULL;
    cJSON *rec = accounts_record(&g_acc, account);
    const char *was = accounts_vhost(&g_acc, account);
    if (!h && was && rec) { /* remembered so HostServ ON can put it back */
        cJSON *last = cJSON_CreateString(was);
        cJSON_DeleteItemFromObjectCaseSensitive(rec, "vhost_last");
        cJSON_AddItemToObject(rec, "vhost_last", last);
    }
    accounts_set_vhost(&g_acc, account, h);
    vhost_resync_account(account, 1);
    return h;
}

int ns_vhost_remove(const char *account, const char *host) {
    if (accounts_vhost_del(&g_acc, account, host) != 0) return -1;
    vhost_resync_account(account, 0); /* the one it was wearing goes with it */
    return 0;
}

int ns_is_vhost_staff(const char *account) {
    if (!account || !account[0]) return 0;
    for (int i = 0; i < C.n_opers; i++)
        if (strcasecmp(C.opers[i].account, account) == 0 && (strstr(C.opers[i].privs, "host") || strstr(C.opers[i].privs, "all"))) return 1;
    return ns_is_admin_account(account);
}

void ns_each_staff_account(void (*cb)(const char *account, void *ctx), void *ctx) {
    for (int i = 0; i < C.n_admins; i++) cb(C.admins[i], ctx);
    for (int i = 0; i < C.n_opers; i++) if (!ns_is_admin_account(C.opers[i].account)) cb(C.opers[i].account, ctx);
}

void ns_each_vhost_staff(void (*cb)(const char *nick, void *ctx), void *ctx) {
    nsuser_t *u, *tmp;
    HASH_ITER(hh, g_by_uid, u, tmp) if (ns_is_vhost_staff(u->account)) cb(u->nick, ctx);
}

/* VHOST [<host>|OFF] -- list the hosts an oper granted this account, wear one (kept for every login, on every server), or stop. */
static void cmd_vhost(nsuser_t *u, const char *a) {
    if (!u->account[0]) { say(u->nick, "You must IDENTIFY first"); return; }
    char account[64], list[600];
    snprintf(account, sizeof account, "%s", u->account);
    ns_vhost_list(account, list, sizeof list);
    char cloak[256] = "";
    if (C.account_cloak) ns_vhost_expand(C.account_cloak_format, account, cloak, sizeof cloak);
    if (!a) {
        if (cloak[0]) { /* the account cloak is one of the choices: the one worn when no vhost is chosen */
            size_t l = strlen(list);
            snprintf(list + l, sizeof list - l, "%s%s (default)%s", l ? ", " : "", cloak, accounts_vhost(&g_acc, account) ? "" : " [in use]");
            sayf(u->nick, "Your vhosts: %s -- VHOST <host> wears one, VHOST DEFAULT goes back to %s", list, cloak);
        } else if (list[0]) sayf(u->nick, "Your vhosts: %s -- VHOST <host> wears one, VHOST OFF takes it off", list);
        else say(u->nick, hs_enabled() ? "No vhosts are assigned to your account -- /msg HostServ HELP shows how to request or take one"
                                       : "No vhosts are assigned to your account -- an operator can add some (VHOST ADD)");
        return;
    }
    if (strcasecmp(a, "OFF") == 0 || strcasecmp(a, "DEFAULT") == 0 || (cloak[0] && strcasecmp(a, cloak) == 0)) {
        if (!accounts_vhost(&g_acc, account)) say(u->nick, "You aren't wearing a vhost");
        else if (cloak[0]) sayf(u->nick, "You show your account cloak %s again", cloak);
        else say(u->nick, "Vhost off: you show your usual host, and no vhost is applied at login");
        ns_vhost_wear(account, NULL);
        return;
    }
    const char *h = ns_vhost_wear(account, a);
    if (!h) { sayf(u->nick, "Your account has no vhost %s%s%s", a, list[0] ? " -- yours: " : "", list); return; }
    sayf(u->nick, "Your vhost is now %s (it is applied at every login; VHOST OFF stops that)", h);
    log_info("nickserv", "%s chose vhost %s for %s", u->nick, h, account);
}

/* VHOST ADD|DEL <account> <host> / VHOST LIST <account>: the grants. From an IRC operator (SVCVHOST: their own server checked the
 * `host` privilege) or a services admin typing it here. Answers go to `to`. */
static void vhost_admin(const char *to, const char *sub, const char *name, const char *host) {
    const char *owner = name ? accounts_owner_of_nick(&g_acc, name) : NULL;
    if (!owner) { say(to, "No such account"); return; }
    char account[64], list[600], m[400];
    snprintf(account, sizeof account, "%s", owner);
    if (strcasecmp(sub, "LIST") == 0) {
        ns_vhost_list(account, list, sizeof list);
        sayf(to, "%s: %s", account, list[0] ? list : "no vhosts");
        return;
    }
    if (!host || !irc_valid_vhost(host)) { say(to, "Syntax: VHOST ADD|DEL <account> <host> (a valid host name)"); return; }
    if (strcasecmp(sub, "ADD") == 0) {
        if (accounts_vhost_add(&g_acc, account, host) != 0) { sayf(to, "%s already has %s, or already has the most (%d)", account, host, ACCOUNT_MAX_VHOSTS); return; }
        snprintf(m, sizeof m, "%s granted vhost %s to account %s", to, host, account);
    } else {
        if (accounts_vhost_del(&g_acc, account, host) != 0) { sayf(to, "%s has no vhost %s", account, host); return; }
        vhost_resync_account(account, 0); /* the one it was wearing goes with it */
        snprintf(m, sizeof m, "%s removed vhost %s from account %s", to, host, account);
    }
    say(to, m);
    log_info("nickserv", "%s", m);
}

/* STATUS / ACC <nick>: is that nick logged in to the account that owns it? For bots. 0 = offline or not registered,
 * 1 = online but not logged in to its owner, 3 = logged in to its owner (2, "recognised by ACCESS", is never given:
 * there is no ACCESS list, CERT logs in outright). STATUS answers Anope's way, ACC Atheme's. */
static void cmd_status(nsuser_t *u, const char *cmd, const char *nick) {
    if (!nick) nick = u->nick;
    nsuser_t *t = user_by_nick(nick);
    const char *owner = accounts_owner_of_nick(&g_acc, nick);
    int level = !t || !owner ? 0 : t->account[0] && strcasecmp(t->account, owner) == 0 ? 3 : 1;
    if (strcasecmp(cmd, "ACC") == 0) sayf(u->nick, "%s ACC %d", t ? t->nick : nick, level);
    else sayf(u->nick, "STATUS %s %d %s", t ? t->nick : nick, level, level == 3 ? owner : "*");
}

static void cmd_listlogins(nsuser_t *u) {
    if (!u->account[0]) { say(u->nick, "You must IDENTIFY first"); return; }
    int n = 0;
    nsuser_t *x, *tmp;
    HASH_ITER(hh, g_by_uid, x, tmp)
        if (strcasecmp(x->account, u->account) == 0) {
            n++;
            sayf(u->nick, "  %s (%s@%s) on %s%s", x->nick, x->user, x->host, x->server, x == u ? " -- this connection" : "");
        }
    sayf(u->nick, "%d connection%s logged in as %s", n, n == 1 ? "" : "s", u->account);
}

struct listchans_ctx { const char *to; int n; };
static void listchans_one(const char *chan, const char *level, void *ctx) {
    struct listchans_ctx *c = ctx;
    c->n++;
    sayf(c->to, "  %-24s %s", chan, level);
}

static void cmd_listchans(nsuser_t *u) {
    if (!u->account[0]) { say(u->nick, "You must IDENTIFY first"); return; }
    struct listchans_ctx c = {u->nick, 0};
    cs_account_chans(u->account, listchans_one, &c);
    if (c.n) sayf(u->nick, "%d channel%s where %s is founder or on the access list (=%s)", c.n, c.n == 1 ? "" : "s", u->account, u->account);
    else sayf(u->nick, "%s is not founder of, or on the access list (=%s) of, any registered channel", u->account, u->account);
}

static const svc_help_t NS_HELP[] = {
    {"REGISTER", "register your nick as an account",
     "Syntax: REGISTER <password> [email]\n"
     "Registers the nick you are using as an account and logs you in to it. Password: 6-199 characters,\n"
     "case sensitive; don't reuse one from elsewhere. Pick your nick first (/nick alice): it becomes the\n"
     "account name. With an email address, a code is mailed to you -- confirm it with VERIFY. A verified\n"
     "email is what lets you RESETPASS a forgotten password. Some networks need the email: then the account\n"
     "starts working (and logs you in) once you VERIFY the code.\n"
     "Tip: set your client's SASL login to this account and password, and it logs you in on every connect.\n"
     "Examples: /msg NickServ REGISTER s3cretpass\n"
     "          /msg NickServ REGISTER s3cretpass me@example.org", 0},
    {"IDENTIFY|ID", "log in (ID works too)",
     "Syntax: IDENTIFY [account] <password>\n"
     "Logs you in. Without an account, your current nick is used, so on another nick name the account.\n"
     "Repeated wrong passwords lock you out for a minute. Forgot the password? HELP RESETPASS.\n"
     "Tip: SASL logs you in while you connect, before you join anything -- set it up in your client.\n"
     "Examples: /msg NickServ IDENTIFY s3cretpass\n"
     "          /msg NickServ ID alice s3cretpass", 0},
    {"LOGOUT", "log out (you keep your nick)",
     "Syntax: LOGOUT\n"
     "Logs you out of your account. You keep the nick you are using.\n"
     "Example: /msg NickServ LOGOUT", 0},
    {"INFO", "about an account",
     "Syntax: INFO [account]\n"
     "When an account was registered. For your own account also its email, grouped nicks, AJOIN,\n"
     "certificate and last login.\n"
     "Examples: /msg NickServ INFO\n"
     "          /msg NickServ INFO alice", 0},
    {"VERIFY", "confirm your email address",
     "Syntax: VERIFY [account] <code>\n"
     "Confirms your email address with the code REGISTER or SET EMAIL mailed you. On a network that needs an\n"
     "email to register, this is also what makes a new account work: then it needs no login, and the account\n"
     "name can be left out when you use that nick.\n"
     "Example: /msg NickServ VERIFY 4f9a1c2e", 0},
    {"RESEND", "mail the verification code again",
     "Syntax: RESEND [account]\n"
     "For a code that never arrived: mails a new one to the same address, at most every 5 minutes. The old code\n"
     "stops working. The account name can be left out when you use that nick or are logged in.\n"
     "Example: /msg NickServ RESEND alice", 0},
    {"RESETPASS", "forgot your password? reset it by email",
     "Syntax: RESETPASS <account>\n"
     "        RESETPASS <account> <code> <new password>\n"
     "The first form mails a code to the account's verified email address; the second sets a new password\n"
     "with that code (valid for an hour). Every session logged in with the old password is logged out.\n"
     "Examples: /msg NickServ RESETPASS alice\n"
     "          /msg NickServ RESETPASS alice 4f9a1c2e7b30 newpass456", 0},
    {"DROP", "delete your account for good",
     "Syntax: DROP <password>\n"
     "Permanently deletes your account and logs out every session on it: its grouped nicks, memos and\n"
     "settings go, and it is removed as founder and from the access lists of channels. Cannot be undone.\n"
     "Example: /msg NickServ DROP s3cretpass", 0},
    {"SET PASSWORD|PASSWORD", "change your password",
     "Syntax: SET PASSWORD <current> <new>\n"
     "Changes your password (6-199 characters). Needs you logged in.\n"
     "Example: /msg NickServ SET PASSWORD s3cretpass newpass456", 0},
    {"SET EMAIL|EMAIL", "change your email address",
     "Syntax: SET EMAIL <address>\n"
     "Changes your email address; a new code is mailed to it for VERIFY. Needs you logged in.\n"
     "Example: /msg NickServ SET EMAIL me@example.org", 0},
    {"SET AJOIN|AJOIN", "channels to join at every login",
     "Syntax: SET AJOIN <#channel[,#channel...]>\n"
     "        SET AJOIN OFF\n"
     "You join these channels automatically every time you log in. Bans, +i, +k and +l still apply as usual.\n"
     "OFF clears the list. Needs you logged in.\n"
     "Examples: /msg NickServ SET AJOIN #sekurnet,#help\n"
     "          /msg NickServ SET AJOIN OFF", 0},
    {"SET AUTOOP|AUTOOP", "get your channel modes on join, or only when you ask",
     "Syntax: SET AUTOOP [ON|OFF]\n"
     "OFF: ChanServ no longer gives you op, halfop, voice or any other mode by itself, in any channel. You keep\n"
     "your access and take the mode when you need it, with /msg ChanServ OP #channel (or HALFOP, VOICE ...).\n"
     "ON (the default) gives it on join. Without ON or OFF it shows whether it is on. Needs you logged in.\n"
     "For one channel only, its owner can do this with ChanServ ACCESS ADD ... NOAUTO.\n"
     "Example: /msg NickServ SET AUTOOP OFF", 0},
    {"SET NEVEROP|NEVEROP", "don't let others give you channel access",
     "Syntax: SET NEVEROP [ON|OFF]\n"
     "ON: channel owners can't add your account to their access list, name it successor or make it the founder. You\n"
     "still register channels of your own, and what you already have stays (ChanServ ACCESS #channel DEL =you gives\n"
     "it up). Off by default. Without ON or OFF it shows which one it is. Needs you logged in.\n"
     "Example: /msg NickServ SET NEVEROP ON", 0},
    {"SET NEVERGROUP|NEVERGROUP", "don't let others add you to groups",
     "Syntax: SET NEVERGROUP [ON|OFF]\n"
     "ON: nobody can add your account to a GroupServ group. The groups you are in stay (GroupServ LEAVE). Off by\n"
     "default. Without ON or OFF it shows which one it is. Needs you logged in.\n"
     "Example: /msg NickServ SET NEVERGROUP ON", 0},
    {"SET PROTECT|PROTECT", "keep others off your nicks",
     "Syntax: SET PROTECT [ON|OFF]\n"
     "ON: whoever uses your nick, or one you GROUPed, without logging in to your account is renamed to a guest\n"
     "nick after a short warning. OFF: they may keep it until you GHOST or REGAIN it. If you don't choose, the\n"
     "network's own setting applies. Without ON or OFF it shows which one it is. Needs you logged in.\n"
     "Example: /msg NickServ SET PROTECT ON", 0},
    {"SET ACCOUNTNAME|ACCOUNTNAME", "rename your account",
     "Syntax: SET ACCOUNTNAME <nick>\n"
     "Your account goes by another of your grouped nicks (HELP GROUP). Your channels, groups, memos and settings\n"
     "stay yours, and the old name stays one of your nicks. Private chat history the server kept (chathistory)\n"
     "stays under the old name. Needs you logged in.\n"
     "Example: /nick alice2, /msg NickServ GROUP, /msg NickServ SET ACCOUNTNAME alice2", 0},
    {"SET GREET|GREET", "a line the channel's bot says when you join",
     "Syntax: SET GREET <text>\n"
     "        SET GREET OFF\n"
     "In a channel that has a BotServ bot with greets on, the bot says it when you join, if you are on the\n"
     "channel's access list. At most 200 characters. Without a text it shows your greet. Needs you logged in.\n"
     "Example: /msg NickServ SET GREET Good morning, everyone!", 0},
    {"SET ALWAYS-ON|ALWAYS-ON", "stay online while disconnected",
     "Syntax: SET ALWAYS-ON [ON|OFF]\n"
     "ON keeps your nick online and in your channels when you disconnect; reconnect with SASL to pick it up\n"
     "again. Without ON or OFF it shows whether it is on. Needs you logged in.\n"
     "Example: /msg NickServ SET ALWAYS-ON ON", 0},
    {"CERT|CERT ADD|CERT DEL|CERT INFO", "log in with a TLS client certificate",
     "Syntax: CERT ADD [fingerprint]\n"
     "        CERT DEL [number or fingerprint]\n"
     "        CERT INFO\n"
     "  ADD   binds the TLS client certificate you are connected with, or the one whose SHA-256 fingerprint you\n"
     "        give, so SASL EXTERNAL logs you in without a password. Up to 10, e.g. one for each device\n"
     "  DEL   removes one: its number in INFO, or its fingerprint. Neither is needed if there is only one\n"
     "  INFO  lists the fingerprints on file\n"
     "Needs you logged in.\n"
     "Examples: /msg NickServ CERT ADD\n"
     "          /msg NickServ CERT DEL 2", 0},
    {"VHOST|VHOST OFF|VHOST DEFAULT", "wear a virtual host of your account",
     "Syntax: VHOST\n"
     "        VHOST <host>\n"
     "        VHOST DEFAULT | OFF\n"
     "Without a host: the vhosts your account may use, and the network's account cloak (default) if it has one.\n"
     "With one: you show it (on every server, to everyone) and it is applied again at every login. DEFAULT (or\n"
     "OFF) goes back to the account cloak, or to your usual host where there is none. Needs you logged in.\n"
     "Operators give vhosts; where HostServ runs you can also request or take one (/msg HostServ HELP).\n"
     "Examples: /msg NickServ VHOST\n"
     "          /msg NickServ VHOST vip.example.org", 0},
    {"GROUP", "add your current nick to your account",
     "Syntax: GROUP\n"
     "Adds the nick you are using now to your account (up to 10 nicks), so it is protected and logs in to\n"
     "the same account. Log in first, then change to the nick and GROUP.\n"
     "Example: /nick alice_away  then  /msg NickServ GROUP", 0},
    {"UNGROUP", "remove a nick from your account",
     "Syntax: UNGROUP <nick>\n"
     "Removes a grouped nick from your account. Needs you logged in.\n"
     "Example: /msg NickServ UNGROUP alice_away", 0},
    {"GHOST", "disconnect a session using your nick",
     "Syntax: GHOST <nick>\n"
     "Disconnects whoever is using one of your nicks, e.g. your own stale connection after a dropped link.\n"
     "Then /nick to it. Needs you logged in (IDENTIFY <account> <password> works from any nick).\n"
     "REGAIN does both steps in one, and renames instead of disconnecting.\n"
     "Example: /msg NickServ GHOST alice", 0},
    {"REGAIN", "take your nick back",
     "Syntax: REGAIN <nick>\n"
     "Takes one of your nicks back: whoever has it is renamed to a guest nick and you switch to it.\n"
     "Needs you logged in -- from another nick, first: /msg NickServ IDENTIFY <account> <password>.\n"
     "Example: /msg NickServ REGAIN alice", 0},
    {"STATUS", "is a nick logged in to its account?",
     "Syntax: STATUS [nick]\n"
     "Reply: STATUS <nick> <0|1|3> <account>. 0 = offline or not registered, 1 = online but not logged in,\n"
     "3 = logged in. Without a nick it is you.\n"
     "Example: /msg NickServ STATUS alice", 0},
    {"ACC", "STATUS in Atheme's format",
     "Syntax: ACC [nick]\n"
     "Same as STATUS, replied as <nick> ACC <0|1|3>, for bots and scripts written for Atheme.\n"
     "Example: /msg NickServ ACC alice", 0},
    {"LISTLOGINS", "connections logged in to your account",
     "Syntax: LISTLOGINS\n"
     "Every connection logged in to your account right now. Needs you logged in.\n"
     "Example: /msg NickServ LISTLOGINS", 0},
    {"LISTCHANS", "channels you found or have access to",
     "Syntax: LISTCHANS\n"
     "Channels where you are founder or on the access list (=account). Needs you logged in.\n"
     "Example: /msg NickServ LISTCHANS", 0},
    {"HELP", "this list, or HELP <command>",
     "Syntax: HELP [command [subcommand]]\n"
     "Examples: /msg NickServ HELP REGISTER\n"
     "          /msg NickServ HELP SET AJOIN\n"
     "          /msg NickServ HELP SET", 0},
    {"SUSPEND", "(admin) lock an account",
     "Syntax: SUSPEND <account> [+time] [reason]\n"
     "Locks an account: it is logged out everywhere and cannot log in until UNSUSPEND, or until the time is up\n"
     "(+12h, +7d). SUSPEND it again to change the time or the reason.\n"
     "Example: /msg NickServ SUSPEND spammer +7d flooding #help", 1},
    {"UNSUSPEND", "(admin) lift a suspension",
     "Syntax: UNSUSPEND <account>\n"
     "Example: /msg NickServ UNSUSPEND spammer", 1},
    {"LIST", "(admin) find accounts",
     "Syntax: LIST <pattern> [SUSPENDED|NOEXPIRE|UNVERIFIED]\n"
     "Accounts whose name matches (* and ?), with their email and last login. A pattern with an @ is compared\n"
     "with the email address and with the user@host of the last login instead. The last word shows only those.\n"
     "Examples: /msg NickServ LIST spam*\n"
     "          /msg NickServ LIST *@example.org\n"
     "          /msg NickServ LIST * SUSPENDED", 1},
    {"NOTE|NOTE ADD|NOTE DEL", "(admin) staff notes on an account",
     "Syntax: NOTE <account>\n"
     "        NOTE <account> ADD <text>\n"
     "        NOTE <account> DEL <number>\n"
     "Notes for the other services admins, who also see them in INFO. The owner of the account doesn't.\n"
     "Example: /msg NickServ NOTE alice ADD warned about flooding, second time", 1},
    {"ACTIVATE", "(admin) activate a registration without its email",
     "Syntax: ACTIVATE <account>\n"
     "With [nickserv] require_email, a new account works once its email is verified. ACTIVATE makes it work\n"
     "now, for someone whose mail never arrives.\n"
     "Example: /msg NickServ ACTIVATE newuser", 1},
    {"NOEXPIRE", "(admin) keep an account from expiring",
     "Syntax: NOEXPIRE <account> ON|OFF\n"
     "With [nickserv] expire_days set, an account nobody logs in to for that long is dropped. ON keeps this one\n"
     "forever. Services admins, [[opers]] accounts and suspended accounts never expire anyway.\n"
     "Example: /msg NickServ NOEXPIRE oldfounder ON", 1},
    {"FDROP", "(admin) delete an account",
     "Syntax: FDROP <account>\n"
     "Deletes an account without its password. Cannot be undone.\n"
     "Example: /msg NickServ FDROP spammer", 1},
    {"VHOST ADD|VHOST DEL|VHOST LIST", "(admin) give an account vhosts to choose from",
     "Syntax: VHOST ADD <account> <host>\n"
     "        VHOST DEL <account> <host>\n"
     "        VHOST LIST <account>\n"
     "An account may have up to 20 vhosts and picks one with VHOST <host>. DEL also takes it off whoever is\n"
     "wearing it. IRC operators with the host privilege can do the same from any server with /VHOST ADD|DEL|LIST.\n"
     "Example: /msg NickServ VHOST ADD alice vip.example.org", 1},
    {"SASET PASSWORD|SASET", "(admin) set an account's password",
     "Syntax: SASET PASSWORD <account> <new password>\n"
     "Example: /msg NickServ SASET PASSWORD alice temppass123", 1},
    {"SASET EMAIL", "(admin) set an account's email address",
     "Syntax: SASET EMAIL <account> <address>\n"
     "        SASET EMAIL <account> OFF\n"
     "For someone who lost their mailbox. The address counts as verified, no code is mailed: RESETPASS works with\n"
     "it at once, so be sure who you are talking to.\n"
     "Example: /msg NickServ SASET EMAIL alice new@example.org", 1},
};

static void cmd_help(nsuser_t *u, const char *args) {
    svc_help("NickServ", "  NickServ keeps accounts: register your nick, and log in to prove it is yours. Your account is named\n"
             "  after the nick you REGISTER with. Logging in (IDENTIFY, or SASL when you connect) is what ChanServ,\n"
             "  MemoServ, AJOIN and always-on go by. New here? HELP REGISTER.",
             NS_HELP, sizeof NS_HELP / sizeof *NS_HELP, args, is_admin(u), say, u->nick);
}

int ns_privmsg(const char *target, const char *from_nick, const char *text) {
    if (!C.enabled || strcasecmp(target, C.nick) != 0) return 0;
    nsuser_t *u = user_by_nick(from_nick);
    if (!u) return 1; /* not in the feed yet (it arrives before any message can) */
    if (text[0] == '\001') {
        if (strncasecmp(text + 1, "VERSION", 7) == 0)
            sayf(u->nick, "\001VERSION NickServ v%s -- SekurIRCd services, https://github.com/gcanosa/SekurIRCd\001", SERVICES_VERSION);
        return 1;
    }
    char buf[420];
    snprintf(buf, sizeof buf, "%s", text);
    char *save = NULL, *cmd = strtok_r(buf, " ", &save);
    char *a = cmd ? strtok_r(NULL, " ", &save) : NULL, *b = cmd ? strtok_r(NULL, " ", &save) : NULL;
    char *c3 = cmd ? strtok_r(NULL, " ", &save) : NULL, *extra = c3 ? strtok_r(NULL, " ", &save) : NULL;
    int setpw = cmd && ((strcasecmp(cmd, "SET") == 0 && a && strcasecmp(a, "PASSWORD") == 0) || strcasecmp(cmd, "RESETPASS") == 0 || strcasecmp(cmd, "SASET") == 0);
    if (setpw && extra) say(u->nick, "A password can't contain spaces -- nothing was changed"); /* the rest would be dropped without a word */
    else if (!cmd || strcasecmp(cmd, "HELP") == 0) cmd_help(u, cmd ? text + strcspn(text, " ") : "");
    else if (strcasecmp(cmd, "REGISTER") == 0) {
        if (!a) say(u->nick, C.require_email ? "Syntax: REGISTER <password> <email>" : "Syntax: REGISTER <password> [email]");
        else if (u->account[0]) say(u->nick, "You are already logged in to an account");
        else if (C.require_email && (!b || !valid_email(b))) say(u->nick, "This network needs an email address to register: REGISTER <password> <email>");
        else if (c3 || (b && !valid_email(b))) say(u->nick, "Nothing was registered: a password can't contain spaces, and what follows it must be a valid email address");
        else if (b && email_full(b, NULL)) say(u->nick, EMAIL_FULL);
        else {
            const char *why = do_register(u->nick, a, u->ip);
            if (why) say(u->nick, strchr(why, ' ') + 1);
            else if (C.require_email) {
                char keep[64];
                snprintf(keep, sizeof keep, "%s", accounts_display_name(&g_acc, u->nick));
                accounts_set_unverified(&g_acc, keep, 1);
                mail_code(keep, b, C.verify_window);
                sayf(u->nick, "A code was sent to %s. Your account starts working once you /msg %s VERIFY <code> (within %ld hours).",
                     b, C.nick, C.verify_window / 3600);
            } else {
                const char *name = accounts_display_name(&g_acc, u->nick);
                char keep[64];
                snprintf(keep, sizeof keep, "%s", name);
                login(u->uid, keep);
                sayf(u->nick, "Account %s registered -- you are now logged in as it", keep);
                last_login_note(u);
                if (b) begin_email(u->nick, keep, b);
            }
        }
    } else if (strcasecmp(cmd, "IDENTIFY") == 0 || strcasecmp(cmd, "ID") == 0) cmd_identify(u, a, b);
    else if (strcasecmp(cmd, "LOGOUT") == 0) {
        if (!u->account[0]) say(u->nick, "You are not identified");
        else { login(u->uid, NULL); say(u->nick, "You are now logged out"); }
    } else if (strcasecmp(cmd, "GHOST") == 0) {
        nsuser_t *t = a ? user_by_nick(a) : NULL;
        if (!a) say(u->nick, "Syntax: GHOST <nick>");
        else if (!u->account[0]) say(u->nick, "You must IDENTIFY first");
        else if (!t || t == u) say(u->nick, "No such nick (or that is you)");
        else if (!owns_nick(u, a) && strcasecmp(u->account, t->account) != 0) say(u->nick, "You do not own that nickname");
        else {
            char reason[120];
            snprintf(reason, sizeof reason, "GHOST command used by %s", u->nick);
            wire("KILL", (const char *[]){t->uid}, 1, reason);
            say(u->nick, "Ghost session disconnected");
            log_info("nickserv", "%s ghosted %s", u->nick, a);
        }
    } else if (strcasecmp(cmd, "REGAIN") == 0) {
        if (!a) say(u->nick, "Syntax: REGAIN <nick>");
        else cmd_regain(u, a);
    } else if (strcasecmp(cmd, "RESETPASS") == 0) cmd_resetpass(u, a, b, c3);
    else if (strcasecmp(cmd, "SUSPEND") == 0 || strcasecmp(cmd, "UNSUSPEND") == 0 || strcasecmp(cmd, "FDROP") == 0 || strcasecmp(cmd, "NOEXPIRE") == 0 || strcasecmp(cmd, "ACTIVATE") == 0 ||
             strcasecmp(cmd, "SASET") == 0) cmd_admin(u, cmd, a, b, c3, text);
    else if (strcasecmp(cmd, "INFO") == 0) cmd_info(u, a);
    else if (strcasecmp(cmd, "STATUS") == 0 || strcasecmp(cmd, "ACC") == 0) cmd_status(u, cmd, a);
    else if (strcasecmp(cmd, "LISTLOGINS") == 0) cmd_listlogins(u);
    else if (strcasecmp(cmd, "LISTCHANS") == 0) cmd_listchans(u);
    else if (strcasecmp(cmd, "CERT") == 0) cmd_cert(u, a, b);
    else if (strcasecmp(cmd, "RESEND") == 0) cmd_resend(u, a);
    else if (strcasecmp(cmd, "LIST") == 0) cmd_list(u, a, b);
    else if (strcasecmp(cmd, "NOTE") == 0) cmd_note(u, a, b, c3, text);
    else if (strcasecmp(cmd, "VHOST") == 0) {
        if (!a || (strcasecmp(a, "LIST") == 0 && !b)) cmd_vhost(u, NULL); /* VHOST LIST alone: your own choices */
        else if (strcasecmp(a, "ADD") && strcasecmp(a, "DEL") && strcasecmp(a, "LIST")) cmd_vhost(u, a);
        else if (!is_admin(u)) say(u->nick, "Permission denied -- that needs a services admin account ([nickserv] admins); an IRC operator can use /VHOST ADD|DEL|LIST");
        else if (!b) say(u->nick, "Syntax: VHOST ADD|DEL <account> <host>, VHOST LIST <account>");
        else vhost_admin(u->nick, a, b, c3);
    }
    else if (strcasecmp(cmd, "SET") == 0 && a && strcasecmp(a, "PASSWORD") == 0) {
        if (!u->account[0]) say(u->nick, "You must IDENTIFY first");
        else if (!b || !c3) say(u->nick, "Syntax: SET PASSWORD <current> <new>");
        else if (strlen(c3) < 6 || strlen(c3) >= 200) say(u->nick, "The new password must be 6-199 characters");
        else if (fail_throttled(u->ip)) say(u->nick, "Too many failed attempts -- wait a minute");
        else if (!check_password(u->account, b)) { fail_record(u->ip); say(u->nick, "Current password incorrect"); }
        else {
            char hash[200];
            set_password(u->account, c3, hash, sizeof hash);
            say(u->nick, "Password changed");
            log_info("nickserv", "%s changed the password of %s", u->nick, u->account);
        }
    } else if (strcasecmp(cmd, "SET") == 0 && a && strcasecmp(a, "EMAIL") == 0) {
        if (!u->account[0]) say(u->nick, "You must IDENTIFY first");
        else if (!b) say(u->nick, "Syntax: SET EMAIL <address>");
        else begin_email(u->nick, u->account, b);
    } else if (strcasecmp(cmd, "SET") == 0 && a && strcasecmp(a, "AJOIN") == 0) {
        if (!u->account[0]) say(u->nick, "You must IDENTIFY first");
        else if (!b) say(u->nick, "Syntax: SET AJOIN <#channel[,#channel...]> | SET AJOIN OFF");
        else cmd_set_ajoin(u, strcasecmp(b, "OFF") == 0 ? b : svc_skip_words(text, 2)); /* "#a #b" as well as "#a,#b" */
    } else if (strcasecmp(cmd, "SET") == 0 && a && strcasecmp(a, "AUTOOP") == 0) {
        if (!u->account[0]) say(u->nick, "You must IDENTIFY first");
        else if (!b) sayf(u->nick, "Auto-op is %s. Syntax: SET AUTOOP ON|OFF", ns_autoop(u->account) ? "on" : "off");
        else cmd_set_autoop(u, b);
    } else if (strcasecmp(cmd, "SET") == 0 && a && strcasecmp(a, "NEVEROP") == 0) cmd_set_refuse(u, NS_NEVEROP, b);
    else if (strcasecmp(cmd, "SET") == 0 && a && strcasecmp(a, "NEVERGROUP") == 0) cmd_set_refuse(u, NS_NEVERGROUP, b);
    else if (strcasecmp(cmd, "SET") == 0 && a && strcasecmp(a, "PROTECT") == 0) {
        if (!u->account[0]) say(u->nick, "You must IDENTIFY first");
        else if (!b) sayf(u->nick, "Nick protection is %s. Syntax: SET PROTECT ON|OFF", is_protected(u->account) ? "on" : "off");
        else cmd_set_protect(u, b);
    } else if (strcasecmp(cmd, "SET") == 0 && a && strcasecmp(a, "ACCOUNTNAME") == 0) {
        if (!u->account[0]) say(u->nick, "You must IDENTIFY first");
        else if (!b) say(u->nick, "Syntax: SET ACCOUNTNAME <one of your grouped nicks>");
        else cmd_set_accountname(u, b);
    } else if (strcasecmp(cmd, "SET") == 0 && a && strcasecmp(a, "GREET") == 0) {
        const char *now = u->account[0] ? cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(accounts_record(&g_acc, u->account), "greet")) : NULL;
        if (!u->account[0]) say(u->nick, "You must IDENTIFY first");
        else if (!b) sayf(u->nick, "%s%s. Syntax: SET GREET <text>, or SET GREET OFF", now ? "Your greet: " : "You have no greet", now ? now : "");
        else cmd_set_greet(u, svc_skip_words(text, 2));
    } else if (strcasecmp(cmd, "SET") == 0 && a && strcasecmp(a, "ALWAYS-ON") == 0) {
        if (!u->account[0]) say(u->nick, "You must IDENTIFY first");
        else if (!b) sayf(u->nick, "Always-on is %s. Syntax: SET ALWAYS-ON ON|OFF", accounts_always_on(&g_acc, u->account) && C.always_on ? "on" : "off");
        else cmd_set_always_on(u, b);
    } else if (strcasecmp(cmd, "VERIFY") == 0) {
        if (!a) say(u->nick, "Syntax: VERIFY [account] <code>");
        else if (!u->account[0]) { /* a registration waiting for its email: VERIFY <code> (as that nick) or VERIFY <account> <code> */
            const char *name = NULL, *why = activate(b ? a : u->nick, b ? b : a, u->ip, &name);
            if (why) say(u->nick, why);
            else if (strcasecmp(name, u->nick) == 0) {
                char keep[64];
                snprintf(keep, sizeof keep, "%s", name);
                login(u->uid, keep);
                sayf(u->nick, "Email verified -- account %s is active and you are logged in", keep);
                last_login_note(u);
            } else sayf(u->nick, "Email verified -- account %s is active. Log in with /msg %s IDENTIFY %s <password>", name, C.nick, name);
        } else if (fail_throttled(u->ip)) say(u->nick, "Too many attempts -- wait a minute");
        else if (accounts_check_verify(&g_acc, u->account, b ? b : a)) say(u->nick, "Email verified");
        else { fail_record(u->ip); say(u->nick, "That code is wrong or has expired"); }
    } else if (strcasecmp(cmd, "DROP") == 0) {
        if (!u->account[0]) say(u->nick, "You must IDENTIFY first");
        else if (!a) say(u->nick, "Syntax: DROP <password> -- permanently deletes your account");
        else if (fail_throttled(u->ip)) say(u->nick, "Too many failed attempts -- wait a minute");
        else if (!check_password(u->account, a)) { fail_record(u->ip); say(u->nick, "Password incorrect -- account NOT dropped"); }
        else {
            char account[64];
            snprintf(account, sizeof account, "%s", u->account);
            logout_all(account);
            accounts_drop(&g_acc, account);
            cs_account_dropped(account);
            say(u->nick, "Your account has been dropped");
            log_info("nickserv", "account %s dropped by %s", account, u->nick);
        }
    } else if (strcasecmp(cmd, "GROUP") == 0) {
        if (!u->account[0]) say(u->nick, "You must IDENTIFY first");
        else if (accounts_group_add(&g_acc, u->account, u->nick) != 0) say(u->nick, "That nick is already registered/grouped, or your group is full (10 nicks)");
        else sayf(u->nick, "%s is now part of account %s", u->nick, u->account);
    } else if (strcasecmp(cmd, "UNGROUP") == 0) {
        if (!u->account[0]) say(u->nick, "You must IDENTIFY first");
        else if (!a || accounts_group_del(&g_acc, u->account, a) != 0) say(u->nick, a ? "That is not a nick in your group (INFO lists them)" : "Syntax: UNGROUP <nick> (a nick in your group)");
        else say(u->nick, "Nick removed from your account");
    } else if (strcasecmp(cmd, "SET") == 0) say(u->nick, "Syntax: SET PASSWORD|EMAIL|AJOIN|AUTOOP|NEVEROP|NEVERGROUP|PROTECT|GREET|ALWAYS-ON|ACCOUNTNAME <value> -- HELP SET explains each");
    else say(u->nick, "Unknown command -- /msg NickServ HELP");
    OPENSSL_cleanse(buf, sizeof buf);
    return 1;
}
