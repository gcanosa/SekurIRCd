/* SekurIRCd services: one process hosting ChanServ (this file: the link, config, main loop and the channel service),
 * NickServ (nickserv.c, the account service), MemoServ (memoserv.c, memos), GroupServ (groupserv.c, groups of
 * accounts), HostServ (hostserv.c, vhosts) and BotServ (botserv.c, channel bots). Built as bin/services.
 *
 * ChanServ -- channel-registration service.
 *
 * A completely separate process from sekurircd itself (ported from
 * services/chanserv.py): it dials the ircd's [links] hub listener as a
 * leaf, authenticates, introduces one bot nick, and answers PRIVMSGs
 * addressed to it. Nothing in the ircd core is aware this is "services"
 * rather than another node -- see src/link.h's protocol doc. Only
 * sekurircd's `proto`/`crypto` primitives are reused (no server/network
 * internals), same design rule as the Python original.
 *
 * Command set: REGISTER, IDENTIFY, DROP, JOIN/PART (GUARD), SETPASS,
 * TOPIC, TOPICAPPEND/TOPICPREPEND/TOPICSWAP, TOPICLOCK, INFO, ACCESS, SUCCESSOR, AKICK, SET (MLOCK/DESC/URL/ENTRYMSG),
 * HELP. REGISTER's "must hold ops" check and IDENTIFY/ACCESS's op-grants
 * ride two small link-protocol extensions (WHOISCHAN query, trusted
 * JOIN/PART/MODE/KICK) -- see src/link.h and src/link.c's `lc->service`
 * branch for the hub side.
 */
#include "svc.h"
#include "../src/crypto.h"
#include "../src/log.h"
#include "../src/proto.h"
#include "../src/vendor/cJSON.h"
#include "../src/tomlx.h"
#include "../src/vendor/uthash.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <openssl/crypto.h>
#include <errno.h>
#include <limits.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h> /* struct timeval: Linux and the BSDs don't get it through the others */
#include <time.h>
#include <unistd.h>

#define CHANSERV_VERSION SERVICES_VERSION
#define RBUF_SZ 8192
#define SBUF_SZ (64 * 1024)
#define MLOCK_LETTERS "niptsm"
#define MAX_LIST_ENTRIES 100 /* per-channel ACCESS / AKICK cap */
#define AKICK_REASON 200

typedef struct {
    char link_host[256];
    int link_port;
    char link_name[128];
    char link_password[256];
    svc_tls_cfg_t link_tls; /* [link] tls / fingerprint / ca_file / cert / key: services on another machine than the hub */
    char nick[64];
    char user[64];
    char host[256];
    char realname[256];
    char storage_path[512];
    int backup_count;
    int expire_days; /* drop a registration unused this long (0 = never) */
    int max_channels; /* channels one account may found (0 = no limit; services admins: none) */
    char founder_mode; /* 'o' (default) or 'q': the rank the founder gets */
} app_cfg_t;

static volatile sig_atomic_t g_term = 0, g_hup = 0;
static void on_term(int sig) { (void)sig; g_term = 1; }
static void on_hup(int sig) { (void)sig; g_hup = 1; }
static const char *g_config_path;
static void services_rehash(void);

/* --- tiny services.toml loader (schema is small; not worth reusing config.c,
 * which is ircd-specific and lives in a different translation unit tree) --- */

/* Resolve `rel` against the directory `base_path` (a file path) lives in --
 * same convention as sekurircd's own config.c (resolve_against_config_dir),
 * so [storage] path in services.toml can be a plain relative filename that
 * always means "next to this config file", regardless of the daemon's cwd. */
static void resolve_against_dir(const char *base_path, const char *rel, char *out, size_t outsz) {
    /* Callers pass the same buffer as `rel` and `out`; snprintf with overlapping
     * source and destination is undefined behaviour, so bail out when it's absolute/empty. */
    if (rel[0] == '\0' || rel[0] == '/') { if (out != rel) snprintf(out, outsz, "%s", rel); return; }
    const char *slash = strrchr(base_path, '/');
    char resolved[512];
    if (!slash) snprintf(resolved, sizeof resolved, "%s", rel);
    else {
        size_t dirlen = (size_t)(slash - base_path);
        if (dirlen >= sizeof resolved) dirlen = sizeof resolved - 1;
        char dir[512];
        memcpy(dir, base_path, dirlen);
        dir[dirlen] = '\0';
        snprintf(resolved, sizeof resolved, "%s/%s", dir, rel);
    }
    snprintf(out, outsz, "%s", resolved);
}

static void toml_str(toml_node_t *tab, const char *key, const char *def, char *out, size_t outsz) {
    if (tab && tx_get(tab, key)) {
        toml_node_t *d = tx_string(tab, key);
        if (d) { snprintf(out, outsz, "%s", d->u.s); return; }
    }
    /* Callers pass the same buffer as both `def` and `out` (the field's
     * current value doubles as its default), and snprintf with overlapping
     * source and destination is undefined behaviour. */
    if (out != def) snprintf(out, outsz, "%s", def);
}
static int toml_int(toml_node_t *tab, const char *key, int def) {
    if (tab && tx_get(tab, key)) {
        toml_node_t *d = tx_int(tab, key);
        if (d && d->u.int64 >= INT_MIN && d->u.int64 <= INT_MAX) return (int)d->u.int64; /* out of range: keep the default rather than wrap */
    }
    return def;
}

static int load_app_config(const char *path, app_cfg_t *cfg, char *errbuf, size_t errbufsz) {
    memset(cfg, 0, sizeof *cfg);
    snprintf(cfg->link_host, sizeof cfg->link_host, "127.0.0.1");
    cfg->link_port = 7000;
    snprintf(cfg->nick, sizeof cfg->nick, "ChanServ");
    snprintf(cfg->user, sizeof cfg->user, "ChanServ");
    snprintf(cfg->host, sizeof cfg->host, "services.sekurircd.local");
    snprintf(cfg->realname, sizeof cfg->realname, "Channel Registration Service");
    snprintf(cfg->storage_path, sizeof cfg->storage_path, "chanserv.json");
    cfg->backup_count = 5;

    FILE *fp = fopen(path, "rb");
    if (!fp) { snprintf(errbuf, errbufsz, "config file not found: %s", path); return -1; }
    toml_result_t res = toml_parse_file(fp);
    fclose(fp);
    if (!res.ok) { snprintf(errbuf, errbufsz, "invalid TOML in %s: %s", path, res.errmsg); toml_free(res); return -1; }
    toml_node_t *raw = &res.toptab;

    toml_node_t *link = tx_table(raw, "link");
    toml_str(link, "host", cfg->link_host, cfg->link_host, sizeof cfg->link_host);
    cfg->link_port = toml_int(link, "port", cfg->link_port);
    toml_str(link, "name", "", cfg->link_name, sizeof cfg->link_name);
    toml_str(link, "password", "", cfg->link_password, sizeof cfg->link_password);
    { /* TLS to the hub; off unless asked, so an existing install links exactly as before */
        toml_node_t *on = tx_bool(link, "tls");
        cfg->link_tls.enabled = on && on->u.boolean;
        toml_node_t *req = tx_bool(link, "require_tls");
        cfg->link_tls.require = req && req->u.boolean;
        char fp[160] = "", rel[512];
        toml_str(link, "fingerprint", "", fp, sizeof fp);
        if (fp[0] && crypto_parse_fingerprint(fp, cfg->link_tls.fingerprint, sizeof cfg->link_tls.fingerprint) != 0) {
            snprintf(errbuf, errbufsz, "[link] fingerprint must be the hub certificate's SHA-256: 64 hex digits, ':' and a \"sha256:\" prefix allowed");
            toml_free(res); return -1;
        }
        char *paths[3] = {cfg->link_tls.ca_file, cfg->link_tls.cert, cfg->link_tls.key};
        const char *keys[3] = {"ca_file", "cert", "key"};
        for (int i = 0; i < 3; i++) {
            rel[0] = '\0';
            toml_str(link, keys[i], "", rel, sizeof rel);
            if (rel[0]) resolve_against_dir(path, rel, paths[i], 512);
        }
        if (!cfg->link_tls.enabled && (cfg->link_tls.fingerprint[0] || cfg->link_tls.ca_file[0] || cfg->link_tls.cert[0])) {
            snprintf(errbuf, errbufsz, "[link] fingerprint / ca_file / cert / key do nothing without tls = true");
            toml_free(res); return -1;
        }
        if (!cfg->link_tls.cert[0] != !cfg->link_tls.key[0]) {
            snprintf(errbuf, errbufsz, "[link] cert and key go together: set both or neither");
            toml_free(res); return -1;
        }
    }

    toml_node_t *cs = tx_table(raw, "chanserv");
    toml_str(cs, "nick", cfg->nick, cfg->nick, sizeof cfg->nick);
    toml_str(cs, "user", cfg->user, cfg->user, sizeof cfg->user);
    toml_str(cs, "host", cfg->host, cfg->host, sizeof cfg->host);
    toml_str(cs, "realname", cfg->realname, cfg->realname, sizeof cfg->realname);
    cfg->founder_mode = 'o';
    { char fm[8] = "o"; toml_str(cs, "founder_mode", fm, fm, sizeof fm); if (strcmp(fm, "q") == 0 || strcmp(fm, "o") == 0) cfg->founder_mode = fm[0]; }
    cfg->expire_days = toml_int(cs, "expire_days", 0);
    if (cfg->expire_days < 0) cfg->expire_days = 0;
    if (cfg->expire_days > 3650) cfg->expire_days = 3650;
    cfg->max_channels = toml_int(cs, "max_channels", 20);

    toml_node_t *st = tx_table(raw, "storage");
    toml_str(st, "path", cfg->storage_path, cfg->storage_path, sizeof cfg->storage_path);
    cfg->backup_count = toml_int(st, "backup_count", cfg->backup_count);
    if (cfg->backup_count < 0) cfg->backup_count = 0; /* a negative count skipped store_load's loop entirely -> empty store -> next save wiped it */
    if (cfg->backup_count > 50) cfg->backup_count = 50; /* each rotation is that many rename()s */
    resolve_against_dir(path, cfg->storage_path, cfg->storage_path, sizeof cfg->storage_path);

    if (ns_config(raw, path, errbuf, errbufsz) != 0 || ms_config(raw, path, errbuf, errbufsz) != 0 || gs_config(raw, path, errbuf, errbufsz) != 0 ||
        hs_config(raw, path, errbuf, errbufsz) != 0 || bs_config(raw, path, errbuf, errbufsz) != 0) {
        toml_free(res);
        return -1;
    }
    toml_free(res);
    if (!cfg->link_name[0] || !cfg->link_password[0]) {
        snprintf(errbuf, errbufsz, "[link] name and password are required");
        return -1;
    }
    if (strpbrk(cfg->link_password, " \t\r\n") || strpbrk(cfg->link_name, " \t\r\n")) {
        snprintf(errbuf, errbufsz, "[link] name and password must not contain whitespace");
        return -1;
    }
    return 0;
}

/* --- channel registration store (cJSON, rotating backups, corruption-safe load) ---
 *
 * Per-channel record: name, pw_hash, registered_at, guard(bool),
 * topiclock(bool), topic(str, TOPICLOCK's last-known-good baseline),
 * access(object: normalized mask -> "v"|"h"|"o"), successor(str, "=account"),
 * akick(array of normalized masks), desc/url/entrymsg(str), mlock(str,
 * argument-free channel-mode letters), access_info/akick_info(see entry_info),
 * suspended(see suspension), noexpire(bool), last_used(num). */

static cJSON *g_store = NULL;
/* Account of whoever sent the PRIVMSG being handled ("" if not logged in): the hub tags forwarded messages with it. */
static char g_from_account[64];
static app_cfg_t g_cfg;

/* Returns 0, or -1 if the live store exists but can't be read -- starting empty
 * would let the next save overwrite every registration. */
static int store_load(void) {
    int live_corrupt = 0;
    for (int gen = 0; gen <= g_cfg.backup_count; gen++) {
        char path[600];
        if (gen == 0) snprintf(path, sizeof path, "%s", g_cfg.storage_path);
        else snprintf(path, sizeof path, "%s.bak%d", g_cfg.storage_path, gen);

        FILE *fp = fopen(path, "rb");
        if (!fp) {
            if (gen == 0 && errno != ENOENT) {
                log_error("chanserv", "cannot read %s: %s -- refusing to start with an empty store", path, strerror(errno));
                return -1;
            }
            continue;
        }
        fseek(fp, 0, SEEK_END);
        long len = ftell(fp);
        fseek(fp, 0, SEEK_SET);
        if (len <= 0) { fclose(fp); continue; }
        char *buf = malloc((size_t)len + 1);
        if (!buf) { fclose(fp); continue; }
        size_t rd = fread(buf, 1, (size_t)len, fp);
        fclose(fp);
        buf[rd] = '\0';
        cJSON *parsed = cJSON_Parse(buf);
        free(buf);
        /* Must be a JSON object -- cJSON_Parse happily accepts `[]`, `"x"`,
         * `null`, etc, and later cJSON_AddItemToObject calls on anything
         * else silently lose every key on the next save, quietly deleting
         * every registration. */
        if (parsed && cJSON_IsObject(parsed)) {
            g_store = parsed;
            if (gen > 0) log_warn("chanserv", "live store was missing/corrupt -- loaded backup %s", path);
            return 0;
        }
        cJSON_Delete(parsed);
        if (gen == 0) live_corrupt = 1;
        log_warn("chanserv", "%s was corrupt (not a JSON object), trying an older backup", path);
    }
    if (live_corrupt) { /* starting empty would overwrite every registration on the next save */
        log_error("chanserv", "%s is corrupt and no backup could be loaded -- refusing to start (fix or restore it; it is left untouched)",
                  g_cfg.storage_path);
        return -1;
    }
    log_info("chanserv", "no existing store found -- starting with zero registered channels");
    g_store = cJSON_CreateObject();
    return 0;
}

/* Backups rotate at most this often -- store_save() can be marked dirty
 * (and store_flush() called) once a second by something as routine as a
 * single TOPICLOCK channel's /TOPIC, so rotating on every flush only ever
 * covered a few seconds of history, and any flush that landed right after a
 * write failure (see below) copied the SAME truncated file into every
 * backup slot in a matter of seconds. */
#define BACKUP_ROTATE_MIN_INTERVAL 300
static time_t g_last_backup_rotate = 0;

/* Returns 1 on a successful write, 0 if it was abandoned (see the comment
 * above the atomic-rename write below) -- store_flush() uses this so a
 * failed write leaves g_store_dirty set and gets retried on the next tick,
 * instead of the failure being silently accepted as "saved". */
static int store_write_now(void) {
    time_t now = time(NULL);
    if (g_cfg.backup_count > 0 && now - g_last_backup_rotate >= BACKUP_ROTATE_MIN_INTERVAL) {
        g_last_backup_rotate = now;
        char oldest[600];
        snprintf(oldest, sizeof oldest, "%s.bak%d", g_cfg.storage_path, g_cfg.backup_count);
        unlink(oldest);
        for (int i = g_cfg.backup_count - 1; i >= 1; i--) {
            char from[600], to[600];
            snprintf(from, sizeof from, "%s.bak%d", g_cfg.storage_path, i);
            snprintf(to, sizeof to, "%s.bak%d", g_cfg.storage_path, i + 1);
            rename(from, to);
        }
        char to1[600];
        snprintf(to1, sizeof to1, "%s.bak1", g_cfg.storage_path);
        FILE *src = fopen(g_cfg.storage_path, "rb");
        if (src) {
            int fd1 = open(to1, O_WRONLY | O_CREAT | O_TRUNC, 0600);
            FILE *dst = fd1 >= 0 ? fdopen(fd1, "wb") : NULL;
            if (dst) {
                char buf[4096];
                size_t n;
                while ((n = fread(buf, 1, sizeof buf, src)) > 0) fwrite(buf, 1, n, dst);
                fclose(dst);
            } else if (fd1 >= 0) close(fd1);
            fclose(src);
        }
    }
    char tmp[600];
    snprintf(tmp, sizeof tmp, "%s.tmp", g_cfg.storage_path);
    /* 0600 (this store holds per-channel scrypt password hashes), fsync
     * before the atomic rename, and the write is abandoned -- keeping the
     * previous good file on disk -- on any error instead of possibly
     * renaming a truncated file over it (e.g. a full disk). */
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return 0;
    FILE *fp = fdopen(fd, "wb");
    if (!fp) { close(fd); return 0; }
    /* One channel per line, printed and written one at a time rather than as one printed copy of the whole store. */
    int ok = 1, first = 1;
    fputc('{', fp);
    for (cJSON *rec = g_store->child; rec; rec = rec->next) {
        char *text = cJSON_PrintUnformatted(rec);
        if (!text) { ok = 0; break; }
        fputs(first ? "\n" : ",\n", fp);
        first = 0;
        json_put_string(fp, rec->string ? rec->string : "");
        fputc(':', fp);
        fputs(text, fp);
        free(text);
    }
    fputs("\n}\n", fp);
    ok = ok && ferror(fp) == 0 && fflush(fp) == 0 && fsync(fd) == 0;
    if (fclose(fp) != 0) ok = 0;
    if (ok && rename(tmp, g_cfg.storage_path) != 0) ok = 0; /* EXDEV/EACCES: report failure so the dirty flag stays set and it retries */
    if (!ok) { unlink(tmp); log_error("chanserv", "failed to write %s -- keeping the previous version on disk", g_cfg.storage_path); }
    return ok;
}

/* Debounced. Every state-changing command used to trigger the whole of
 * store_write_now above -- a backup rotation, a full file copy and a complete
 * cJSON_Print of the store -- including on every /TOPIC in a TOPICLOCK
 * channel. Mark dirty instead; run_session's one-second poll flushes it, and
 * both the reconnect loop and shutdown flush unconditionally, so the worst
 * case is losing under a second of changes to a hard kill (and the rotating
 * backups still cover that). */
static int g_store_dirty = 0;
static void store_save(void) { g_store_dirty = 1; }
static void store_flush(void) {
    if (!g_store_dirty) return;
    /* Only clear dirty on a successful write -- a failed one (full disk,
     * permissions) used to be accepted as "saved" and never retried, so
     * whatever changes it lost stayed lost until the next unrelated write
     * happened to succeed and cover them too. */
    if (store_write_now()) g_store_dirty = 0;
}

/* cJSON objects are linked lists, so a lookup by name scanned every registration -- on each JOIN/TOPIC from the feed.
 * This hash index points at the same records and must be kept in step with g_store: store_add/store_del, and
 * store_index_all after a load. */
struct sidx { char key[128]; cJSON *rec; UT_hash_handle hh; };
static struct sidx *g_store_idx = NULL;

static void store_index_clear(void) {
    struct sidx *e, *tmp;
    HASH_ITER(hh, g_store_idx, e, tmp) { HASH_DEL(g_store_idx, e); free(e); }
}

static void store_index_put(const char *cf, cJSON *rec) {
    struct sidx *e;
    HASH_FIND_STR(g_store_idx, cf, e);
    if (e) return; /* first record wins, same as cJSON_GetObjectItemCaseSensitive */
    if (strlen(cf) >= sizeof e->key || !(e = malloc(sizeof *e))) return;
    snprintf(e->key, sizeof e->key, "%s", cf);
    e->rec = rec;
    HASH_ADD_STR(g_store_idx, key, e);
}

static void store_index_all(void) {
    store_index_clear();
    for (cJSON *rec = g_store->child; rec; rec = rec->next)
        if (rec->string) store_index_put(rec->string, rec);
}

static void store_add(const char *cf, cJSON *rec) {
    cJSON_AddItemToObject(g_store, cf, rec);
    store_index_put(cf, rec);
}

static void store_del(const char *cf) {
    struct sidx *e;
    HASH_FIND_STR(g_store_idx, cf, e);
    if (e) { HASH_DEL(g_store_idx, e); free(e); }
    cJSON_DeleteItemFromObjectCaseSensitive(g_store, cf);
    /* a duplicate key in a hand-edited file: the next one now answers lookups, as it did before the index */
    cJSON *next = cJSON_GetObjectItemCaseSensitive(g_store, cf);
    if (next) store_index_put(cf, next);
}

int cs_registered_count(void) { return (int)HASH_COUNT(g_store_idx); }

static cJSON *store_get(const char *chan) {
    char cf[128];
    irc_casefold(cf, sizeof cf, chan);
    struct sidx *e;
    HASH_FIND_STR(g_store_idx, cf, e);
    return e ? e->rec : NULL;
}

static int rec_bool(cJSON *rec, const char *key) {
    cJSON *v = cJSON_GetObjectItemCaseSensitive(rec, key);
    return v && cJSON_IsBool(v) && cJSON_IsTrue(v);
}
static const char *rec_str(cJSON *rec, const char *key) {
    cJSON *v = cJSON_GetObjectItemCaseSensitive(rec, key);
    return (v && cJSON_IsString(v)) ? v->valuestring : "";
}
static void rec_set_bool(cJSON *rec, const char *key, int val) {
    cJSON_DeleteItemFromObjectCaseSensitive(rec, key);
    cJSON_AddBoolToObject(rec, key, val);
}
static void rec_set_str(cJSON *rec, const char *key, const char *val) {
    cJSON_DeleteItemFromObjectCaseSensitive(rec, key);
    cJSON_AddStringToObject(rec, key, val);
}
static double rec_num(cJSON *rec, const char *key) {
    cJSON *v = cJSON_GetObjectItemCaseSensitive(rec, key);
    return cJSON_IsNumber(v) ? v->valuedouble : 0;
}
static void rec_set_num(cJSON *rec, const char *key, double val) {
    cJSON_DeleteItemFromObjectCaseSensitive(rec, key);
    cJSON_AddNumberToObject(rec, key, val);
}

/* Who put an entry on a list, when and why: "access_info" / "akick_info": {entry: {by, at, reason, until, last}}, beside the list
 * itself, which keeps the form older versions read (so a rollback still enforces all of it). Entries from before this have none.
 * "until": an AKICK for a time (time_sweep). "last": when somebody the ACCESS entry matches was last here (seen_here); there is
 * also a "=account" one for everybody a !group brings in, and for the founder, who has no entry. */
static cJSON *entry_info(cJSON *rec, const char *list, const char *entry) {
    char k[24];
    snprintf(k, sizeof k, "%s_info", list);
    return cJSON_GetObjectItem(cJSON_GetObjectItemCaseSensitive(rec, k), entry);
}
/* `by` NULL = the entry is gone. */
static void entry_info_set(cJSON *rec, const char *list, const char *entry, const char *by, const char *reason) {
    char k[24];
    snprintf(k, sizeof k, "%s_info", list);
    cJSON *all = cJSON_GetObjectItemCaseSensitive(rec, k);
    double last = rec_num(entry_info(rec, list, entry), "last"); /* the entry changes, not who it is about */
    if (all) cJSON_DeleteItemFromObject(all, entry);
    if (!by) return;
    if (!all) { all = cJSON_CreateObject(); cJSON_AddItemToObject(rec, k, all); }
    cJSON *i = cJSON_CreateObject();
    cJSON_AddStringToObject(i, "by", by);
    cJSON_AddNumberToObject(i, "at", (double)time(NULL));
    if (reason && reason[0]) cJSON_AddStringToObject(i, "reason", reason);
    if (last > 0) cJSON_AddNumberToObject(i, "last", last);
    cJSON_AddItemToObject(all, entry, i);
}
static void time_text(double at, const char *fmt, char *out, size_t outsz) {
    time_t t = (time_t)at;
    struct tm tmv;
    gmtime_r(&t, &tmv);
    strftime(out, outsz, fmt, &tmv);
}
static void day_of(double at, char *out, size_t outsz) { time_text(at, "%Y-%m-%d", out, outsz); }
static void minute_of(double at, char *out, size_t outsz) { time_text(at, "%Y-%m-%d %H:%M UTC", out, outsz); }
/* " -- reason (by alice, 2026-12-29; until 2026-12-30 10:00 UTC; last here 2026-12-29)" for a LIST line; "" when nothing is known. */
static const char *entry_note(cJSON *rec, const char *list, const char *entry) {
    static char out[500];
    cJSON *i = entry_info(rec, list, entry);
    char facts[250] = "", when[40];
    out[0] = '\0';
    if (!i) return out;
    const char *why = rec_str(i, "reason");
    if (rec_str(i, "by")[0]) { day_of(rec_num(i, "at"), when, sizeof when); snprintf(facts, sizeof facts, "by %s, %s", rec_str(i, "by"), when); }
    if (rec_num(i, "until") > 0) { minute_of(rec_num(i, "until"), when, sizeof when); snprintf(facts + strlen(facts), sizeof facts - strlen(facts), "%suntil %s", facts[0] ? "; " : "", when); }
    if (rec_num(i, "last") > 0) { day_of(rec_num(i, "last"), when, sizeof when); snprintf(facts + strlen(facts), sizeof facts - strlen(facts), "%slast here %s", facts[0] ? "; " : "", when); }
    snprintf(out, sizeof out, "%s%s%s%s%s", why[0] ? " -- " : "", why, facts[0] ? " (" : "", facts, facts[0] ? ")" : "");
    return out;
}

/* A channel closed by network staff (SUSPEND): {by, reason, at, until (0 = until UNSUSPEND)}, or NULL. ChanServ (or the channel's
 * bot) sits in it with a ban on everybody, nobody's access counts, and it doesn't expire. */
static cJSON *suspension(cJSON *rec) {
    cJSON *s = cJSON_GetObjectItemCaseSensitive(rec, "suspended");
    return cJSON_IsObject(s) ? s : NULL;
}

/* "Suspended by boss on 2026-12-29 until 2026-12-30: reason" */
static void suspension_text(cJSON *s, char *out, size_t outsz) {
    char at[24], until[40] = "";
    day_of(rec_num(s, "at"), at, sizeof at);
    if (rec_num(s, "until") > 0) time_text(rec_num(s, "until"), " until %Y-%m-%d %H:%M UTC", until, sizeof until);
    snprintf(out, outsz, "Suspended by %s on %s%s%s%s", rec_str(s, "by"), at, until, rec_str(s, "reason")[0] ? ": " : "", rec_str(s, "reason"));
}

/* Expand an ACCESS/AKICK mask into a full nick!user@host glob, same three
 * shorthands as upstream's _normalize_access_mask: a bare host, user@host,
 * or an already-full mask. The host component is never optional -- see
 * that function's docstring for why (spoofable-by-nick-grab otherwise).
 *
 * A leading '=' instead means "services account", passed through verbatim
 * (case folded) -- stable across reconnects/host changes, unlike a hostmask,
 * which under host_masking only ever sees a random per-connection cloak
 * (see link.c's SVCJOIN comment). */
/* Returns 0 and fills `out`, or -1 (out untouched) if the host component is
 * missing or a bare "*" -- e.g. "Bob!*@*", which HELP already promises never
 * grants access but which nothing actually enforced: whoever takes the nick
 * "Bob" matched it (and SUCCESSOR/INFO happily advertise which nick to grab). */
static int normalize_mask(const char *mask, char *out, size_t outsz) {
    if (mask[0] == '=') { snprintf(out, outsz, "=%s", mask + 1); return 0; }
    if (mask[0] == '!') { snprintf(out, outsz, "%s", mask); return 0; } /* a GroupServ group: ACCESS only (AKICK/SUCCESSOR refuse it) */
    const char *at = strchr(mask, '@');
    const char *host = at ? at + 1 : mask; /* bare-host form: the whole mask IS the host */
    if (!host[0] || strcmp(host, "*") == 0) return -1;
    if (!at && !strpbrk(mask, ".:/*?")) return -1; /* "bob" is a nick, not a host: *!*@bob would match nobody */
    if (strchr(mask, '!')) { snprintf(out, outsz, "%s", mask); return 0; }
    if (at) { snprintf(out, outsz, "*!%s", mask); return 0; }
    snprintf(out, outsz, "*!*@%s", mask);
    return 0;
}

static int access_level_rank(const char *level) {
    if (strcmp(level, "v") == 0) return 0;
    if (strcmp(level, "h") == 0) return 1;
    if (strcmp(level, "o") == 0) return 2;
    if (strcmp(level, "a") == 0) return 3; /* admin (+a, &) */
    if (strcmp(level, "q") == 0) return 4; /* owner (+q, ~) */
    return -1;
}

/* An account named in a channel setting must exist: whoever registered the free name next would get what it grants.
 * A grouped nick becomes its account, the name logins carry. -1 = refused (and told). */
static void reply(const char *to_nick, const char *text);
static int resolve_account(const char *from_nick, char *name, size_t sz) {
    account_store_t *st = ns_accounts();
    if (!st) return 0; /* no NickServ here to ask */
    const char *own = accounts_owner_of_nick(st, name);
    char m[200];
    if (!own) { snprintf(m, sizeof m, "There is no account called %.*s", irc_cut(name, 60), name); reply(from_nick, m); return -1; }
    snprintf(m, sizeof m, "%s", own);
    snprintf(name, sz, "%s", m);
    return 0;
}

/* NickServ SET NEVEROP: nobody but themselves (and network staff) puts them on an access list or makes them founder. 1 = told so. */
static int refuses_access(const char *from_nick, const char *account) {
    if (strcasecmp(account, g_from_account) == 0 || !ns_refuses(account, NS_NEVEROP)) return 0;
    char m[200];
    snprintf(m, sizeof m, "%.60s doesn't want to be given access to channels (NickServ SET NEVEROP), so only they can change that", account);
    reply(from_nick, m);
    return 1;
}

/* True if an ACCESS/AKICK entry (hostmask, or "=account") matches this join. */
static int entry_matches(const char *entry, const char *nick, const char *user,
                          const char *host, const char *account, int ident_confirmed) {
    if (entry[0] == '=') return account[0] && account[0] != '*' && strcasecmp(entry + 1, account) == 0;
    if (entry[0] == '!') return account[0] && account[0] != '*' && gs_role(entry, account) > 0;
    return irc_mask_match(nick, user, host, entry, ident_confirmed);
}

/* Strongest access level whose mask/account matches, or "" if none. `autolvl` is the strongest one to give without
 * being asked: 0 if every match is a NOAUTO entry (stored as "o noauto"), or the account has NickServ SET AUTOOP OFF. */
static const char *access_level_for(cJSON *rec, const char *nick, const char *user,
                                     const char *host, const char *account, int ident_confirmed, char *autolvl) {
    cJSON *access = cJSON_GetObjectItemCaseSensitive(rec, "access");
    *autolvl = 0;
    if (!access) return "";
    static char best[2];
    int best_rank = -1, auto_rank = ns_autoop(account) ? -1 : 99;
    cJSON *entry;
    cJSON_ArrayForEach(entry, access) {
        if (!cJSON_IsString(entry)) continue;
        if (!entry_matches(entry->string, nick, user, host, account, ident_confirmed)) continue;
        char lv[2] = {entry->valuestring[0], '\0'};
        int r = access_level_rank(lv);
        if (r > best_rank) { best_rank = r; memcpy(best, lv, sizeof best); }
        if (r > auto_rank && !entry->valuestring[1]) { auto_rank = r; *autolvl = lv[0]; }
    }
    return best_rank >= 0 ? best : "";
}

/* Somebody is in the channel, or just left it: the "last here" of the ACCESS entries they match, and of their account. Every ten
 * minutes at most, so joins and parts don't rewrite the store. `user` NULL = only the account is known (a PART shows the cloak). */
static void stamp_entry(cJSON *rec, const char *entry) {
    cJSON *all = cJSON_GetObjectItemCaseSensitive(rec, "access_info"), *i = entry_info(rec, "access", entry);
    double now = (double)time(NULL);
    if (i && now - rec_num(i, "last") < 600) return;
    if (!all) { all = cJSON_CreateObject(); cJSON_AddItemToObject(rec, "access_info", all); }
    if (!i) { i = cJSON_CreateObject(); cJSON_AddItemToObject(all, entry, i); }
    rec_set_num(i, "last", now);
    store_save();
}
static void seen_here(cJSON *rec, const char *nick, const char *user, const char *host, const char *account, int ident_confirmed) {
    int known = account && account[0] && account[0] != '*', theirs = known && strcasecmp(rec_str(rec, "founder"), account) == 0;
    cJSON *e;
    cJSON_ArrayForEach(e, cJSON_GetObjectItemCaseSensitive(rec, "access")) {
        int by_account = e->string[0] == '=' || e->string[0] == '!';
        if (!cJSON_IsString(e) || (by_account ? !known : !user) || !entry_matches(e->string, nick, user, host, known ? account : "", ident_confirmed)) continue;
        stamp_entry(rec, e->string);
        theirs |= by_account;
    }
    char own[70];
    snprintf(own, sizeof own, "=%s", known ? account : "");
    if (theirs) stamp_entry(rec, own);
}

/* Returns the matching AKICK entry (valid until the store's next mutation),
 * or NULL. `out_ban` (if non-NULL, at least 300 bytes) gets that entry
 * translated into a +b-able mask: "=account" -> "a:account" (the ircd's own
 * extban syntax, see channel.c's channel_mask_hit), anything else passed
 * through as-is (already a full nick!user@host glob). */
static void akick_ban(const char *entry, char *out, size_t outsz) { snprintf(out, outsz, "%s%s", entry[0] == '=' ? "a:" : "", entry + (entry[0] == '=')); }
static char nick_level(cJSON *rec, const char *nick, const char *account);
/* AKICK needs level o, so an entry must not reach those at o and above: never the founder, and the others only by their =account,
 * which ADD takes from somebody above them. A mask can't be refused when it is added: that would tell whose address it is. */
static int akick_spares(const char *entry, char level) { return level == 'F' || (level && strchr("oaq", level) && entry[0] != '='); }
static const char *akick_matches(cJSON *rec, const char *nick, const char *user,
                                  const char *host, const char *account, int ident_confirmed,
                                  char *out_ban, size_t out_ban_sz) {
    cJSON *akick = cJSON_GetObjectItemCaseSensitive(rec, "akick");
    if (!akick) return NULL;
    char level = nick_level(rec, nick, account);
    cJSON *m;
    cJSON_ArrayForEach(m, akick) {
        if (!cJSON_IsString(m) || akick_spares(m->valuestring, level) || !entry_matches(m->valuestring, nick, user, host, account, ident_confirmed)) continue;
        if (out_ban) akick_ban(m->valuestring, out_ban, out_ban_sz);
        return m->valuestring;
    }
    return NULL;
}

/* --- link connection to the ircd hub -------------------------------------- */

static int g_fd = -1;
static struct ssl_st *g_ssl; /* the TLS session on g_fd, or NULL for a plain link ([link] tls) */
static int g_refused; /* this session ended with "Services already running" */
static int g_hub_bots, g_hub_cmds; /* what the hub takes (src/link.h): BotServ's bots; SVCMODES, SVCCLEAR and UNMUTE */
static char g_rbuf[RBUF_SZ];
static size_t g_rbuf_len = 0;
static char g_sbuf[SBUF_SZ];
static size_t g_sbuf_len = 0;
static time_t g_last_activity = 0;

static void flush_sbuf(void);
static void queue_line(const char *line) {
    size_t len = strlen(line);
    if (g_fd >= 0 && g_sbuf_len + len + 2 >= sizeof g_sbuf) flush_sbuf(); /* a session's first burst: every bot and every channel */
    if (g_sbuf_len + len + 2 >= sizeof g_sbuf) return; /* sendq overflow: drop */
    memcpy(g_sbuf + g_sbuf_len, line, len);
    g_sbuf_len += len;
    g_sbuf[g_sbuf_len++] = '\r';
    g_sbuf[g_sbuf_len++] = '\n';
}

void svc_queue_line(const char *line) { queue_line(line); }

long svc_duration(const char *w) {
    if (!w || !*w) return 0;
    int plus = *w == '+';
    long secs = irc_parse_duration(w + plus), most = 3650L * 86400;
    if (secs <= 0 || (!plus && isdigit((unsigned char)w[strlen(w) - 1]))) return 0;
    return secs > most ? most : secs;
}

void svc_toml_str(toml_node_t *t, const char *k, char *out, size_t outsz) {
    toml_node_t *d = t ? tx_string(t, k) : NULL;
    if (d) snprintf(out, outsz, "%s", d->u.s);
}

/* The time `*text` starts with ("+2h flooding"), taken off it: its seconds, 0 = there is none. */
long svc_take_time(const char **text) {
    char w[24];
    *text += strspn(*text, " ");
    size_t n = strcspn(*text, " ");
    if (n >= sizeof w) return 0;
    snprintf(w, sizeof w, "%.*s", (int)n, *text);
    long secs = svc_duration(w);
    if (secs) *text += n + strspn(*text + n, " ");
    return secs;
}

/* "2 hours", "90 minutes": seconds, rounded up to minutes as the server's timed bans are. */
static void span_text(long secs, char *out, size_t outsz) {
    static const struct { long secs; const char *name; } U[] = {{86400, "day"}, {3600, "hour"}, {60, "minute"}};
    secs = (secs + 59) / 60 * 60;
    int i = 0;
    while (i < 2 && secs % U[i].secs) i++;
    snprintf(out, outsz, "%ld %s%s", secs / U[i].secs, U[i].name, secs == U[i].secs ? "" : "s");
}

const char *svc_skip_words(const char *s, int n) {
    while (*s == ' ') s++;
    while (n-- > 0) { while (*s && *s != ' ') s++; while (*s == ' ') s++; }
    return s;
}

static ssize_t link_read(void *buf, size_t len) { return g_ssl ? svc_tls_read(g_ssl, buf, len) : read(g_fd, buf, len); }
static ssize_t link_write(const void *buf, size_t len) { return g_ssl ? svc_tls_write(g_ssl, buf, len) : write(g_fd, buf, len); }
static void link_close(void) {
    svc_tls_close(g_ssl);
    g_ssl = NULL;
    if (g_fd >= 0) close(g_fd);
    g_fd = -1;
}

static void flush_sbuf(void) {
    /* Bounded by wall-clock time, not iteration count: if the hub stops
     * reading, this used to loop on EAGAIN + poll(1000) forever, ignoring
     * g_term and the 240s keepalive timeout entirely -- SIGTERM (a normal
     * `--stop` or service restart) never actually stopped the daemon while
     * a write was stuck. */
    time_t deadline = time(NULL) + 5;
    while (g_sbuf_len > 0 && !g_term && time(NULL) < deadline) {
        ssize_t n = link_write(g_sbuf, g_sbuf_len);
        if (n > 0) {
            memmove(g_sbuf, g_sbuf + n, g_sbuf_len - (size_t)n);
            g_sbuf_len -= (size_t)n;
        } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            struct pollfd pfd = {.fd = g_fd, .events = POLLOUT};
            poll(&pfd, 1, 200);
        } else {
            break; /* connection is gone; the read side will notice and reconnect */
        }
    }
}

/* --- who speaks for a channel ---
 * One service sits in a channel: its BotServ bot (record field "bot") when it has one, else ChanServ if GUARD is on. Every line
 * about the channel goes out under that name (Anope's WhoSends), and what either of them does is "ours". */
static int sits(cJSON *rec) { return rec_bool(rec, "guard") || suspension(rec) || (rec_str(rec, "bot")[0] && bs_enabled()); }
static void cs_prefix(char *out, size_t outsz) { irc_prefix_for(out, outsz, g_cfg.nick, g_cfg.user, g_cfg.host); }
static void actor_prefix(const char *chan, char *out, size_t outsz) {
    cJSON *rec = store_get(chan);
    if (!rec || !bs_prefix(rec_str(rec, "bot"), out, outsz)) cs_prefix(out, outsz);
}
static int is_ours(cJSON *rec, const char *nick) {
    return strcasecmp(nick, g_cfg.nick) == 0 || (rec && bs_enabled() && strcasecmp(nick, rec_str(rec, "bot")) == 0);
}

/* The channel whose fantasy command (BotServ: "!op bob" typed in it) is being handled, "" = a /msg. Its answers come from the
 * channel's bot, and the last word is never tried as the channel password. */
static char g_fantasy[128];

static void notice_as(const char *prefix, const char *to_nick, const char *text) {
    char line[IRC_LINE_SZ];
    irc_build(line, sizeof line, NULL, 0, prefix, "NOTICE", (const char *[]){to_nick}, 1, text);
    queue_line(line);
}
/* What everyone in the channel sees happen needs no notice to whoever typed the fantasy command there. */
static void reply_seen(const char *to_nick, const char *text) { if (!g_fantasy[0]) reply(to_nick, text); }

static void reply(const char *to_nick, const char *text) {
    char prefix[320];
    if (g_fantasy[0]) actor_prefix(g_fantasy, prefix, sizeof prefix); else cs_prefix(prefix, sizeof prefix);
    notice_as(prefix, to_nick, text);
}

static void wire_join(const char *chan) {
    char prefix[320];
    actor_prefix(chan, prefix, sizeof prefix);
    char line[300];
    const char *p[] = {chan};
    irc_build(line, sizeof line, NULL, 0, prefix, "JOIN", p, 1, NULL);
    queue_line(line);
}
static void wire_part_as(const char *prefix, const char *chan, const char *reason) {
    char line[500];
    irc_build(line, sizeof line, NULL, 0, prefix, "PART", (const char *[]){chan}, 1, reason);
    queue_line(line);
}
static void wire_part(const char *chan) {
    char prefix[320];
    actor_prefix(chan, prefix, sizeof prefix);
    wire_part_as(prefix, chan, NULL);
}
static void wire_mode(const char *chan, const char *modestring, const char *arg) {
    char prefix[320];
    actor_prefix(chan, prefix, sizeof prefix);
    char line[400];
    const char *p[3] = {chan, modestring, arg};
    irc_build(line, sizeof line, NULL, 0, prefix, "MODE", p, arg ? 3 : 2, NULL);
    queue_line(line);
}
/* One MODE line with several arguments ("+kl key 5"); `args` is the space-separated argument string (or NULL). */
static void wire_mode_args(const char *chan, const char *modestring, const char *args) {
    char prefix[320];
    actor_prefix(chan, prefix, sizeof prefix);
    char line[700];
    snprintf(line, sizeof line, ":%s MODE %s %s%s%s", prefix, chan, modestring, args && args[0] ? " " : "", args ? args : "");
    queue_line(line);
}
static void wire_topic(const char *chan, const char *topic) {
    char prefix[320];
    actor_prefix(chan, prefix, sizeof prefix);
    char line[600];
    const char *p[] = {chan};
    irc_build(line, sizeof line, NULL, 0, prefix, "TOPIC", p, 1, topic);
    queue_line(line);
}
static void wire_kick(const char *chan, const char *target, const char *reason) {
    char prefix[320];
    actor_prefix(chan, prefix, sizeof prefix);
    char line[500];
    const char *p[] = {chan, target};
    irc_build(line, sizeof line, NULL, 0, prefix, "KICK", p, 2, reason);
    queue_line(line);
}
static void wire_whoischan(const char *chan, const char *nick) {
    char line[300];
    const char *p[] = {chan, nick};
    irc_build(line, sizeof line, NULL, 0, NULL, "WHOISCHAN", p, 2, NULL);
    queue_line(line);
}
static void wire_svcmembers(const char *chan) {
    char line[300];
    const char *p[] = {chan};
    irc_build(line, sizeof line, NULL, 0, NULL, "SVCMEMBERS", p, 1, NULL);
    queue_line(line);
}
/* SVCMEMBERS <chan> <nick>: one member's identity and ranks (SECUREOPS vetting a +o). */
static void wire_svcmember_one(const char *chan, const char *nick) {
    char line[300];
    irc_build(line, sizeof line, NULL, 0, NULL, "SVCMEMBERS", (const char *[]){chan, nick}, 2, NULL);
    queue_line(line);
}
/* SVCMEMBERS <chan> * SYNC: ChanServ just (re)linked -- the full sweep, flagged if the channel is a takeover. */
static void wire_svcmembers_sync(const char *chan) {
    char line[300];
    irc_build(line, sizeof line, NULL, 0, NULL, "SVCMEMBERS", (const char *[]){chan, "*", "SYNC"}, 3, NULL);
    queue_line(line);
}
/* The channel back to the server's default modes, with empty ban / exception / invite lists. */
static void wire_svcreset(const char *chan) {
    char line[300];
    irc_build(line, sizeof line, NULL, 0, NULL, "SVCRESET", (const char *[]){chan}, 1, NULL);
    queue_line(line);
}
static void wire_invite(const char *chan, const char *nick) {
    char line[600], prefix[320];
    const char *p[] = {chan, nick};
    actor_prefix(chan, prefix, sizeof prefix);
    irc_build(line, sizeof line, NULL, 0, prefix, "INVITE", p, 2, NULL);
    queue_line(line);
}
/* UNBAN, or UNMUTE. Not `all`: only what is on the host everybody sees, or the account. */
static void wire_unban(const char *verb, const char *chan, const char *nick, int all) {
    char line[600], prefix[320];
    const char *p[] = {chan, nick, "VISIBLE"};
    actor_prefix(chan, prefix, sizeof prefix);
    irc_build(line, sizeof line, NULL, 0, prefix, verb, p, all ? 2 : 3, NULL);
    queue_line(line);
}
/* SVCCLEAR <chan> BANS, or USERS <nick who stays> :<reason> */
static void wire_clear(const char *chan, const char *what, const char *stays, const char *reason) {
    char line[700], prefix[320];
    actor_prefix(chan, prefix, sizeof prefix);
    irc_build(line, sizeof line, NULL, 0, prefix, "SVCCLEAR", (const char *[]){chan, what, stays}, stays ? 3 : 2, reason);
    queue_line(line);
}
static int hub_can(const char *from_nick) {
    if (!g_hub_cmds) reply(from_nick, "The server services are linked to runs an older version, which can't do that yet.");
    return g_hub_cmds;
}

/* --- commands --------------------------------------------------------------- */

/* The services log: who (nick and account) had ChanServ do what. What it does shows in the channel under its own name. */
static void audit(const char *nick, const char *chan, const char *fmt, ...) __attribute__((format(printf, 3, 4)));
static void audit(const char *nick, const char *chan, const char *fmt, ...) {
    char what[600];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(what, sizeof what, fmt, ap);
    va_end(ap);
    log_info("chanserv", "%s: %s (%s%s) %s", chan, nick, g_from_account[0] ? "account " : "not logged in", g_from_account, what);
}

/* Checks the channel is registered and `password` matches; on failure,
 * replies the reason and returns NULL. Shared by every password-gated
 * command below (same role as chanserv.py's ChanServ.check_password). */
/* Failed-password cooldown per nick: each scrypt verify is ~30ms of this
 * single-threaded daemon, so unthrottled guessing is both a brute-force and
 * a CPU-pinning DoS.
 * ponytail: keyed by nick (a nick change evades it); key by account/IP if
 * that's ever seen in practice. */
#define FAIL_SLOTS 64
#define FAIL_COOLDOWN 3
typedef struct { char nick[64]; time_t until; } fail_t;
static fail_t g_fails[FAIL_SLOTS];
/* Trailing-word password guesses by users already on the access list (see authorize): a cooldown of their own, so a
 * missed guess -- usually just the command's last word -- never trips the "too many failed attempts" of a real one. */
static fail_t g_guesses[FAIL_SLOTS];

static int fail_slot_in(fail_t *g_fails, const char *nick, int create) {
    char cf[64];
    irc_casefold(cf, sizeof cf, nick);
    time_t now = time(NULL);
    int free_slot = -1;
    for (int i = 0; i < FAIL_SLOTS; i++) {
        if (g_fails[i].until > now && strcmp(g_fails[i].nick, cf) == 0) return i;
        if (g_fails[i].until <= now && free_slot < 0) free_slot = i;
    }
    if (!create) return -1;
    if (free_slot < 0) free_slot = (int)(now % FAIL_SLOTS); /* table full: evict something */
    snprintf(g_fails[free_slot].nick, sizeof g_fails[0].nick, "%s", cf);
    return free_slot;
}
static int fail_slot(const char *nick, int create) { return fail_slot_in(g_fails, nick, create); }

static void touch_last_used(cJSON *rec);
/* `fail_msg`: the reply on a wrong password (NULL = "Password incorrect."). */
static cJSON *check_password(const char *from_nick, const char *chan, const char *password, const char *fail_msg) {
    cJSON *rec = store_get(chan);
    if (!rec) { reply(from_nick, "That channel isn't registered."); return NULL; }
    if (fail_slot(from_nick, 0) >= 0) {
        reply(from_nick, "Too many failed password attempts -- wait a few seconds and try again.");
        return NULL;
    }
    const char *hash = rec_str(rec, "pw_hash");
    /* "*" instead of the password: accepted for the founder ACCOUNT (SET FOUNDER) -- no password to type or leak. */
    int founder_ok = 0;
    if (strcmp(password, "*") == 0) {
        const char *fa = rec_str(rec, "founder");
        founder_ok = fa[0] && g_from_account[0] && strcasecmp(fa, g_from_account) == 0;
    }
    if (!founder_ok && (!hash[0] || !crypto_verify_password(password, hash))) {
        g_fails[fail_slot(from_nick, 1)].until = time(NULL) + FAIL_COOLDOWN;
        reply(from_nick, fail_msg ? fail_msg : "Password incorrect.");
        log_warn("chanserv", "failed password for %s from %s", chan, from_nick);
        return NULL;
    }
    touch_last_used(rec);
    return rec;
}

/* A successful password check, an account-authorized command, or someone on the access list joining or being there is "the
 * channel is still in use" for expiry purposes. Refreshed at most hourly so routine commands don't dirty the store. */
static void touch_last_used(cJSON *rec) {
    cJSON *lu = cJSON_GetObjectItemCaseSensitive(rec, "last_used");
    time_t now = time(NULL);
    if (!cJSON_IsNumber(lu) || now - (time_t)lu->valuedouble > 3600) {
        cJSON_DeleteItemFromObjectCaseSensitive(rec, "last_used");
        cJSON_AddNumberToObject(rec, "last_used", (double)now);
        store_save();
    }
}

/* MLOCK: (re)assert the locked flag modes on the ircd. */
/* Extended MLOCK. A record keeps: "mlock" (flag letters forced ON), "mlock_off" (letters forced OFF, k l f j L allowed),
 * and the parameters for the ON parameter modes: mlock_key / mlock_limit / mlock_flood / mlock_jt / mlock_redirect. */
#define MLOCK_FLAGS "nimpstzCNPQSTVROMcDuGK"
static const struct { char letter; const char *field; } MLOCK_PARAMS[] = {
    {'k', "mlock_key"}, {'l', "mlock_limit"}, {'f', "mlock_flood"}, {'j', "mlock_jt"}, {'L', "mlock_redirect"},
};
#define N_MLOCK_PARAMS (int)(sizeof MLOCK_PARAMS / sizeof MLOCK_PARAMS[0])

/* `on` and `off`: letters; `params`: one per MLOCK_PARAMS letter, "" = not that one. */
static void wire_modes(const char *chan, const char *on, const char *off, const char *const params[N_MLOCK_PARAMS]) {
    char modes[64] = "", args[300] = "";
    size_t mp = 0;
    int any_on = on[0] != '\0';
    for (int i = 0; i < N_MLOCK_PARAMS; i++) if (params[i][0]) any_on = 1;
    if (any_on) {
        modes[mp++] = '+';
        for (const char *c = on; *c && mp < sizeof modes - 8; c++) modes[mp++] = *c;
        for (int i = 0; i < N_MLOCK_PARAMS; i++) {
            if (!params[i][0]) continue;
            modes[mp++] = MLOCK_PARAMS[i].letter;
            strncat(args, args[0] ? " " : "", sizeof args - strlen(args) - 1);
            strncat(args, params[i], sizeof args - strlen(args) - 1);
        }
    }
    if (off[0]) {
        modes[mp++] = '-';
        for (const char *c = off; *c && mp < sizeof modes - 2; c++) {
            modes[mp++] = *c;
            if (*c == 'k') { strncat(args, args[0] ? " " : "", sizeof args - strlen(args) - 1); strncat(args, "*", sizeof args - strlen(args) - 1); } /* -k wants an argument; any value */
        }
    }
    modes[mp] = '\0';
    if (mp) wire_mode_args(chan, modes, args);
}

static void apply_mlock(cJSON *rec, const char *chan) {
    const char *params[N_MLOCK_PARAMS];
    for (int i = 0; i < N_MLOCK_PARAMS; i++) params[i] = rec_str(rec, MLOCK_PARAMS[i].field);
    wire_modes(chan, rec_str(rec, "mlock"), rec_str(rec, "mlock_off"), params);
}

/* Sessions that IDENTIFY'd (or REGISTERed) successfully
 * -- ported from Python's ChanServ.identified: (casefolded chan, casefolded
 * nick) pairs, cleared on QUIT, migrated on NICK. Not persisted to the JSON
 * store -- matches real ChanServ semantics ("repeat IDENTIFY every
 * reconnect").
 *
 * QUIT/NICK for a member only ever reaches this daemon for a channel it is
 * GUARD-joined to (see link.c's `lc->service` doc comment) -- but REGISTER
 * and IDENTIFY both mark_identified() unconditionally, regardless of GUARD.
 * So for a never-GUARDed channel an entry can outlive its session when no
 * QUIT arrives to clear it. IDENTIFIED_TTL bounds that: an entry older
 * than the TTL is treated as gone (and opportunistically pruned), same
 * practical effect as the "have to reidentify eventually" model every real
 * ChanServ already presents to users, just on a timer instead of only on a
 * QUIT this daemon happens to observe.
 * ponytail: capped at MAX_IDENTIFIED, oldest untouched entries are evicted
 * past that -- bump it if a real deployment ever needs more. */
#define MAX_IDENTIFIED 256
#define IDENTIFIED_TTL (6 * 3600) /* 6h */
static struct { char chan[128]; char nick[64]; time_t at; } g_identified[MAX_IDENTIFIED];
static int g_n_identified;

/* Drops every entry older than IDENTIFIED_TTL. O(n), called from the few
 * paths that read the table -- n is capped at MAX_IDENTIFIED (256), so this
 * is cheap even on every PRIVMSG to ChanServ. */
static void prune_identified(void) {
    time_t now = time(NULL);
    int w = 0;
    for (int i = 0; i < g_n_identified; i++)
        if (now - g_identified[i].at < IDENTIFIED_TTL) g_identified[w++] = g_identified[i];
    g_n_identified = w;
}

static int is_identified(const char *chan, const char *nick) {
    prune_identified();
    char cf_c[128], cf_n[64];
    irc_casefold(cf_c, sizeof cf_c, chan);
    irc_casefold(cf_n, sizeof cf_n, nick);
    for (int i = 0; i < g_n_identified; i++)
        if (strcmp(g_identified[i].chan, cf_c) == 0 && strcmp(g_identified[i].nick, cf_n) == 0) return 1;
    return 0;
}

static void mark_identified(const char *chan, const char *nick) {
    if (is_identified(chan, nick)) return; /* already prunes */
    if (g_n_identified >= MAX_IDENTIFIED) {
        /* Table full: evict the oldest entry instead of silently dropping
         * this one. Without this, once 256 (chan, nick) pairs were live --
         * easily reached over a long uptime, or by anyone registering ~256
         * throwaway channels -- no further IDENTIFY was ever remembered. */
        memmove(&g_identified[0], &g_identified[1], (size_t)(MAX_IDENTIFIED - 1) * sizeof g_identified[0]);
        g_n_identified = MAX_IDENTIFIED - 1;
    }
    irc_casefold(g_identified[g_n_identified].chan, sizeof g_identified[0].chan, chan);
    irc_casefold(g_identified[g_n_identified].nick, sizeof g_identified[0].nick, nick);
    g_identified[g_n_identified].at = time(NULL);
    g_n_identified++;
}

/* DROP: nothing should still read as "identified" for a channel that no
 * longer exists -- a stale entry from before this daemon reset (or simply
 * never got a QUIT for, see is_identified's doc) would otherwise linger
 * forever and could confuse a future re-registration of the same name. */
static void clear_identified_chan(const char *chan) {
    char cf_c[128];
    irc_casefold(cf_c, sizeof cf_c, chan);
    int w = 0;
    for (int i = 0; i < g_n_identified; i++)
        if (strcmp(g_identified[i].chan, cf_c) != 0) g_identified[w++] = g_identified[i];
    g_n_identified = w;
}

/* Nicks ChanServ itself opped on JOIN because of an ACCESS entry (or the founder account) this session -- SECUREOPS
 * leaves those alone. Same shape and lifetime as the identified table above (cleared on QUIT, migrated on NICK). */
#define MAX_GRANTED 256
static struct { char chan[128]; char nick[64]; } g_granted[MAX_GRANTED];
static int g_n_granted;

static void granted_mark(const char *chan, const char *nick) {
    char cc[128], cn[64];
    irc_casefold(cc, sizeof cc, chan);
    irc_casefold(cn, sizeof cn, nick);
    for (int i = 0; i < g_n_granted; i++) if (!strcmp(g_granted[i].chan, cc) && !strcmp(g_granted[i].nick, cn)) return;
    if (g_n_granted >= MAX_GRANTED) { memmove(&g_granted[0], &g_granted[1], (size_t)(MAX_GRANTED - 1) * sizeof g_granted[0]); g_n_granted--; }
    snprintf(g_granted[g_n_granted].chan, sizeof g_granted[0].chan, "%s", cc);
    snprintf(g_granted[g_n_granted].nick, sizeof g_granted[0].nick, "%s", cn);
    g_n_granted++;
}
static int granted_has(const char *chan, const char *nick) {
    char cc[128], cn[64];
    irc_casefold(cc, sizeof cc, chan);
    irc_casefold(cn, sizeof cn, nick);
    for (int i = 0; i < g_n_granted; i++) if (!strcmp(g_granted[i].chan, cc) && !strcmp(g_granted[i].nick, cn)) return 1;
    return 0;
}
static void granted_unmark(const char *chan, const char *nick) {
    char cc[128], cn[64];
    irc_casefold(cc, sizeof cc, chan);
    irc_casefold(cn, sizeof cn, nick);
    int w = 0;
    for (int i = 0; i < g_n_granted; i++) if (strcmp(g_granted[i].chan, cc) || strcmp(g_granted[i].nick, cn)) g_granted[w++] = g_granted[i];
    g_n_granted = w;
}
static void granted_clear_nick(const char *nick) {
    char cn[64];
    irc_casefold(cn, sizeof cn, nick);
    int w = 0;
    for (int i = 0; i < g_n_granted; i++) if (strcmp(g_granted[i].nick, cn) != 0) g_granted[w++] = g_granted[i];
    g_n_granted = w;
}
static void granted_rename(const char *old_nick, const char *new_nick) {
    char co[64];
    irc_casefold(co, sizeof co, old_nick);
    for (int i = 0; i < g_n_granted; i++) if (!strcmp(g_granted[i].nick, co)) irc_casefold(g_granted[i].nick, sizeof g_granted[i].nick, new_nick);
}
static void granted_clear_chan(const char *chan) {
    char cc[128];
    irc_casefold(cc, sizeof cc, chan);
    int w = 0;
    for (int i = 0; i < g_n_granted; i++) if (strcmp(g_granted[i].chan, cc) != 0) g_granted[w++] = g_granted[i];
    g_n_granted = w;
}

/* They leave `chan` (NULL: all of them). Who was let in on the access list is in the table above. */
static void leaving(const char *chan, const char *nick) {
    const char *account = ns_account_of(nick);
    char cc[128] = "", cn[64];
    if (!account) return;
    if (chan) irc_casefold(cc, sizeof cc, chan);
    irc_casefold(cn, sizeof cn, nick);
    for (int i = 0; i < g_n_granted; i++) {
        if (strcmp(g_granted[i].nick, cn) != 0 || (chan && strcmp(g_granted[i].chan, cc) != 0)) continue;
        cJSON *rec = store_get(g_granted[i].chan);
        if (rec) seen_here(rec, nick, NULL, NULL, account, 0);
    }
}

/* QUIT: drop every (chan, nick) entry for the nick that just disconnected. */
static void clear_identified_nick(const char *nick) {
    char cf_n[64];
    irc_casefold(cf_n, sizeof cf_n, nick);
    int w = 0;
    for (int i = 0; i < g_n_identified; i++)
        if (strcmp(g_identified[i].nick, cf_n) != 0) g_identified[w++] = g_identified[i];
    g_n_identified = w;
}

/* NICK: identified status follows the session across a nick change, same as
 * Python's _on_nick_change. */
static void rename_identified_nick(const char *old_nick, const char *new_nick) {
    char cf_old[64];
    irc_casefold(cf_old, sizeof cf_old, old_nick);
    for (int i = 0; i < g_n_identified; i++)
        if (strcmp(g_identified[i].nick, cf_old) == 0)
            irc_casefold(g_identified[i].nick, sizeof g_identified[0].nick, new_nick);
}

/* A REGISTER awaiting the hub's WHOISCHANREPLY (is the requester actually
 * an op there?) -- one slot at a time, ponytail: this is a low-traffic
 * service; a second REGISTER while one is pending just gets "try again". */
static struct {
    int active;
    char nick[64];
    char chan[128];
    char password[128];
    char account[64]; /* the registrant's account at REGISTER time (becomes the founder account) */
    time_t sent_at;
    long ts;          /* the channel's TS, from WHOISCHANREPLY: the incarnation ChanServ starts out knowing */
} g_pending_register;

/* --- command access: services account or channel password ---
 * Ranks v < h < o < a < q < F (founder). A sender logged in to the founder account, or IDENTIFYd to the channel this
 * session, is F; one whose account has an =account ACCESS entry has that entry's level. Hostmask ACCESS entries give
 * modes on join but never command access. The channel password still works for everything (it means F). */
static int lvl_rank(char c) {
    const char *r = "vhoaqF", *p = c ? strchr(r, c) : NULL;
    return p ? (int)(p - r) + 1 : 0;
}
static const char *lvl_name(char c) {
    switch (c) {
    case 'v': return "voice (v)"; case 'h': return "halfop (h)"; case 'o': return "op (o)";
    case 'a': return "admin (a)"; case 'q': return "owner (q)"; default: return "founder";
    }
}

/* `nick`'s command level on `rec`, given the account it is logged in to (NULL/"" = none). */
static char nick_level(cJSON *rec, const char *nick, const char *account) {
    if (suspension(rec)) return 0;
    const char *fa = rec_str(rec, "founder");
    if (account && account[0] && fa[0] && strcasecmp(fa, account) == 0) return 'F';
    if (is_identified(rec_str(rec, "name"), nick)) return 'F';
    if (!account || !account[0]) return 0;
    cJSON *access = cJSON_GetObjectItemCaseSensitive(rec, "access"), *e;
    char best = 0; /* the highest of its =account entry and the !group entries it is a member of */
    cJSON_ArrayForEach(e, access) {
        if (!cJSON_IsString(e) || !e->valuestring[0]) continue;
        int hit = (e->string[0] == '=' && strcasecmp(e->string + 1, account) == 0) || (e->string[0] == '!' && gs_role(e->string, account) > 0);
        if (hit && (!best || lvl_rank(e->valuestring[0]) > lvl_rank(best))) best = e->valuestring[0];
    }
    return best;
}
static int need_more(const char *from_nick, char got, char need, const char *chan);
static char sender_level(cJSON *rec, const char *from_nick) { return nick_level(rec, from_nick, g_from_account); }

/* 1 = `who`, at level `tl`, is not below `got`: refused (and told). */
static int too_high(const char *from_nick, cJSON *rec, char got, const char *who, char tl) {
    if (!tl || lvl_rank(tl) < lvl_rank(got)) return 0;
    char m[250];
    snprintf(m, sizeof m, "%s has %s access on %s, at or above yours -- refused.", who, lvl_name(tl), rec_str(rec, "name"));
    reply(from_nick, m);
    return 1;
}
/* Protection: KICK, and taking a rank away, can't hit someone whose access is at or above yours (the founder, at F,
 * can act on anyone). 1 = refused (and told). */
static int protected_target(const char *from_nick, cJSON *rec, char got, const char *target) {
    if (got == 'F' || strcasecmp(target, from_nick) == 0) return 0;
    return too_high(from_nick, rec, got, target, nick_level(rec, target, ns_account_of(target)));
}

/* Authorize a command on `chan` that needs level `need`. `tail` is what follows the command's fixed arguments and may
 * end in the channel password (it may be NULL). Enough account level: no password needed -- but a last word that IS
 * the password (typed out of habit) is still cut off, so it never lands in a topic, kick reason or MODE. Otherwise the
 * last word must be the password, as before. On success `tail` has the password removed and *got is the level the
 * sender acts with. */
static cJSON *authorize(const char *from_nick, const char *chan, char *tail, char need, char *got) {
    cJSON *rec = store_get(chan);
    if (!rec) { reply(from_nick, "That channel isn't registered."); return NULL; }
    if (suspension(rec)) {
        char m[400];
        const char *why = rec_str(suspension(rec), "reason");
        snprintf(m, sizeof m, "%s is suspended by network staff%s%s", rec_str(rec, "name"), why[0] ? ": " : "", why);
        reply(from_nick, m);
        return NULL;
    }
    char empty[1] = "";
    if (!tail) tail = empty;
    while (*tail && tail[strlen(tail) - 1] == ' ') tail[strlen(tail) - 1] = '\0';
    char *sp = strrchr(tail, ' '), *word = sp ? sp + 1 : tail;
    char lvl = sender_level(rec, from_nick);
    if (g_fantasy[0]) { /* everyone in the channel read this line: its last word is text, never the password */
        if (lvl_rank(lvl) < lvl_rank(need)) { need_more(from_nick, lvl, need, chan); return NULL; }
        touch_last_used(rec);
        if (got) *got = lvl;
        return rec;
    }
    if (lvl_rank(lvl) >= lvl_rank(need)) {
        const char *hash = rec_str(rec, "pw_hash");
        /* The last word may be the password (raising this command to founder) or just text. A miss isn't reported,
         * but it starts a cooldown (g_guesses): without it, anyone on the access list could guess the founder
         * password as fast as they could send commands. Within the cooldown no guess is tried -- but a founder has nothing
         * to guess, and always gets the check: skipped, their password became part of the topic or kick reason. */
        int is_star = *word && strcmp(word, "*") == 0, verified = 0;
        if (!is_star && *word && hash[0] && (lvl == 'F' || fail_slot_in(g_guesses, from_nick, 0) < 0) &&
            !(verified = crypto_verify_password(word, hash)) && lvl != 'F')
            g_guesses[fail_slot_in(g_guesses, from_nick, 1)].until = time(NULL) + FAIL_COOLDOWN;
        if (is_star || verified) {
            if (verified) lvl = 'F';
            *word = '\0';
            if (sp) *sp = '\0';
        }
        touch_last_used(rec);
        if (got) *got = lvl;
        return rec;
    }
    char m[300], bad[340];
    if (lvl) snprintf(m, sizeof m, "You need %s access on %s for that (yours is %s), or add the channel password.",
                      lvl_name(need), chan, lvl_name(lvl));
    else snprintf(m, sizeof m, "You need %s access on %s for that: log in to NickServ with an account on its access list "
                  "(=account), or add the channel password.", lvl_name(need), chan);
    if (!*word) { reply(from_nick, m); return NULL; }
    char password[128];
    snprintf(password, sizeof password, "%s", word);
    *word = '\0';
    if (sp) *sp = '\0';
    /* on the access list, the last word was more likely text than a password guess: say why, but it still counts as a failed try */
    snprintf(bad, sizeof bad, "Password incorrect. %s", m);
    if (!check_password(from_nick, chan, password, lvl ? m : bad)) { OPENSSL_cleanse(password, sizeof password); return NULL; }
    OPENSSL_cleanse(password, sizeof password);
    if (got) *got = 'F';
    return rec;
}

/* ACCESS LIST, AKICK LIST: for those on the access list (v and up), as Anope and Atheme do, and for services admins:
 * the lists name the accounts worth attacking, and a hostmask entry holds an address. 0 = refused (and told). */
static int may_list(const char *from_nick, const char *chan, char *tail) {
    return ns_is_admin_account(g_from_account) || authorize(from_nick, chan, tail, 'v', NULL) != NULL;
}

/* Level needed to give/take mode `letter` on someone else (on yourself it is the letter itself). */
static char other_need(char letter) {
    switch (letter) { case 'v': return 'h'; case 'h': return 'o'; case 'o': return 'o'; case 'a': return 'q'; default: return 'F'; }
}
static int need_more(const char *from_nick, char got, char need, const char *chan) {
    if (lvl_rank(got) >= lvl_rank(need)) return 0;
    char m[200];
    snprintf(m, sizeof m, "You need %s access on %s for that.", lvl_name(need), chan);
    reply(from_nick, m);
    return 1;
}

/* Has `account` founded as many channels as one may? (Never, for a services admin or with NickServ off.) */
static int at_channel_limit(const char *account) {
    if (g_cfg.max_channels <= 0 || !account[0] || ns_is_admin_account(account)) return 0;
    int n = 0;
    for (cJSON *rec = g_store->child; rec; rec = rec->next) n += strcasecmp(rec_str(rec, "founder"), account) == 0;
    return n >= g_cfg.max_channels;
}

static void cmd_register(const char *from_nick, char *args) {
    char *save = NULL;
    char *chan = strtok_r(args, " ", &save);
    char *password = strtok_r(NULL, " ", &save);
    if (!chan || !password) { reply(from_nick, "Syntax: REGISTER <#channel> <password>"); return; }
    if (strtok_r(NULL, " ", &save)) { reply(from_nick, "A password can't contain spaces -- nothing was registered."); return; }
    if (!irc_valid_channel(chan, 50)) { reply(from_nick, "That doesn't look like a valid channel name."); return; }
    if (store_get(chan)) { reply(from_nick, "That channel is already registered."); return; }
    if (ns_enabled() && !g_from_account[0]) { /* it belongs to an account: that is what a limit, a successor and a lost password go by */
        reply(from_nick, "Log in first, so the channel is your account's: /msg NickServ IDENTIFY <password>, or without an account yet /msg NickServ REGISTER <password>");
        return;
    }
    if (at_channel_limit(g_from_account)) {
        char m[120];
        snprintf(m, sizeof m, "Your account already founded %d channels, the most allowed here.", g_cfg.max_channels);
        reply(from_nick, m);
        return;
    }
    if (g_pending_register.active) { reply(from_nick, "Busy processing another REGISTER -- try again shortly."); return; }

    g_pending_register.active = 1;
    snprintf(g_pending_register.nick, sizeof g_pending_register.nick, "%s", from_nick);
    snprintf(g_pending_register.chan, sizeof g_pending_register.chan, "%s", chan);
    snprintf(g_pending_register.password, sizeof g_pending_register.password, "%s", password);
    snprintf(g_pending_register.account, sizeof g_pending_register.account, "%s", g_from_account);
    g_pending_register.sent_at = time(NULL);
    wire_whoischan(chan, from_nick);
}

static void finish_register(void) {
    const char *from_nick = g_pending_register.nick;
    const char *chan = g_pending_register.chan;
    char hash[256];
    if (crypto_hash_password(g_pending_register.password, hash, sizeof hash) != 0) {
        reply(from_nick, "Internal error hashing password -- try again.");
        return;
    }
    cJSON *rec = cJSON_CreateObject();
    cJSON_AddStringToObject(rec, "name", chan);
    cJSON_AddStringToObject(rec, "pw_hash", hash);
    if (g_pending_register.account[0]) cJSON_AddStringToObject(rec, "founder", g_pending_register.account); /* registered while logged in: that account is the founder */
    cJSON_AddNumberToObject(rec, "registered_at", (double)time(NULL));
    cJSON_AddNumberToObject(rec, "last_used", (double)time(NULL));
    if (g_pending_register.ts > 0) cJSON_AddNumberToObject(rec, "ts", (double)g_pending_register.ts);
    cJSON_AddBoolToObject(rec, "secureops", 1); /* new registrations are protected against takeover while services were away */
    char cf[128];
    irc_casefold(cf, sizeof cf, chan);
    store_add(cf, rec);
    store_save();
    mark_identified(chan, from_nick);

    /* Trusted MODE (see link.c's `lc->service` branch, same as IDENTIFY's
     * +o) -- marks the channel +r (registered with services) on the ircd
     * side. Applies even if ChanServ isn't sitting in the channel, but only
     * if the channel currently exists there (i.e. someone has JOINed it). */
    wire_mode(chan, "+r", NULL);

    char msg[300];
    if (g_pending_register.account[0]) snprintf(msg, sizeof msg, "%s is now registered. It belongs to your account %s: whenever you are logged in to it, you are the founder.", chan, g_pending_register.account);
    else snprintf(msg, sizeof msg, "%s is now registered. Use IDENTIFY to reclaim access after a reconnect.", chan);
    reply(from_nick, msg);
    log_info("chanserv", "%s registered %s", from_nick, chan);
    bs_registered(rec, from_nick);
}

static void cmd_identify(const char *from_nick, char *args) {
    char *save = NULL;
    char *chan = strtok_r(args, " ", &save);
    if (!chan) { reply(from_nick, "Syntax: IDENTIFY <#channel> [password]"); return; }
    int typed = save && *save;
    if (!authorize(from_nick, chan, save, 'F', NULL)) return;
    mark_identified(chan, from_nick);
    audit(from_nick, chan, "identified as founder");
    /* Trusted MODE (see link.c's `lc->service` branch) -- applies even if
     * ChanServ itself isn't sitting in the channel (no GUARD needed). */
    { char fm[3] = {'+', g_cfg.founder_mode, '\0'}; wire_mode(chan, fm, from_nick); }
    char m[160]; /* authorize takes the password off `save`; it lets the founder's account in with any word, or none */
    snprintf(m, sizeof m, "%s -- you have been %s.", !typed ? "You are the founder already" : *save ? "That isn't the channel's password, but you are the founder already" : "Password correct",
             g_cfg.founder_mode == 'q' ? "made channel owner" : "re-opped");
    reply(from_nick, m);
}

/* The registration ends (DROP, FDROP, expiry). `chan` may not be the record's own string. */
static void unregister(cJSON *rec, const char *chan) {
    char cf[128];
    if (suspension(rec)) wire_mode(chan, "-b", "*!*@*");
    wire_mode(chan, "-r", NULL);
    if (sits(rec)) wire_part(chan);
    irc_casefold(cf, sizeof cf, chan);
    store_del(cf);
    clear_identified_chan(chan);
    granted_clear_chan(chan);
    store_save();
}

/* [chanserv] expire_days: hourly, registrations nobody on their access list used for that long are dropped. "Used" is a command, or
 * someone on the list joining (touch_last_used) -- or being in there now: before anything is dropped the hub is asked who is in
 * the channels that are due (SVCMEMBERS; enforce_member stamps them), and what is still due EXPIRE_ANSWER seconds later goes.
 * A record with no time yet (older store) is stamped now, so upgrading can't mass-expire everything. */
#define EXPIRE_SWEEP_INTERVAL 3600
#define EXPIRE_ANSWER 30
static int g_expire_asked; /* 1 = the hub was asked in this session, the drop comes next */
static void expire_sweep(void) {
    static time_t last = 0;
    time_t now = time(NULL);
    if (g_cfg.expire_days <= 0 || now - last < (g_expire_asked ? EXPIRE_ANSWER : EXPIRE_SWEEP_INTERVAL)) return;
    int drop = g_expire_asked;
    if (!drop) last = now;
    g_expire_asked = !drop;
    char due[32][128];
    int n = 0;
    cJSON *rec;
    cJSON_ArrayForEach(rec, g_store) {
        if (!cJSON_IsObject(rec) || !rec->string || rec_bool(rec, "noexpire") || suspension(rec)) continue;
        double used = rec_num(rec, "last_used");
        if (used <= 0) { rec_set_num(rec, "last_used", (double)now); store_save(); continue; }
        if (last - (time_t)used <= (time_t)g_cfg.expire_days * 86400 || n >= 32) continue; /* by `last`: the same channels both times */
        snprintf(due[n++], sizeof due[0], "%s", rec_str(rec, "name")[0] ? rec_str(rec, "name") : rec->string);
    }
    for (int i = 0; i < n; i++) { /* after the walk -- never mutate the object mid-iteration */
        if (!drop) { wire_svcmembers(due[i]); continue; }
        if (!(rec = store_get(due[i]))) continue;
        unregister(rec, due[i]);
        log_info("chanserv", "%s expired after %d days without use", due[i], g_cfg.expire_days);
    }
}

static void cmd_drop(const char *from_nick, char *args) {
    char *save = NULL;
    char *chan = strtok_r(args, " ", &save);
    if (!chan) { reply(from_nick, "Syntax: DROP <#channel> [password]"); return; }
    cJSON *rec = authorize(from_nick, chan, save, 'F', NULL);
    if (!rec) return;
    unregister(rec, chan);
    reply(from_nick, "Channel registration dropped.");
    log_info("chanserv", "%s dropped %s", from_nick, chan);
}

/* Whoever sits in the channel comes in -- making it, if it was empty: then it needs its +r and MLOCK too. */
static void take_seat(cJSON *rec, const char *chan) {
    wire_join(chan);
    wire_mode(chan, "+r", NULL);
    apply_mlock(rec, chan);
}

/* --- BotServ's side of a channel (botserv.c) --- */
cJSON *cs_chan(const char *chan) { return store_get(chan); }
void cs_changed(void) { store_save(); }
char cs_level(cJSON *rec, const char *nick, const char *account) { return nick_level(rec, nick, account); }
int cs_level_rank(char level) { return lvl_rank(level); }
void cs_touch(cJSON *rec) { touch_last_used(rec); }

void cs_bot_assign(cJSON *rec, const char *bot) {
    const char *chan = rec_str(rec, "name");
    char was[320], now[320], why[120];
    int sat = sits(rec);
    actor_prefix(chan, was, sizeof was);
    if (bot[0]) rec_set_str(rec, "bot", bot); else cJSON_DeleteItemFromObjectCaseSensitive(rec, "bot");
    store_save();
    actor_prefix(chan, now, sizeof now);
    int same = strcasecmp(was, now) == 0;
    if (sits(rec) && !(sat && same)) take_seat(rec, chan); /* the new one first, so the channel never empties in between */
    if (!sat || (same && sits(rec))) return;
    if (sits(rec)) snprintf(why, sizeof why, "%.*s takes over", (int)strcspn(now, "!"), now); else snprintf(why, sizeof why, "Unassigned");
    wire_part_as(was, chan, why);
}

int cs_bot_chans(const char *bot, char *out, size_t outsz) {
    int n = 0;
    size_t l = 0;
    cJSON *rec;
    if (outsz) out[0] = '\0';
    cJSON_ArrayForEach(rec, g_store) {
        if (!cJSON_IsObject(rec) || strcasecmp(rec_str(rec, "bot"), bot) != 0) continue;
        n++;
        const char *name = rec_str(rec, "name");
        if (l + strlen(name) + 2 < outsz) l += (size_t)snprintf(out + l, outsz - l, "%s%s", l ? " " : "", name);
    }
    return n;
}

void cs_bot_replace(const char *bot, const char *with) {
    char old[64];
    snprintf(old, sizeof old, "%s", bot); /* the caller's may be the record that changes */
    cJSON *rec;
    cJSON_ArrayForEach(rec, g_store)
        if (cJSON_IsObject(rec) && strcasecmp(rec_str(rec, "bot"), old) == 0) cs_bot_assign(rec, with);
}

/* The bot came onto the network, or is about to leave it: its channels change hands with ChanServ. */
void cs_bot_moved(const char *bot, int up) {
    char prefix[320];
    cs_prefix(prefix, sizeof prefix);
    cJSON *rec;
    cJSON_ArrayForEach(rec, g_store) {
        if (!cJSON_IsObject(rec) || strcasecmp(rec_str(rec, "bot"), bot) != 0) continue;
        take_seat(rec, rec_str(rec, "name"));
        if (up) wire_part_as(prefix, rec_str(rec, "name"), "The channel's bot is back");
    }
}

static void cmd_guard_join(const char *from_nick, char *args) {
    char *save = NULL;
    char *chan = strtok_r(args, " ", &save);
    if (!chan) { reply(from_nick, "Syntax: JOIN <#channel> [password]"); return; }
    cJSON *rec = authorize(from_nick, chan, save, 'q', NULL);
    if (!rec) return;
    rec_set_bool(rec, "guard", 1);
    store_save();
    take_seat(rec, chan);
    audit(from_nick, chan, "JOIN: ChanServ stays in the channel");
    if (rec_str(rec, "bot")[0] && bs_enabled()) {
        char m[250];
        snprintf(m, sizeof m, "%s is this channel's bot and already stays in it -- ChanServ takes its place if you UNASSIGN it (BotServ).", rec_str(rec, "bot"));
        reply(from_nick, m);
    } else reply(from_nick, "ChanServ will now stay joined (rejoining after a restart) -- PART to undo.");
}

static void cmd_guard_part(const char *from_nick, char *args) {
    char *save = NULL;
    char *chan = strtok_r(args, " ", &save);
    if (!chan) { reply(from_nick, "Syntax: PART <#channel> [password]"); return; }
    cJSON *rec = authorize(from_nick, chan, save, 'q', NULL);
    if (!rec) return;
    audit(from_nick, chan, "PART: ChanServ no longer stays in the channel");
    if (rec_str(rec, "bot")[0] && bs_enabled()) {
        char m[250];
        rec_set_bool(rec, "guard", 0);
        store_save();
        snprintf(m, sizeof m, "ChanServ won't come back when %s, this channel's bot, is unassigned. To make %s leave: /msg BotServ UNASSIGN %s",
                 rec_str(rec, "bot"), rec_str(rec, "bot"), chan);
        reply(from_nick, m);
        return;
    }
    wire_part(chan);
    rec_set_bool(rec, "guard", 0);
    store_save();
    reply(from_nick, "ChanServ has left the channel.");
}

static void cmd_setpass(const char *from_nick, char *args) {
    char *save = NULL;
    char *chan = strtok_r(args, " ", &save);
    char *old_password = strtok_r(NULL, " ", &save);
    char *new_password = strtok_r(NULL, " ", &save);
    if (old_password && !new_password) { new_password = old_password; old_password = NULL; } /* founder by account */
    if (!chan || !new_password || !new_password[0]) {
        reply(from_nick, "Syntax: SETPASS <#channel> [old-password] <new-password>");
        return;
    }
    if (strtok_r(NULL, " ", &save)) { reply(from_nick, "A password can't contain spaces -- it was not changed."); return; }
    cJSON *rec = authorize(from_nick, chan, old_password, 'F', NULL);
    if (!rec) return;
    if (old_password && old_password[0]) { /* the founder's account needs none, but authorize() blanks a correct one: "SETPASS #c two words" set "words" */
        reply(from_nick, "Not changed: the first word is not the old password (a new one can't contain spaces). Leave the old one out: SETPASS <#channel> <new-password>");
        return;
    }
    char hash[256];
    if (crypto_hash_password(new_password, hash, sizeof hash) != 0) { reply(from_nick, "Internal error -- try again."); return; }
    rec_set_str(rec, "pw_hash", hash);
    store_save();
    reply(from_nick, "Password changed.");
    audit(from_nick, chan, "SETPASS: changed the channel password");
}

void cs_account_chans(const char *account, void (*cb)(const char *chan, const char *level, void *ctx), void *ctx) {
    for (cJSON *rec = g_store->child; rec; rec = rec->next) {
        if (strcasecmp(rec_str(rec, "founder"), account) == 0) { cb(rec_str(rec, "name"), "founder", ctx); continue; }
        cJSON *access = cJSON_GetObjectItemCaseSensitive(rec, "access"), *e;
        cJSON_ArrayForEach(e, access) {
            if (!cJSON_IsString(e)) continue;
            if (e->string[0] == '=' && strcasecmp(e->string + 1, account) == 0) cb(rec_str(rec, "name"), e->valuestring, ctx);
            else if (e->string[0] == '!' && gs_role(e->string, account) > 0) {
                char lv[100];
                snprintf(lv, sizeof lv, "%s (via %s)", e->valuestring, e->string);
                cb(rec_str(rec, "name"), lv, ctx);
            }
        }
    }
}

/* The channel passes to another account: FTRANSFER, or its founder's account is gone and it has a successor. The channel password
 * goes with the old founder (it would still make them founder); the access list stays. */
static void hand_over(cJSON *rec, const char *account, const char *why) {
    char to[64], m[300];
    const char *chan = rec_str(rec, "name");
    snprintf(to, sizeof to, "%s", account); /* the caller's may be the successor field */
    rec_set_str(rec, "founder", to);
    rec_set_str(rec, "successor", "");
    rec_set_str(rec, "pw_hash", "");
    clear_identified_chan(chan);
    store_save();
    wire_svcmembers(chan); /* modes for the new founder, and the old one's go */
    snprintf(m, sizeof m, "You are now the founder of %s (%s). Its old password no longer works: logged in you need none, SETPASS sets a new one", chan, why);
    ms_system_memo(g_cfg.nick, to, m);
    log_info("chanserv", "%s: %s is the founder now (%s)", chan, to, why);
}

int cs_account_dropped(const char *account) {
    bs_account_dropped(account); /* no bot is ALLOWed to it any more */
    gs_account_dropped(account); /* out of its groups too (every drop path comes through here) */
    int changed = 0;
    cJSON *rec;
    cJSON_ArrayForEach(rec, g_store) {
        if (!cJSON_IsObject(rec)) continue;
        int hit = 0;
        const char *succ = rec_str(rec, "successor");
        if (succ[0] == '=' && strcasecmp(succ + 1, account) == 0) { rec_set_str(rec, "successor", ""); hit = 1; }
        cJSON *access = cJSON_GetObjectItemCaseSensitive(rec, "access"), *e = access ? access->child : NULL;
        while (e) { /* "=account" entries; AKICKs on it stay (a ban on a name only protects) */
            cJSON *next = e->next;
            if (e->string && e->string[0] == '=' && strcasecmp(e->string + 1, account) == 0) {
                entry_info_set(rec, "access", e->string, NULL, NULL);
                cJSON_Delete(cJSON_DetachItemViaPointer(access, e));
                hit = 1;
            }
            e = next;
        }
        char own[70]; /* when they were last here: also kept for the founder and group members, who have no entry */
        snprintf(own, sizeof own, "=%s", account);
        if (entry_info(rec, "access", own)) { entry_info_set(rec, "access", own, NULL, NULL); store_save(); }
        if (strcasecmp(rec_str(rec, "founder"), account) == 0) {
            hit = 1;
            succ = rec_str(rec, "successor");
            rec_set_str(rec, "founder", "");
            if (succ[0] == '=' && ns_accounts() && accounts_exists(ns_accounts(), succ + 1)) hand_over(rec, succ + 1, "successor: the founder's account is gone");
            else log_info("chanserv", "%s has no founder account any more, and no successor", rec_str(rec, "name"));
        }
        if (hit) {
            changed++;
            log_info("chanserv", "%s: account %s is gone -- removed as founder/access/successor", rec_str(rec, "name"), account);
        }
    }
    if (changed) store_save();
    return changed;
}

/* The account `was` is called `now` (NickServ SET ACCOUNTNAME). */
void cs_account_renamed(const char *was, const char *now) {
    char from[70], to[70];
    snprintf(from, sizeof from, "=%s", was);
    snprintf(to, sizeof to, "=%s", now);
    cJSON *rec, *e;
    cJSON_ArrayForEach(rec, g_store) {
        if (!cJSON_IsObject(rec)) continue;
        if (strcasecmp(rec_str(rec, "founder"), was) == 0) rec_set_str(rec, "founder", now);
        if (strcasecmp(rec_str(rec, "successor"), from) == 0) rec_set_str(rec, "successor", to);
        cJSON_ArrayForEach(e, cJSON_GetObjectItemCaseSensitive(rec, "akick"))
            if (cJSON_IsString(e) && strcasecmp(e->valuestring, from) == 0) cJSON_SetValuestring(e, to);
        static const char *const KEYED[] = {"access", "access_info", "akick_info"}; /* objects whose keys are the entries */
        for (size_t i = 0; i < sizeof KEYED / sizeof *KEYED; i++) {
            cJSON *o = cJSON_GetObjectItemCaseSensitive(rec, KEYED[i]);
            cJSON *it = o ? cJSON_DetachItemFromObject(o, from) : NULL;
            if (it) { cJSON_DeleteItemFromObject(o, to); cJSON_AddItemToObject(o, to, it); }
        }
    }
    store_save();
}

int cs_group_dropped(const char *group) {
    int changed = 0;
    cJSON *rec;
    cJSON_ArrayForEach(rec, g_store) {
        cJSON *access = cJSON_GetObjectItemCaseSensitive(rec, "access");
        if (!access || !cJSON_HasObjectItem(access, group)) continue;
        cJSON_DeleteItemFromObject(access, group);
        entry_info_set(rec, "access", group, NULL, NULL);
        changed++;
        log_info("chanserv", "%s: group %s is gone -- removed from the access list", rec_str(rec, "name"), group);
        wire_svcmembers(rec_str(rec, "name"));
    }
    if (changed) store_save();
    return changed;
}

void cs_group_changed(const char *group) {
    cJSON *rec;
    cJSON_ArrayForEach(rec, g_store) {
        cJSON *access = cJSON_GetObjectItemCaseSensitive(rec, "access");
        if (access && cJSON_HasObjectItem(access, group)) wire_svcmembers(rec_str(rec, "name"));
    }
}

void cs_group_chans(const char *group, void (*cb)(const char *chan, const char *level, void *ctx), void *ctx) {
    cJSON *rec;
    cJSON_ArrayForEach(rec, g_store) {
        cJSON *e = cJSON_GetObjectItem(cJSON_GetObjectItemCaseSensitive(rec, "access"), group);
        if (cJSON_IsString(e)) cb(rec_str(rec, "name"), e->valuestring, ctx);
    }
}

int cs_chan_accounts(const char *chan, void (*cb)(const char *account, char level, void *ctx), void *ctx) {
    cJSON *rec = store_get(chan);
    if (!rec) return -1;
    const char *fa = rec_str(rec, "founder");
    if (fa[0]) cb(fa, 'F', ctx);
    cJSON *e;
    cJSON_ArrayForEach(e, cJSON_GetObjectItemCaseSensitive(rec, "access")) {
        if (!cJSON_IsString(e) || !e->valuestring[0]) continue;
        if (e->string[0] == '=') cb(e->string + 1, e->valuestring[0], ctx);
        else if (e->string[0] == '!') { /* a group entry: each member, at the group's level */
            char m[200][64];
            int n = gs_members(e->string, m, 200);
            for (int i = 0; i < n; i++) cb(m[i], e->valuestring[0], ctx);
        }
    }
    return 0;
}

static void cmd_topiclock(const char *from_nick, char *args) {
    char *save = NULL;
    char *chan = strtok_r(args, " ", &save);
    char *setting = strtok_r(NULL, " ", &save);
    if (!chan || !setting || (strcasecmp(setting, "on") != 0 && strcasecmp(setting, "off") != 0)) {
        reply(from_nick, "Syntax: TOPICLOCK <#channel> ON|OFF [password]");
        return;
    }
    cJSON *rec = authorize(from_nick, chan, save, 'a', NULL);
    if (!rec) return;
    int on = strcasecmp(setting, "on") == 0;
    rec_set_bool(rec, "topiclock", on);
    if (on) {
        /* enforcing needs to see /TOPIC, which only reaches a channel ChanServ sits in; the live topic (SVCTOPIC)
         * becomes the locked one */
        rec_set_bool(rec, "guard", 1);
        rec_set_str(rec, "topic", "");
        wire_join(rec_str(rec, "name"));
        wire_svcmembers(rec_str(rec, "name"));
    }
    store_save();
    char msg[200];
    snprintf(msg, sizeof msg, "TOPICLOCK for %s is now %s", chan, on ? "ON" : "OFF");
    reply(from_nick, msg);
    audit(from_nick, chan, "TOPICLOCK %s", on ? "ON" : "OFF");
}

/* The lock as "+ntk-s", without its parameters (a key is nobody's business). */
static void mlock_letters(cJSON *rec, char *out, size_t outsz) {
    const char *on = rec_str(rec, "mlock"), *off = rec_str(rec, "mlock_off");
    out[0] = '\0';
    if (on[0]) snprintf(out, outsz, "+%s", on);
    for (int i = 0; i < N_MLOCK_PARAMS; i++)
        if (rec_str(rec, MLOCK_PARAMS[i].field)[0]) snprintf(out + strlen(out), outsz - strlen(out), "%s%c", out[0] ? "" : "+", MLOCK_PARAMS[i].letter);
    if (off[0]) snprintf(out + strlen(out), outsz - strlen(out), "-%s", off);
}

static void cmd_info(const char *from_nick, char *args) {
    char *save = NULL;
    char *chan = strtok_r(args, " ", &save);
    if (!chan) { reply(from_nick, "Syntax: INFO <#channel>"); return; }
    cJSON *rec = store_get(chan);
    if (!rec) { reply(from_nick, "That channel isn't registered."); return; }
    cJSON *when = cJSON_GetObjectItemCaseSensitive(rec, "registered_at");
    time_t t = when && cJSON_IsNumber(when) ? (time_t)when->valuedouble : 0;
    char tbuf[64] = "unknown";
    if (t) { struct tm tmv; gmtime_r(&t, &tmv); strftime(tbuf, sizeof tbuf, "%Y-%m-%d %H:%M:%S UTC", &tmv); }
    char msg[300];
    snprintf(msg, sizeof msg, "%s: registered %s, GUARD %s, TOPICLOCK %s", chan, tbuf,
             rec_bool(rec, "guard") ? "on" : "off", rec_bool(rec, "topiclock") ? "on" : "off");
    reply(from_nick, msg);
    int staff = ns_is_admin_account(g_from_account);
    if (suspension(rec)) {
        char t[400], line[420];
        if (staff) suspension_text(suspension(rec), t, sizeof t);
        else snprintf(t, sizeof t, "Suspended by network staff%s%s", rec_str(suspension(rec), "reason")[0] ? ": " : "", rec_str(suspension(rec), "reason"));
        snprintf(line, sizeof line, "  %s", t);
        reply(from_nick, line);
    }
    if (rec_str(rec, "bot")[0] && bs_enabled()) { snprintf(msg, sizeof msg, "  Bot: %s", rec_str(rec, "bot")); reply(from_nick, msg); }
    if (rec_str(rec, "desc")[0]) { snprintf(msg, sizeof msg, "  Description: %s", rec_str(rec, "desc")); reply(from_nick, msg); }
    if (rec_str(rec, "url")[0]) { snprintf(msg, sizeof msg, "  URL: %s", rec_str(rec, "url")); reply(from_nick, msg); }
    if (rec_str(rec, "founder")[0]) { snprintf(msg, sizeof msg, "  Founder account: %s", rec_str(rec, "founder")); reply(from_nick, msg); }
    snprintf(msg, sizeof msg, "  Options:%s%s%s", rec_bool(rec, "private") ? " PRIVATE" : "", rec_bool(rec, "restricted") ? " RESTRICTED" : "", rec_bool(rec, "secureops") ? " SECUREOPS" : "");
    if (rec_bool(rec, "private") || rec_bool(rec, "restricted") || rec_bool(rec, "secureops")) reply(from_nick, msg);
    char ml[100];
    mlock_letters(rec, ml, sizeof ml);
    if (ml[0]) { snprintf(msg, sizeof msg, "  MLOCK: %s", ml); reply(from_nick, msg); }
    const char *suc = rec_str(rec, "successor");
    int is_suc = suc[0] == '=' && g_from_account[0] && strcasecmp(suc + 1, g_from_account) == 0;
    if (suc[0] && (is_suc || staff || sender_level(rec, from_nick))) { snprintf(msg, sizeof msg, "  Successor: %s", suc); reply(from_nick, msg); }
    if (staff || sender_level(rec, from_nick)) {
        double used = rec_num(rec, "last_used");
        char day[24] = "never recorded";
        if (used > 0) day_of(used, day, sizeof day);
        if (rec_bool(rec, "noexpire")) snprintf(msg, sizeof msg, "  Last used: %s. Never expires (set by network staff)", day);
        else if (g_cfg.expire_days > 0) snprintf(msg, sizeof msg, "  Last used: %s. Expires after %d days without anyone on its access list", day, g_cfg.expire_days);
        else snprintf(msg, sizeof msg, "  Last used: %s", day);
        reply(from_nick, msg);
    }
}

static void cmd_access(const char *from_nick, char *args) {
    char *save = NULL;
    char *chan = strtok_r(args, " ", &save);
    char *sub = strtok_r(NULL, " ", &save);
    if (!chan || !sub) { reply(from_nick, "Syntax: ACCESS <#channel> ADD|DEL|LIST ..."); return; }
    cJSON *rec = store_get(chan);
    if (!rec) { reply(from_nick, "That channel isn't registered."); return; }

    if (strcasecmp(sub, "LIST") == 0) {
        if (!may_list(from_nick, chan, save)) return;
        cJSON *access = cJSON_GetObjectItemCaseSensitive(rec, "access");
        if (!access || !cJSON_GetArraySize(access)) { reply(from_nick, "No access entries for that channel."); return; }
        char header[200]; snprintf(header, sizeof header, "Access list for %s:", chan);
        reply(from_nick, header);
        cJSON *entry;
        cJSON_ArrayForEach(entry, access) {
            if (!cJSON_IsString(entry)) continue; /* a hand-edited/corrupt store: valuestring is NULL for a non-string node */
            char line[600];
            snprintf(line, sizeof line, "  %s -- %s%s", entry->string, entry->valuestring, entry_note(rec, "access", entry->string));
            reply(from_nick, line);
        }
    } else if (strcasecmp(sub, "ADD") == 0) {
        char *mask = strtok_r(NULL, " ", &save);
        char *level = strtok_r(NULL, " ", &save);
        if (!mask || !level) { reply(from_nick, "Syntax: ACCESS <#channel> ADD <mask> <v|h|o|a|q> [NOAUTO] [password]"); return; }
        char levelbuf[2]; levelbuf[0] = (char)tolower((unsigned char)level[0]); levelbuf[1] = '\0';
        if (access_level_rank(levelbuf) < 0) { reply(from_nick, "Level must be one of: v h o a q"); return; }
        while (save && *save == ' ') save++;
        int noauto = save && strncasecmp(save, "NOAUTO", 6) == 0 && (!save[6] || save[6] == ' ');
        if (noauto) save += 6; /* authorize() below takes the rest as the password */
        char got = 0;
        if (!authorize(from_nick, chan, save, 'a', &got)) return;
        if (lvl_rank(levelbuf[0]) >= lvl_rank(got)) { reply(from_nick, "You can only give access levels below your own."); return; }
        char norm[300];
        if (normalize_mask(mask, norm, sizeof norm) != 0) { reply(from_nick, "That mask needs a host (a nick alone never grants access): =name is an account, *!*@host an address -- see HELP ACCESS"); return; }
        if (noauto && norm[0] != '=' && norm[0] != '!') {
            reply(from_nick, "NOAUTO is for an =account or a !group: a host mask only gives its mode on join, so nothing would be left of it."); return;
        }
        if (norm[0] == '!') {
            if (!gs_enabled() || !gs_exists(norm)) { reply(from_nick, "No such group -- groups are made with /msg GroupServ REGISTER !name"); return; }
            snprintf(norm, sizeof norm, "%s", gs_display_name(norm));
        }
        if (norm[0] == '=' && resolve_account(from_nick, norm + 1, sizeof norm - 1) != 0) return;
        cJSON *access = cJSON_GetObjectItemCaseSensitive(rec, "access");
        if (!access) { access = cJSON_CreateObject(); cJSON_AddItemToObject(rec, "access", access); }
        cJSON *prev = cJSON_GetObjectItem(access, norm);
        if (norm[0] == '=' && !prev && refuses_access(from_nick, norm + 1)) return;
        if (cJSON_IsString(prev) && lvl_rank(prev->valuestring[0]) >= lvl_rank(got)) {
            reply(from_nick, "That entry is at or above your own level -- you can't change it."); return;
        }
        if (!cJSON_HasObjectItem(access, norm) && cJSON_GetArraySize(access) >= MAX_LIST_ENTRIES) {
            reply(from_nick, "That access list is full."); return;
        }
        cJSON_DeleteItemFromObject(access, norm); /* case-insensitive, like DEL -- no *!*@Host + *!*@host twins */
        char value[16]; snprintf(value, sizeof value, "%s%s", levelbuf, noauto ? " noauto" : "");
        cJSON_AddStringToObject(access, norm, value);
        entry_info_set(rec, "access", norm, g_from_account[0] ? g_from_account : from_nick, NULL);
        store_save();
        audit(from_nick, chan, "ACCESS ADD %s %s", norm, value);
        char msg[500]; snprintf(msg, sizeof msg, "%s now has %s access on %s%s", norm, levelbuf, chan,
                                noauto ? ", without the mode on join: they take it when they need it" : "");
        reply(from_nick, msg);
        wire_svcmembers(chan); /* apply it to whoever is already in the channel (handle_svcmember) */
    } else if (strcasecmp(sub, "DEL") == 0) {
        char *mask = strtok_r(NULL, " ", &save);
        if (!mask) { reply(from_nick, "Syntax: ACCESS <#channel> DEL <mask> [password]"); return; }
        char got = 0;
        int myself = mask[0] == '=' && g_from_account[0] && strcasecmp(mask + 1, g_from_account) == 0 && !suspension(rec); /* nobody has to keep access they don't want */
        if (myself) got = 'F';
        else if (!authorize(from_nick, chan, save, 'a', &got)) return;
        char norm[300];
        if (normalize_mask(mask, norm, sizeof norm) != 0) { reply(from_nick, "That mask needs a host -- see HELP ACCESS"); return; }
        cJSON *access = cJSON_GetObjectItemCaseSensitive(rec, "access");
        cJSON *cur = access ? cJSON_GetObjectItem(access, norm) : NULL;
        if (cJSON_IsString(cur) && lvl_rank(cur->valuestring[0]) >= lvl_rank(got)) {
            reply(from_nick, "You can only remove access levels below your own."); return;
        }
        int existed = access && cJSON_HasObjectItem(access, norm);
        /* Case-insensitive delete to match cJSON_HasObjectItem's own
         * case-insensitive lookup above -- the CaseSensitive delete used to
         * report "removed" for an entry whose stored casing didn't exactly
         * match `norm`, while actually leaving it in place. */
        if (existed) {
            cJSON_DeleteItemFromObject(access, norm);
            entry_info_set(rec, "access", norm, NULL, NULL);
            audit(from_nick, chan, "ACCESS DEL %s", norm);
        }
        store_save();
        char msg[300];
        snprintf(msg, sizeof msg, existed ? "%s removed from %s's access list" : "%s is not on %s's access list", norm, chan);
        reply(from_nick, msg);
        if (existed) wire_svcmembers(chan);
    } else {
        reply(from_nick, "Syntax: ACCESS <#channel> ADD|DEL|LIST ...");
    }
}

/* 1 = it was on the list. `entry` may be the key of its own info. */
static int akick_del(cJSON *rec, const char *entry) {
    char norm[300];
    int idx = 0;
    cJSON *akick = cJSON_GetObjectItemCaseSensitive(rec, "akick"), *m;
    snprintf(norm, sizeof norm, "%s", entry);
    entry_info_set(rec, "akick", norm, NULL, NULL);
    cJSON_ArrayForEach(m, akick) {
        if (cJSON_IsString(m) && strcasecmp(m->valuestring, norm) == 0) { cJSON_DeleteItemFromArray(akick, idx); return 1; }
        idx++;
    }
    return 0;
}

static void cmd_akick(const char *from_nick, char *args) {
    char *save = NULL;
    char *chan = strtok_r(args, " ", &save);
    char *sub = strtok_r(NULL, " ", &save);
    if (!chan || !sub) { reply(from_nick, "Syntax: AKICK <#channel> ADD|DEL|LIST ..."); return; }
    cJSON *rec = store_get(chan);
    if (!rec) { reply(from_nick, "That channel isn't registered."); return; }

    if (strcasecmp(sub, "LIST") == 0) {
        if (!may_list(from_nick, chan, save)) return;
        cJSON *akick = cJSON_GetObjectItemCaseSensitive(rec, "akick");
        if (!akick || !cJSON_GetArraySize(akick)) { reply(from_nick, "No AKICK entries for that channel."); return; }
        char header[200]; snprintf(header, sizeof header, "AKICK list for %s:", chan);
        reply(from_nick, header);
        cJSON *m;
        cJSON_ArrayForEach(m, akick) {
            if (!cJSON_IsString(m)) continue; /* see the ACCESS LIST note above */
            char line[600]; snprintf(line, sizeof line, "  %s%s", m->valuestring, entry_note(rec, "akick", m->valuestring));
            reply(from_nick, line);
        }
    } else if (strcasecmp(sub, "ADD") == 0) {
        char *mask = strtok_r(NULL, " ", &save);
        if (!mask) { reply(from_nick, "Syntax: AKICK <#channel> ADD <mask> [+time] [reason] [password]"); return; }
        char got = 0;
        if (!authorize(from_nick, chan, save, 'o', &got)) return;
        char norm[300];
        if (normalize_mask(mask, norm, sizeof norm) != 0) { reply(from_nick, "That mask needs a host: =name is an account, *!*@host an address -- see HELP AKICK"); return; }
        if (norm[0] == '!') { reply(from_nick, "A group can't be AKICKed -- AKICK its members' accounts (=account) instead"); return; }
        if (norm[0] == '=' && resolve_account(from_nick, norm + 1, sizeof norm - 1) != 0) return;
        if (norm[0] == '=' && too_high(from_nick, rec, got, norm + 1, nick_level(rec, "", norm + 1))) return;
        char reason[AKICK_REASON + 1], till[60] = "";
        const char *text = save ? save : "";
        long secs = svc_take_time(&text);
        double until = secs ? (double)time(NULL) + (double)secs : 0;
        if (secs) time_text(until, " until %Y-%m-%d %H:%M UTC", till, sizeof till);
        snprintf(reason, sizeof reason, "%.*s", irc_cut(text, AKICK_REASON), text);
        const char *by = g_from_account[0] ? g_from_account : from_nick;
        cJSON *akick = cJSON_GetObjectItemCaseSensitive(rec, "akick");
        if (!akick) { akick = cJSON_CreateArray(); cJSON_AddItemToObject(rec, "akick", akick); }
        cJSON *dup;
        cJSON_ArrayForEach(dup, akick) {
            if (!cJSON_IsString(dup) || strcasecmp(dup->valuestring, norm) != 0) continue;
            if (!reason[0] && !secs) { reply(from_nick, "That mask is already on the AKICK list."); return; }
            cJSON *was = entry_info(rec, "akick", dup->valuestring);
            if (!secs) until = rec_num(was, "until"); /* what isn't given again stays */
            if (!reason[0]) snprintf(reason, sizeof reason, "%s", rec_str(was, "reason"));
            entry_info_set(rec, "akick", dup->valuestring, by, reason);
            if (until > 0) rec_set_num(entry_info(rec, "akick", dup->valuestring), "until", until);
            store_save();
            char msg[600];
            snprintf(msg, sizeof msg, "%s was on the AKICK list already, and is changed:%s", norm, entry_note(rec, "akick", dup->valuestring));
            reply(from_nick, msg);
            audit(from_nick, chan, "AKICK ADD %s%s: %s", norm, till, reason);
            return;
        }
        if (cJSON_GetArraySize(akick) >= MAX_LIST_ENTRIES) { reply(from_nick, "That AKICK list is full."); return; }
        cJSON_AddItemToArray(akick, cJSON_CreateString(norm));
        entry_info_set(rec, "akick", norm, by, reason);
        if (secs) rec_set_num(entry_info(rec, "akick", norm), "until", until);
        store_save();
        char msg[600]; snprintf(msg, sizeof msg, "%s added to %s's AKICK list%s%s%s", norm, chan, till, reason[0] ? ": " : "", reason);
        reply(from_nick, msg);
        audit(from_nick, chan, "AKICK ADD %s%s%s%s", norm, till, reason[0] ? ": " : "", reason);
        wire_svcmembers(chan); /* kick anyone already inside who matches (handle_svcmember) */
    } else if (strcasecmp(sub, "DEL") == 0) {
        char *mask = strtok_r(NULL, " ", &save);
        if (!mask) { reply(from_nick, "Syntax: AKICK <#channel> DEL <mask> [password]"); return; }
        if (!authorize(from_nick, chan, save, 'o', NULL)) return;
        char norm[300];
        if (normalize_mask(mask, norm, sizeof norm) != 0) { reply(from_nick, "That mask needs a host -- see HELP AKICK"); return; }
        cJSON *akick = cJSON_GetObjectItemCaseSensitive(rec, "akick");
        int removed = akick && akick_del(rec, norm);
        if (removed) audit(from_nick, chan, "AKICK DEL %s", norm);
        store_save();
        char msg[300];
        snprintf(msg, sizeof msg, removed ? "%s removed from %s's AKICK list" : "%s is not on %s's AKICK list", norm, chan);
        reply(from_nick, msg);
    } else {
        reply(from_nick, "Syntax: AKICK <#channel> ADD|DEL|LIST ...");
    }
}

/* SUCCESSOR <#channel> SET <account|->: who becomes founder when the founder's account is gone (cs_account_dropped) -- never while it
 * exists, however long they are offline. */
static void cmd_successor(const char *from_nick, char *args) {
    char *save = NULL;
    char *chan = strtok_r(args, " ", &save), *sub = strtok_r(NULL, " ", &save);
    if (chan && sub && strcasecmp(sub, "CLAIM") == 0) {
        reply(from_nick, "There is nothing to claim: the successor becomes founder by itself when the founder's account is dropped or expires. "
                         "Until then only the founder (SET FOUNDER) or network staff can hand the channel over.");
        return;
    }
    char *who = strtok_r(NULL, " ", &save);
    if (!chan || !sub || strcasecmp(sub, "SET") != 0 || !who) { reply(from_nick, "Syntax: SUCCESSOR <#channel> SET <account|-> [password]"); return; }
    cJSON *rec = authorize(from_nick, chan, save, 'F', NULL);
    if (!rec) return;
    char name[64], msg[300];
    snprintf(name, sizeof name, "%s", who + (who[0] == '='));
    if (strcmp(name, "-") == 0) {
        rec_set_str(rec, "successor", "");
        store_save();
        snprintf(msg, sizeof msg, "%s has no successor now", chan);
        reply(from_nick, msg);
        audit(from_nick, chan, "SUCCESSOR cleared");
        return;
    }
    if (!irc_valid_user(name, 30)) { reply(from_nick, "The successor is one NickServ account, not a hostmask or a group: SUCCESSOR <#channel> SET <account>"); return; }
    if (resolve_account(from_nick, name, sizeof name) != 0) return;
    const char *fa = rec_str(rec, "founder");
    if (!fa[0]) { reply(from_nick, "This channel has no founder account, so there is nothing to succeed to: SET <#channel> FOUNDER <account> first"); return; }
    if (strcasecmp(fa, name) == 0) { reply(from_nick, "That account is the founder already."); return; }
    if (refuses_access(from_nick, name)) return;
    char norm[70];
    snprintf(norm, sizeof norm, "=%s", name);
    rec_set_str(rec, "successor", norm);
    store_save();
    snprintf(msg, sizeof msg, "%s becomes the founder of %s if the account %s is ever dropped or expires", name, chan, fa);
    reply(from_nick, msg);
    audit(from_nick, chan, "SUCCESSOR SET %s", norm);
}

/* --- network staff: [nickserv] admins, by account ---
 * SUSPEND closes a channel and keeps its registration, FDROP ends it, FTRANSFER gives it to another account, NOEXPIRE keeps it. */

/* Close a suspended channel: whoever sits for it goes in (making it, if it is empty), with a ban on everybody and none of the
 * modes and exceptions somebody left; who is inside is kicked as the hub names them (suspended_kick). */
static void hold_closed(const char *chan) {
    wire_join(chan);
    wire_mode(chan, "+r", NULL);
    wire_svcreset(chan);
    wire_mode(chan, "+b", "*!*@*");
    wire_svcmembers(chan);
}

static void reopen(cJSON *rec) {
    char chan[128];
    snprintf(chan, sizeof chan, "%s", rec_str(rec, "name"));
    cJSON_DeleteItemFromObjectCaseSensitive(rec, "suspended");
    touch_last_used(rec); /* or an old one would expire at the next sweep */
    store_save();
    wire_mode(chan, "-b", "*!*@*");
    apply_mlock(rec, chan);
    if (rec_bool(rec, "topiclock") && rec_str(rec, "topic")[0]) wire_topic(chan, rec_str(rec, "topic"));
    if (!sits(rec)) wire_part(chan);
}

/* Suspensions and AKICKs whose time is up. The ban an AKICK put on goes with it. */
static void time_sweep(void) {
    static time_t last;
    time_t now = time(NULL);
    if (now - last < 5) return;
    last = now;
    cJSON *rec;
    cJSON_ArrayForEach(rec, g_store) {
        if (!cJSON_IsObject(rec)) continue;
        cJSON *i = cJSON_GetObjectItemCaseSensitive(rec, "akick_info"), *next;
        for (i = i ? i->child : NULL; i; i = next) {
            next = i->next;
            if (rec_num(i, "until") <= 0 || rec_num(i, "until") > (double)now) continue;
            char ban[300];
            akick_ban(i->string, ban, sizeof ban);
            wire_mode(rec_str(rec, "name"), "-b", ban);
            log_info("chanserv", "%s: the AKICK on %s is over", rec_str(rec, "name"), i->string);
            akick_del(rec, i->string);
            store_save();
        }
        cJSON *s = suspension(rec);
        double until = s ? rec_num(s, "until") : 0;
        if (until <= 0 || until > (double)now) continue;
        reopen(rec);
        log_info("chanserv", "%s: its suspension is over", rec_str(rec, "name"));
    }
}

static void cmd_staff(const char *from_nick, const char *verb, char *args) {
    if (!ns_is_admin_account(g_from_account)) { reply(from_nick, "Permission denied -- that needs a services admin account ([nickserv] admins)"); return; }
    char *save = NULL, m[500];
    char *chan = strtok_r(args, " ", &save), *a = strtok_r(NULL, " ", &save);
    int suspend = strcasecmp(verb, "SUSPEND") == 0, transfer = strcasecmp(verb, "FTRANSFER") == 0, noexpire = strcasecmp(verb, "NOEXPIRE") == 0;
    if (!chan || (transfer && !a) || (noexpire && (!a || (strcasecmp(a, "ON") && strcasecmp(a, "OFF"))))) {
        snprintf(m, sizeof m, "Syntax: %s <#channel>%s", verb, suspend ? " [+time] [reason]" : transfer ? " <account>" : noexpire ? " ON|OFF" : "");
        reply(from_nick, m);
        return;
    }
    cJSON *rec = store_get(chan);
    if (!rec) { reply(from_nick, "That channel isn't registered."); return; }
    char name[128];
    snprintf(name, sizeof name, "%s", rec_str(rec, "name"));
    if (suspend) {
        long secs = svc_duration(a);
        char all[512], reason[201];
        snprintf(all, sizeof all, "%s%s%s", !a || secs ? "" : a, a && !secs && save && *save ? " " : "", save ? save : "");
        snprintf(reason, sizeof reason, "%.*s", irc_cut(all, sizeof reason - 1), all);
        cJSON *s = cJSON_CreateObject();
        cJSON_AddStringToObject(s, "by", from_nick);
        cJSON_AddStringToObject(s, "reason", reason);
        cJSON_AddNumberToObject(s, "at", (double)time(NULL));
        if (secs) cJSON_AddNumberToObject(s, "until", (double)time(NULL) + (double)secs);
        cJSON_DeleteItemFromObjectCaseSensitive(rec, "suspended"); /* again = a new time or reason */
        cJSON_AddItemToObject(rec, "suspended", s);
        clear_identified_chan(name);
        granted_clear_chan(name);
        store_save();
        hold_closed(name);
        char t[400];
        suspension_text(s, t, sizeof t);
        snprintf(m, sizeof m, "%s is closed. %s", name, t);
    } else if (strcasecmp(verb, "UNSUSPEND") == 0) {
        if (!suspension(rec)) { reply(from_nick, "That channel is not suspended."); return; }
        reopen(rec);
        snprintf(m, sizeof m, "%s is open again", name);
    } else if (strcasecmp(verb, "FDROP") == 0) {
        unregister(rec, name);
        snprintf(m, sizeof m, "%s is no longer registered", name);
    } else if (noexpire) {
        int on = strcasecmp(a, "ON") == 0;
        rec_set_bool(rec, "noexpire", on);
        store_save();
        snprintf(m, sizeof m, "%s %s", name, on ? "never expires now" : "expires like any other channel now");
    } else {
        char to[64], was[64];
        snprintf(to, sizeof to, "%s", a + (a[0] == '='));
        if (resolve_account(from_nick, to, sizeof to) != 0) return;
        snprintf(was, sizeof was, "%s", rec_str(rec, "founder"));
        hand_over(rec, to, "network staff");
        snprintf(m, sizeof m, "%s belongs to %s now%s%s. The channel password and the successor are cleared; the access list stays", name, to,
                 was[0] ? ", it was " : "", was);
    }
    reply(from_nick, m);
    audit(from_nick, name, "%s: %s", verb, m);
}

/* "+ntk-s secretkey" style MLOCK. A spec without a leading sign means "+". Parameters for the ON parameter modes
 * (k l f j L) follow in the order those letters appear. On success fills on/off/fields and returns 1. */
static int mlock_parse(const char *value, char *on, size_t onsz, char *off, size_t offsz, char fields[N_MLOCK_PARAMS][80],
                       char *err, size_t errsz) {
    on[0] = off[0] = '\0';
    for (int i = 0; i < N_MLOCK_PARAMS; i++) fields[i][0] = '\0';
    char buf[300];
    snprintf(buf, sizeof buf, "%s", value);
    char *save = NULL;
    char *spec = strtok_r(buf, " ", &save);
    if (!spec) return 1; /* empty = clear everything */
    int sign = 1;
    size_t no = 0, nf = 0;
    char plus_params[8] = "";
    if (spec[0] != '+' && spec[0] != '-') sign = 1;
    for (const char *c = spec; *c; c++) {
        if (*c == '+') { sign = 1; continue; }
        if (*c == '-') { sign = 0; continue; }
        int is_param = strchr("klfjL", *c) != NULL;
        if (!is_param && !strchr(MLOCK_FLAGS, *c)) { snprintf(err, errsz, "Mode letters must be from: %s plus k l f j L", MLOCK_FLAGS); return 0; }
        if (strchr(on, *c) || strchr(off, *c) || strchr(plus_params, *c)) { snprintf(err, errsz, "Letter '%c' given twice", *c); return 0; }
        if (sign) {
            if (is_param) { if (strlen(plus_params) < 7) plus_params[strlen(plus_params)] = *c; }
            else if (no + 1 < onsz) { on[no++] = *c; on[no] = '\0'; }
        } else if (nf + 1 < offsz) { off[nf++] = *c; off[nf] = '\0'; }
    }
    for (const char *c = plus_params; *c; c++) {
        char *arg = strtok_r(NULL, " ", &save);
        if (!arg) { snprintf(err, errsz, "+%c needs a parameter", *c); return 0; }
        int ok = 1;
        switch (*c) {
            case 'k': ok = strlen(arg) < 60 && arg[0] != ':' && !strchr(arg, ','); break; /* the ircd refuses the rest */
            case 'l': { char *e; long n = strtol(arg, &e, 10); ok = !*e && n >= 1 && n <= 1000000; break; }
            case 'f': case 'j': { int a, b; char x; ok = sscanf(arg, "%d:%d%c", &a, &b, &x) == 2 && a >= 1 && a <= 100 && b >= 1 && b <= 600;
                if (*c == 'f' && arg[0] == '[') ok = strlen(arg) < 80 && strstr(arg, "]:") != NULL; /* UnrealIRCd form: the ircd checks the rest */
                break; }
            case 'L': ok = irc_valid_channel(arg, 50); break;
        }
        if (!ok) { snprintf(err, errsz, "Bad parameter for +%c", *c); return 0; }
        for (int i = 0; i < N_MLOCK_PARAMS; i++) if (MLOCK_PARAMS[i].letter == *c) snprintf(fields[i], 80, "%s", arg);
    }
    return 1;
}

static void cmd_set(const char *from_nick, char *args) {
    static const char *USAGE = "Syntax: SET <#channel> MLOCK|DESC|URL|ENTRYMSG|FOUNDER|PRIVATE|RESTRICTED|SECUREOPS <value> [password]";
    char *save = NULL;
    char *chan = strtok_r(args, " ", &save);
    char *option = strtok_r(NULL, " ", &save);
    if (!chan || !option) { reply(from_nick, USAGE); return; }
    cJSON *rec = store_get(chan);
    if (!rec) { reply(from_nick, "That channel isn't registered."); return; }
    char optlower[16] = "";
    for (int i = 0; option[i] && i < 15; i++) optlower[i] = (char)tolower((unsigned char)option[i]), optlower[i + 1] = '\0';
    static const char *OPTS[] = {"mlock", "desc", "url", "entrymsg", "founder", "private", "restricted", "secureops"};
    int known = 0;
    for (size_t i = 0; i < sizeof OPTS / sizeof OPTS[0]; i++) if (strcmp(optlower, OPTS[i]) == 0) known = 1;
    if (!known) { reply(from_nick, USAGE); return; }
    /* Remainder is "[value] [password]": authorize() takes the password off the end, so a value may contain spaces.
     * FOUNDER is the founder's; everything else needs owner (q) access. */
    if (!authorize(from_nick, chan, save, strcmp(optlower, "founder") == 0 ? 'F' : 'q', NULL)) return;
    char value[300];
    snprintf(value, sizeof value, "%.*s", save ? irc_cut(save, sizeof value - 1) : 0, save ? save : "");
    char on[32], off[32], fields[N_MLOCK_PARAMS][80], err[120];
    if (strcmp(optlower, "mlock") == 0 && !mlock_parse(value, on, sizeof on, off, sizeof off, fields, err, sizeof err)) { reply(from_nick, err); return; }
    int flag_val = -1;
    if (!strcmp(optlower, "private") || !strcmp(optlower, "restricted") || !strcmp(optlower, "secureops")) {
        if (strcasecmp(value, "on") == 0) flag_val = 1;
        else if (strcasecmp(value, "off") == 0) flag_val = 0;
        else { char m[100]; snprintf(m, sizeof m, "Syntax: SET <#channel> %s ON|OFF [password]", option); reply(from_nick, m); return; }
    }
    if (strcmp(optlower, "founder") == 0 && !value[0]) { reply(from_nick, "Syntax: SET <#channel> FOUNDER <account|-> [password] -- INFO shows who it is"); return; } /* only "-" clears it */
    if (strcmp(optlower, "founder") == 0 && strcmp(value, "-") != 0 && !irc_valid_user(value, 30)) {
        reply(from_nick, "FOUNDER must be an account name (or - to clear it)");
        return;
    }
    if (strcmp(optlower, "founder") == 0 && strcmp(value, "-") != 0) {
        if (resolve_account(from_nick, value, sizeof value) != 0) return;
        if (strcasecmp(value, rec_str(rec, "founder")) != 0 && refuses_access(from_nick, value)) return;
        if (strcasecmp(value, rec_str(rec, "founder")) != 0 && at_channel_limit(value)) { reply(from_nick, "That account already founded the most channels allowed here."); return; }
    }
    char msg[350];
    if (strcmp(optlower, "mlock") == 0) {
        rec_set_str(rec, "mlock", on);
        rec_set_str(rec, "mlock_off", off);
        for (int i = 0; i < N_MLOCK_PARAMS; i++) rec_set_str(rec, MLOCK_PARAMS[i].field, fields[i]);
        if (on[0] || off[0] || fields[0][0] || fields[1][0] || fields[2][0] || fields[3][0] || fields[4][0]) {
            rec_set_bool(rec, "guard", 1); /* reverting a later MODE needs to see it, same as RESTRICTED/SECUREOPS */
            wire_join(rec_str(rec, "name"));
        }
        store_save();
        apply_mlock(rec, rec_str(rec, "name"));
    } else if (flag_val >= 0) {
        rec_set_bool(rec, optlower, flag_val);
        if (flag_val && (!strcmp(optlower, "restricted") || !strcmp(optlower, "secureops"))) {
            /* these need to see joins and mode changes, which only reach us for a channel ChanServ sits in */
            rec_set_bool(rec, "guard", 1);
            wire_join(rec_str(rec, "name"));
            wire_svcmembers(rec_str(rec, "name")); /* and apply it to who is already inside */
        }
        store_save();
        snprintf(msg, sizeof msg, "%s for %s is now %s", option, chan, flag_val ? "ON" : "OFF");
        reply(from_nick, msg);
        audit(from_nick, chan, "SET %s %s", optlower, flag_val ? "ON" : "OFF");
        return;
    } else if (strcmp(optlower, "founder") == 0) {
        rec_set_str(rec, "founder", strcmp(value, "-") == 0 ? "" : value);
        store_save();
        wire_svcmembers(chan);
        snprintf(msg, sizeof msg, value[0] && strcmp(value, "-") != 0 ? "Founder account for %s is now %s (no password needed while logged in as it)" : "Founder account for %s cleared", chan, value);
        reply(from_nick, msg);
        audit(from_nick, chan, "SET founder %s", value[0] ? value : "-");
        return;
    } else {
        rec_set_str(rec, optlower, value);
        store_save();
    }
    if (value[0]) snprintf(msg, sizeof msg, "%s for %s is now: '%s'", option, chan, value);
    else snprintf(msg, sizeof msg, "%s for %s cleared", option, chan);
    reply(from_nick, msg);
    if (strcmp(optlower, "mlock") == 0) { /* the letters only: never its +k key */
        char ml[100];
        mlock_letters(rec, ml, sizeof ml);
        audit(from_nick, chan, "SET mlock %s", ml[0] ? ml : "cleared");
    } else audit(from_nick, chan, "SET %s %s", optlower, value);
}

/* LIST [pattern]: registered channels (PRIVATE ones only to their founder account). For services admins all of them, and LIST
 * <pattern> SUSPENDED|NOEXPIRE only those. */
static void cmd_list_channels(const char *from_nick, char *args) {
    char *save = NULL;
    char *pat = strtok_r(args, " ", &save), *only = strtok_r(NULL, " ", &save);
    int shown = 0, hidden = 0, staff = ns_is_admin_account(g_from_account);
    if (staff && only && strcasecmp(only, "SUSPENDED") && strcasecmp(only, "NOEXPIRE")) { reply(from_nick, "Syntax: LIST [pattern] [SUSPENDED|NOEXPIRE]"); return; }
    cJSON *rec;
    cJSON_ArrayForEach(rec, g_store) {
        if (!cJSON_IsObject(rec)) continue;
        const char *name = rec_str(rec, "name");
        if (!name[0] || (pat && !irc_glob_match(pat, name))) continue;
        const char *fa = rec_str(rec, "founder");
        int mine = (fa[0] && g_from_account[0] && strcasecmp(fa, g_from_account) == 0) || is_identified(name, from_nick);
        int susp = suspension(rec) != NULL, keep = rec_bool(rec, "noexpire");
        if (staff && only && !(strcasecmp(only, "SUSPENDED") == 0 ? susp : keep)) continue;
        if (rec_bool(rec, "private") && !mine && !staff) { hidden++; continue; }
        if (shown >= 50) { reply(from_nick, "(more channels match -- narrow the pattern)"); break; }
        char m[400];
        const char *desc = rec_str(rec, "desc");
        snprintf(m, sizeof m, "  %s%s%s%s%s", name, susp ? " [suspended]" : "", staff && keep ? " [noexpire]" : "", desc[0] ? " -- " : "", desc);
        reply(from_nick, m);
        shown++;
    }
    char m[100];
    snprintf(m, sizeof m, "%d channel(s) listed.", shown);
    (void)hidden; /* private channels are not even counted -- their existence isn't revealed */
    reply(from_nick, m);
}

/* KICK and the rank commands ask the hub whether the target is in the channel (SVCMEMBERS <chan> <nick>) and act on its
 * answer, so "Kicked bob" is only said when bob was there. `mode` "" = a kick, "b" = a ban and a kick, "m" = a mute (both for
 * `secs`, 0 = until it is lifted). BotServ's kickers come
 * this way too, with nobody to answer (nick "") and the ranks they leave alone (`spare`: CS_SPARE_*).
 * ponytail: 32 slots, the oldest is overwritten; an unanswered request ages out after 30s (as g_topic_pend) */
#define MEMBER_PEND 32
typedef struct { char chan[128], nick[64], account[64], target[64], mode[4], reason[300]; int spare, fantasy; long secs; time_t at; } member_pend_t;
static member_pend_t g_member_pend[MEMBER_PEND];
static unsigned g_member_pend_next;

static member_pend_t *act_on_member(const char *from_nick, const char *chan, const char *target, const char *mode, const char *reason) {
    if (strcasecmp(target, g_cfg.nick) == 0) { reply(from_nick, "That's me, and I look after this channel -- PART makes me leave it."); return NULL; }
    if (is_ours(store_get(chan), target)) { reply(from_nick, "That's this channel's bot -- /msg BotServ UNASSIGN makes it leave."); return NULL; }
    member_pend_t *w = &g_member_pend[g_member_pend_next++ % MEMBER_PEND];
    memset(w, 0, sizeof *w);
    w->fantasy = g_fantasy[0] != '\0';
    snprintf(w->chan, sizeof w->chan, "%s", chan);
    snprintf(w->nick, sizeof w->nick, "%s", from_nick);
    snprintf(w->account, sizeof w->account, "%s", g_from_account);
    snprintf(w->target, sizeof w->target, "%.*s", irc_cut(target, sizeof w->target - 1), target);
    snprintf(w->mode, sizeof w->mode, "%s", mode);
    snprintf(w->reason, sizeof w->reason, "%s", reason);
    w->at = time(NULL);
    wire_svcmember_one(chan, w->target);
    return w;
}

void cs_bot_kick(const char *chan, const char *nick, int ban, int spare, const char *reason) {
    if (is_ours(store_get(chan), nick)) return;
    member_pend_t *w = act_on_member("", chan, nick, ban ? "b" : "", reason);
    if (w) w->spare = spare;
}

/* What BAN and MUTE put on +b: `mask` for `secs` (a ~t: entry, which the server lifts itself; 0 = until somebody does). */
static void ban_mask(const char *mask, int mute, long secs, char *out, size_t outsz) {
    char t[32] = "";
    if (secs > 0) snprintf(t, sizeof t, "~t:%ld:", (secs + 59) / 60);
    snprintf(out, outsz, "%s%s%s", t, mute ? "~m:" : "", mask);
}
/* BANEXPIRE: how long a ban lasts when nobody said, if the channel has a bot with that setting. */
static long ban_secs(cJSON *rec, long secs) {
    cJSON *bs = secs <= 0 && rec_str(rec, "bot")[0] ? cJSON_GetObjectItemCaseSensitive(rec, "bs") : NULL;
    return bs ? (long)rec_num(bs, "banexpire") : secs;
}

/* SVCMEMBER for a waiting command: 1 = it was one, now done. Two parameters = the target isn't in the channel. */
static int member_pending_done(const irc_message_t *msg) {
    if (msg->nparams < 2) return 0;
    for (unsigned i = 0; i < MEMBER_PEND; i++) {
        member_pend_t *w = &g_member_pend[(g_member_pend_next + i) % MEMBER_PEND]; /* oldest first */
        if (!w->at) continue;
        if (time(NULL) - w->at > 30) { w->at = 0; continue; }
        if (strcasecmp(w->chan, msg->params[0]) != 0 || strcasecmp(w->target, msg->params[1]) != 0) continue;
        w->at = 0;
        const char *chan = w->chan, *nick = msg->params[1], *mode = w->mode, *who = w->nick, *ranks = msg->nparams >= 7 ? msg->params[6] : "";
        cJSON *rec = store_get(chan);
        char m[600];
        if (!rec) return 1; /* dropped meanwhile */
        if (w->fantasy) snprintf(g_fantasy, sizeof g_fantasy, "%s", chan); /* answered as it was asked: by the bot */
        if (msg->nparams < 7) {
            snprintf(m, sizeof m, "%s is not on %s%s", nick, chan, mode[0] == 'b' ? " -- to keep someone out who isn't there, BAN a mask (*!*@host) or AKICK them" :
                     mode[0] == 'm' ? " -- to silence someone who isn't there, MUTE a mask (*!*@host)" : "");
            if (who[0]) reply(who, m);
        } else if (((w->spare & CS_SPARE_OPS) && strpbrk(ranks, "qaoh")) || ((w->spare & CS_SPARE_VOICES) && strchr(ranks, 'v'))) { /* a kicker leaves them alone */
        } else if (mode[0] == 'm' && strpbrk(ranks, "qaoh")) {
            snprintf(m, sizeof m, "%s has %s there, and whoever has that can speak through a mute -- take it first (%s)", nick,
                     strpbrk(ranks, "qao") ? "ops" : "halfops", strpbrk(ranks, "qao") ? "DEOP" : "DEHALFOP");
            reply(who, m);
        } else {
            if (mode[0] == 'b' || mode[0] == 'm') {
                char mask[300], ban[340], span[40] = "";
                int mute = mode[0] == 'm';
                long secs = ban_secs(rec, w->secs);
                snprintf(mask, sizeof mask, "*!*@%s", msg->nparams >= 9 ? msg->params[8] : msg->params[3]); /* the host others see */
                ban_mask(mask, mute, secs, ban, sizeof ban);
                if (secs > 0) { snprintf(span, sizeof span, " for "); span_text(secs, span + 5, sizeof span - 5); }
                if (mute && strchr(ranks, 'v')) { /* a voice would speak through it */
                    char args[420];
                    snprintf(args, sizeof args, "%s %s", nick, ban);
                    wire_mode_args(chan, "-v+b", args);
                } else wire_mode(chan, "+b", ban);
                snprintf(m, sizeof m, mute ? "Muted %s (%s) on %s%s" : "Banned %s (%s) from %s%s", nick, mask, chan, span);
                if (mute) { /* nothing else tells them */
                    char prefix[320], t[500];
                    actor_prefix(chan, prefix, sizeof prefix);
                    snprintf(t, sizeof t, "You can't speak in %s%s: %s", chan, span, w->reason);
                    notice_as(prefix, nick, t);
                }
            } else if (mode[0]) { wire_mode(chan, mode, nick); snprintf(m, sizeof m, "%s: %s %s", chan, mode, nick); }
            else snprintf(m, sizeof m, "Kicked %s from %s", nick, chan);
            if (!mode[0] || mode[0] == 'b') wire_kick(chan, nick, w->reason);
            if (who[0]) {
                reply_seen(who, m);
                snprintf(g_from_account, sizeof g_from_account, "%s", w->account);
                audit(who, chan, "%s%s%s", m, w->reason[0] ? ": " : "", w->reason);
                g_from_account[0] = '\0';
            }
        }
        g_fantasy[0] = '\0';
        return 1;
    }
    return 0;
}

/* OP/DEOP/VOICE/DEVOICE/HALFOP/DEHALFOP <#channel> [nick] <password> --
 * nick defaults to the caller. Password-gated like every other command
 * here (same as SETPASS/ACCESS/etc); there's no ACCESS-level shortcut,
 * matching this daemon's existing "always the channel password" design. */
static void cmd_chanmode_one(const char *from_nick, char *args, const char *name, char sign, char letter) {
    char *save = NULL;
    char *chan = strtok_r(args, " ", &save);
    if (!chan) {
        char m[100]; snprintf(m, sizeof m, "Syntax: %s <#channel> [nick] [password]", name);
        reply(from_nick, m);
        return;
    }
    char got = 0;
    cJSON *rec = authorize(from_nick, chan, save, letter, &got);
    if (!rec) return;
    const char *target = save && *save ? strtok_r(NULL, " ", &save) : from_nick;
    if (strcasecmp(target, from_nick) != 0 && need_more(from_nick, got, other_need(letter), chan)) return;
    if (sign == '-' && protected_target(from_nick, rec, got, target)) return;
    char modestring[3] = {sign, letter, '\0'};
    act_on_member(from_nick, chan, target, modestring, "");
}

static void cmd_svc_invite(const char *from_nick, char *args) {
    char *save = NULL;
    char *chan = strtok_r(args, " ", &save);
    if (!chan) { reply(from_nick, "Syntax: INVITE <#channel> [nick] [password]"); return; }
    char got = 0;
    if (!authorize(from_nick, chan, save, 'v', &got)) return;
    const char *target = save && *save ? strtok_r(NULL, " ", &save) : from_nick;
    if (strcasecmp(target, from_nick) != 0 && need_more(from_nick, got, 'h', chan)) return;
    char msg[200];
    if (!ns_online(target)) { snprintf(msg, sizeof msg, "%.*s is not online", irc_cut(target, 60), target); reply(from_nick, msg); return; }
    wire_invite(chan, target);
    snprintf(msg, sizeof msg, "Invited %s to %s", target, chan);
    reply(from_nick, msg);
}

/* UNBAN: yourself at v, others at h. UNMUTE: h, so nobody lifts their own. */
static void cmd_svc_unban(const char *from_nick, char *args, int mute) {
    char *save = NULL, msg[200];
    char *chan = strtok_r(args, " ", &save);
    if (!chan) { reply(from_nick, mute ? "Syntax: UNMUTE <#channel> [nick] [password]" : "Syntax: UNBAN <#channel> [nick] [password]"); return; }
    char got = 0;
    if (!authorize(from_nick, chan, save, mute ? 'h' : 'v', &got)) return;
    const char *target = save && *save ? strtok_r(NULL, " ", &save) : from_nick;
    if (strcasecmp(target, from_nick) != 0 && need_more(from_nick, got, 'h', chan)) return;
    if (!ns_online(target)) {
        snprintf(msg, sizeof msg, "%.*s is not online, so there is no address to match %s with", irc_cut(target, 60), target, mute ? "mutes" : "bans");
        reply(from_nick, msg);
        return;
    }
    if (mute && !hub_can(from_nick)) return;
    wire_unban(mute ? "UNMUTE" : "UNBAN", chan, target, strcasecmp(target, from_nick) == 0 || ns_is_admin_account(g_from_account));
    snprintf(msg, sizeof msg, "Removed any %s matching %s on %s", mute ? "mute" : "ban", target, chan);
    reply(from_nick, msg);
    audit(from_nick, chan, "%s %s", mute ? "UNMUTE" : "UNBAN", target);
}

/* The kick shows ChanServ or the channel's bot as the kicker, so the reason names who asked: "stop flooding (alice)". */
static void kick_reason(char *out, size_t outsz, const char *text, const char *def, const char *from_nick) {
    if (!text || !*text) text = def;
    snprintf(out, outsz, "%.*s (%s)", irc_cut(text, 220), text, from_nick);
}

static void cmd_svc_kick(const char *from_nick, char *args) {
    char *save = NULL;
    char *chan = strtok_r(args, " ", &save);
    char *target = strtok_r(NULL, " ", &save);
    if (!chan || !target) { reply(from_nick, "Syntax: KICK <#channel> <nick> [reason] [password]"); return; }
    /* Remainder is "[reason] [password]": authorize() takes the password off the end. */
    char got = 0;
    cJSON *rec = authorize(from_nick, chan, save, 'h', &got);
    if (!rec || protected_target(from_nick, rec, got, target)) return;
    char reason[300];
    kick_reason(reason, sizeof reason, save, "Kicked", from_nick);
    act_on_member(from_nick, chan, target, "", reason);
}

/* BAN | MUTE <#channel> <nick|mask> [+time] [reason] [password]: someone in the channel is banned by the host everyone sees, and
 * kicked, or silenced; a mask (it has a '!', '@', '*', '.' ... no nick can hold) is only set. */
static void cmd_svc_ban(const char *from_nick, char *args, int mute) {
    char *save = NULL;
    char *chan = strtok_r(args, " ", &save);
    char *target = strtok_r(NULL, " ", &save);
    if (!chan || !target) { reply(from_nick, mute ? "Syntax: MUTE <#channel> <nick|mask> [+time] [reason] [password]" : "Syntax: BAN <#channel> <nick|mask> [+time] [reason] [password]"); return; }
    char got = 0;
    cJSON *rec = authorize(from_nick, chan, save, 'h', &got);
    if (!rec) return;
    const char *text = save ? save : "";
    long secs = svc_take_time(&text);
    if (strpbrk(target, "!@*?.:/=~")) {
        char mask[300], plain[300], ban[340], m[500], span[40] = "";
        const char *at = strchr(target, '@');
        int ext = target[0] == '~' && (!at || memchr(target, ':', (size_t)(at - target))); /* ~a:bob; but ~bob@host is an ident nobody confirmed */
        if (strlen(target) > 200 || target[0] == '!' || ext || normalize_mask(target, mask, sizeof mask) != 0) {
            reply(from_nick, "That isn't a mask I can ban: use *!*@host, user@host, a host with a dot, or =account.");
            return;
        }
        akick_ban(mask, plain, sizeof plain);
        ban_mask(plain, mute, secs, ban, sizeof ban);
        wire_mode(chan, "+b", ban);
        if (secs) { snprintf(span, sizeof span, " for "); span_text(secs, span + 5, sizeof span - 5); }
        if (mute) snprintf(m, sizeof m, "Muted %s on %s%s (ops, halfops and voices still speak)", plain, chan, span);
        else snprintf(m, sizeof m, "Banned %s from %s%s (a mask bans, it doesn't kick who is already in)", plain, chan, span);
        reply_seen(from_nick, m);
        audit(from_nick, chan, "%s %s%s", mute ? "MUTE" : "BAN", plain, span);
        return;
    }
    if (protected_target(from_nick, rec, got, target)) return;
    char reason[300];
    kick_reason(reason, sizeof reason, text, mute ? "Muted" : "Banned", from_nick);
    member_pend_t *w = act_on_member(from_nick, chan, target, mute ? "m" : "b", reason);
    if (w) w->secs = secs;
}

/* GETKEY, and MODE without modes: the hub knows (SVCMODES <chan>), modes_pending_done answers.
 * ponytail: 8 slots, as g_topic_pend */
static struct { char chan[128], nick[64]; int key, fantasy; time_t at; } g_modes_pend[8];
static int g_modes_pend_next;
static void ask_modes(const char *from_nick, const char *chan, int key) {
    if (!hub_can(from_nick)) return;
    int k = g_modes_pend_next++ % 8;
    snprintf(g_modes_pend[k].chan, sizeof g_modes_pend[k].chan, "%s", chan);
    snprintf(g_modes_pend[k].nick, sizeof g_modes_pend[k].nick, "%s", from_nick);
    g_modes_pend[k].key = key;
    g_modes_pend[k].fantasy = g_fantasy[0] != '\0';
    g_modes_pend[k].at = time(NULL);
    char line[300];
    irc_build(line, sizeof line, NULL, 0, NULL, "SVCMODES", (const char *[]){chan}, 1, NULL);
    queue_line(line);
}
static void modes_pending_done(irc_message_t *msg) {
    if (msg->nparams < 1) return;
    char modes[400], m[700], *save = NULL;
    snprintf(modes, sizeof modes, "%s", msg->nparams > 1 ? msg->params[msg->nparams - 1] : "");
    char *letters = strtok_r(modes, " ", &save), *key = letters && strchr(letters, 'k') ? strtok_r(NULL, " ", &save) : NULL; /* a key is always the first argument */
    for (int k = 0; k < 8; k++, g_fantasy[0] = '\0') {
        if (!g_modes_pend[k].at || strcasecmp(g_modes_pend[k].chan, msg->params[0]) != 0) continue;
        int late = time(NULL) - g_modes_pend[k].at > 30;
        g_modes_pend[k].at = 0;
        if (late) continue;
        if (g_modes_pend[k].fantasy) snprintf(g_fantasy, sizeof g_fantasy, "%s", g_modes_pend[k].chan);
        if (!letters) snprintf(m, sizeof m, "%s is empty right now (nobody in it), so it has no %s", msg->params[0], g_modes_pend[k].key ? "key: just join it" : "modes");
        else if (g_modes_pend[k].key) snprintf(m, sizeof m, key ? "The key of %s is %s -- /join %s %s" : "%s has no key", msg->params[0], key, msg->params[0], key);
        else snprintf(m, sizeof m, "Modes of %s: %s%s%s", msg->params[0], letters, save && *save ? " " : "", save ? save : ""); /* without the key: GETKEY */
        reply(g_modes_pend[k].nick, m);
    }
}

static void cmd_getkey(const char *from_nick, char *args) {
    char *save = NULL;
    char *chan = strtok_r(args, " ", &save);
    if (!chan) { reply(from_nick, "Syntax: GETKEY <#channel> [password]"); return; }
    if (!authorize(from_nick, chan, save, 'v', NULL)) return;
    ask_modes(from_nick, chan, 1);
    audit(from_nick, chan, "GETKEY");
}

/* MODE <#channel> [+modes-modes [params]] [password]: as an op would, without being one now. Lists and ranks have their own commands. */
static void cmd_svc_mode(const char *from_nick, char *args) {
    char *save = NULL;
    char *chan = strtok_r(args, " ", &save);
    if (!chan) { reply(from_nick, "Syntax: MODE <#channel> [<+modes-modes> [params]] [password]"); return; }
    cJSON *rec = authorize(from_nick, chan, save, 'o', NULL);
    if (!rec) return;
    if (!save || !*save) { ask_modes(from_nick, chan, 0); return; }
    char on[32], off[32], fields[N_MLOCK_PARAMS][80], err[160] = "";
    size_t n = strcspn(save, " ");
    for (size_t i = 0; i < n && !err[0]; i++) {
        if (strchr("qaohv", save[i])) snprintf(err, sizeof err, "MODE is for the channel's own modes: OP, VOICE and the like give and take ranks");
        else if (strchr("beI", save[i])) snprintf(err, sizeof err, "MODE is for the channel's own modes: BAN, MUTE, UNBAN and UNMUTE look after the ban list");
        else if (strchr("OP", save[i])) snprintf(err, sizeof err, "+%c is only set with SET <#channel> MLOCK", save[i]);
    }
    if (!err[0]) mlock_parse(save, on, sizeof on, off, sizeof off, fields, err, sizeof err);
    if (err[0]) { reply(from_nick, err); return; }
    const char *lon = rec_str(rec, "mlock"), *loff = rec_str(rec, "mlock_off"), *params[N_MLOCK_PARAMS];
    char locked = 0; /* a letter MLOCK would put right back */
    for (const char *c = on; *c; c++) if (strchr(loff, *c)) locked = *c;
    for (const char *c = off; *c; c++) if (strchr(lon, *c)) locked = *c;
    for (int i = 0; i < N_MLOCK_PARAMS; i++) {
        const char *want = rec_str(rec, MLOCK_PARAMS[i].field);
        params[i] = fields[i];
        if ((fields[i][0] && (strchr(loff, MLOCK_PARAMS[i].letter) || (want[0] && strcmp(want, fields[i]) != 0))) ||
            (want[0] && strchr(off, MLOCK_PARAMS[i].letter))) locked = MLOCK_PARAMS[i].letter;
    }
    if (locked) { snprintf(err, sizeof err, "%c is locked on %.60s -- SET %.60s MLOCK changes the lock", locked, chan, chan); reply(from_nick, err); return; }
    wire_modes(chan, on, off, params);
    char m[200], set[40] = "";
    snprintf(set, sizeof set, "%s", on);
    for (int i = 0; i < N_MLOCK_PARAMS; i++) if (fields[i][0]) strncat(set, ((char[]){MLOCK_PARAMS[i].letter, 0}), sizeof set - strlen(set) - 1);
    snprintf(m, sizeof m, "%s: %s%s%s%s", chan, set[0] ? "+" : "", set, off[0] ? "-" : "", off);
    reply_seen(from_nick, m);
    audit(from_nick, chan, "MODE %s%s%s%s", set[0] ? "+" : "", set, off[0] ? "-" : "", off); /* never the key */
}

/* CLEAR <#channel> USERS [reason] | BANS [password] */
static void cmd_clear(const char *from_nick, char *args) {
    char *save = NULL;
    char *chan = strtok_r(args, " ", &save), *what = strtok_r(NULL, " ", &save);
    int users = what && strcasecmp(what, "USERS") == 0;
    if (!what || (!users && strcasecmp(what, "BANS") != 0)) { reply(from_nick, "Syntax: CLEAR <#channel> USERS [reason] [password], or CLEAR <#channel> BANS [password]"); return; }
    if (!authorize(from_nick, chan, save, users ? 'F' : 'o', NULL) || !hub_can(from_nick)) return;
    char reason[300], m[200];
    kick_reason(reason, sizeof reason, save, "Clearing the channel", from_nick);
    if (users) wire_clear(chan, "USERS", from_nick, reason); else wire_clear(chan, "BANS", NULL, NULL);
    snprintf(m, sizeof m, users ? "Everybody else is out of %s. They can come back: SET %s MLOCK +i, a key or BAN keeps them out" : "The ban list of %s is empty, mutes included%s", chan,
             users ? chan : ". The AKICK list still applies");
    reply_seen(from_nick, m);
    audit(from_nick, chan, "CLEAR %s%s%s", users ? "USERS: " : "BANS", users ? reason : "", "");
}

/* SYNC <#channel>: everybody's modes as the access list has them, now (enforce_member). */
static void cmd_sync(const char *from_nick, char *args) {
    char *save = NULL, m[250];
    char *chan = strtok_r(args, " ", &save);
    if (!chan) { reply(from_nick, "Syntax: SYNC <#channel> [password]"); return; }
    cJSON *rec = authorize(from_nick, chan, save, 'a', NULL);
    if (!rec) return;
    wire_svcmembers(chan);
    snprintf(m, sizeof m, "Everybody in %s gets the mode the access list gives them%s", chan,
             rec_bool(rec, "secureops") ? ", and loses ops it doesn't" : ". Ops it doesn't give stay: SET SECUREOPS ON takes those");
    reply(from_nick, m);
    audit(from_nick, chan, "SYNC");
}

/* STATUS (WHY) and SEEN about one nick. First the hub says whether they are in the channel (SVCMEMBERS <chan> <nick>), else who
 * they are if they are online (WHOISUSER), else the account of that nick is what there is to go by.
 * ponytail: 8 slots, as g_topic_pend */
static struct { char chan[128], nick[64], target[64]; int seen, full, hosts, fantasy, step; time_t at; } g_status_pend[8];
static int g_status_pend_next;

static void status_line(const char *to, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void status_line(const char *to, const char *fmt, ...) {
    char m[600];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(m, sizeof m, fmt, ap);
    va_end(ap);
    reply(to, m);
}

/* `user` NULL = not online: by account only. `ranks` NULL = not in the channel. `full`: the asker may see the lists. `hosts`: and may
 * know which host masks match (themselves, services admins): anybody else could find out a cloaked address by adding masks. */
static void status_report(const char *to, cJSON *rec, const char *nick, const char *user, const char *host, const char *account, int ident,
                          const char *ranks, int full, int hosts) {
    const char *chan = rec_str(rec, "name");
    int left_out = 0, hits = 0, founder = account[0] && strcasecmp(rec_str(rec, "founder"), account) == 0;
    if (founder) { status_line(to, "%s is the founder of %s, as account %s", nick, chan, account); hits++; }
    else if (user && is_identified(chan, nick)) { status_line(to, "%s counts as founder of %s: they gave the channel password", nick, chan); hits++; }
    cJSON *e;
    int automatic = founder;
    cJSON_ArrayForEach(e, cJSON_GetObjectItemCaseSensitive(rec, "access")) {
        int by_account = e->string[0] == '=' || e->string[0] == '!';
        left_out |= !by_account && !hosts;
        if (!cJSON_IsString(e) || (!by_account && (!user || !hosts)) || !entry_matches(e->string, nick, user ? user : "", host, account, ident)) continue;
        int noauto = e->valuestring[0] && e->valuestring[1];
        status_line(to, "%s has %s on %s: they %s %s%s", nick, lvl_name(e->valuestring[0]), chan, e->string[0] == '!' ? "are a member of" : "match", e->string,
                    noauto ? " (NOAUTO: the mode when they ask for it)" : by_account ? "" : " (a host mask gives the mode on join, and no commands)");
        automatic |= !noauto;
        hits++;
    }
    if (!hits) status_line(to, "%s has no access on %s%s", nick, chan, account[0] ? "" : user ? " (not logged in to NickServ)" : " (no such account)");
    if (hits && automatic && account[0] && !ns_autoop(account)) status_line(to, "They get no mode on join: NickServ SET AUTOOP is off for %s", account);
    if (full) cJSON_ArrayForEach(e, cJSON_GetObjectItemCaseSensitive(rec, "akick")) {
        left_out |= cJSON_IsString(e) && e->valuestring[0] != '=' && !hosts;
        if (!cJSON_IsString(e) || (e->valuestring[0] != '=' && (!user || !hosts)) || !entry_matches(e->valuestring, nick, user ? user : "", host, account, ident)) continue;
        status_line(to, "They match the AKICK entry %s%s%s", e->valuestring, entry_note(rec, "akick", e->valuestring),
                    akick_spares(e->valuestring, nick_level(rec, user ? nick : "", account)) ? " -- which their access protects them from" : "");
    }
    if (left_out && user) status_line(to, "Entries for a host (*!*@...) are left out: whether one matches would tell you somebody's address");
    if (ranks) status_line(to, "They are in %s now, %s%s", chan, strpbrk(ranks, "qaohv") ? "with +" : "without a mode", strpbrk(ranks, "qaohv") ? ranks : "");
}

static void seen_report(const char *to, cJSON *rec, const char *nick, const char *account, int here) {
    char own[70], when[40];
    const char *chan = rec_str(rec, "name");
    snprintf(own, sizeof own, "=%s", account);
    double last = account[0] ? rec_num(entry_info(rec, "access", own), "last") : 0;
    if (here) { status_line(to, "%s is here in %s now", nick, chan); return; }
    if (last > 0) { minute_of(last, when, sizeof when); status_line(to, "%s was last here in %s on %s", nick, chan, when); }
    else status_line(to, "I don't know when %s was last here: that is only kept for accounts on the access list of %s", nick, chan);
}

/* 1 = this SVCMEMBER or WHOISUSERREPLY was the answer to a STATUS or SEEN. */
static int status_pending_done(irc_message_t *msg, int whois) {
    const char *nick = msg->nparams > 1 ? msg->params[whois ? 0 : 1] : "";
    for (int i = 0; i < 8; i++) {
        int k = (g_status_pend_next + i) % 8;
        if (!g_status_pend[k].at || g_status_pend[k].step != whois || strcasecmp(g_status_pend[k].target, nick) != 0) continue;
        if (!whois && strcasecmp(g_status_pend[k].chan, msg->params[0]) != 0) continue;
        if (time(NULL) - g_status_pend[k].at > 30) { g_status_pend[k].at = 0; continue; }
        if (!whois && msg->nparams < 7) { /* not in the channel */
            char line[200];
            g_status_pend[k].step = 1;
            irc_build(line, sizeof line, NULL, 0, NULL, "WHOISUSER", (const char *[]){nick}, 1, NULL);
            queue_line(line);
            return 1;
        }
        g_status_pend[k].at = 0;
        cJSON *rec = store_get(g_status_pend[k].chan);
        if (!rec) return 1;
        /* SVCMEMBER <chan> <nick> <user> <realhost> <account|*> <ident> <ranks>; WHOISUSERREPLY <nick> <user> <realhost> <account|*> <ident> */
        char **p = msg->params + (whois ? 1 : 2);
        int online = msg->nparams >= 5 && strcmp(p[0], "*") != 0;
        char account[64] = "";
        if (online) snprintf(account, sizeof account, "%s", strcmp(p[2], "*") == 0 ? "" : p[2]);
        else {
            const char *own = ns_accounts() ? accounts_owner_of_nick(ns_accounts(), nick) : NULL;
            snprintf(account, sizeof account, "%s", own ? own : "");
        }
        if (g_status_pend[k].fantasy) snprintf(g_fantasy, sizeof g_fantasy, "%s", g_status_pend[k].chan);
        if (g_status_pend[k].seen) seen_report(g_status_pend[k].nick, rec, nick, account, !whois);
        else status_report(g_status_pend[k].nick, rec, nick, online ? p[0] : NULL, online ? p[1] : "", account, online && p[3][0] == '1', whois ? NULL : p[4], g_status_pend[k].full, g_status_pend[k].hosts);
        g_fantasy[0] = '\0';
        return 1;
    }
    return 0;
}

/* STATUS <#channel> [nick], SEEN <#channel> <nick>. About yourself anybody may ask, about others who may see the lists. */
static void cmd_status(const char *from_nick, char *args, int seen) {
    char *save = NULL;
    char *chan = strtok_r(args, " ", &save), *who = strtok_r(NULL, " ", &save);
    if (!chan || (seen && !who)) { reply(from_nick, seen ? "Syntax: SEEN <#channel> <nick> [password]" : "Syntax: STATUS <#channel> [nick] [password]"); return; }
    cJSON *rec = store_get(chan);
    if (!rec) { reply(from_nick, "That channel isn't registered."); return; }
    int self = !who || strcasecmp(who, from_nick) == 0, staff = ns_is_admin_account(g_from_account);
    if (!self || seen || suspension(rec)) { if (!may_list(from_nick, chan, save)) return; }
    if (is_ours(rec, self ? from_nick : who)) { reply(from_nick, "That's this channel's own service."); return; }
    int k = g_status_pend_next++ % 8;
    snprintf(g_status_pend[k].chan, sizeof g_status_pend[k].chan, "%s", chan);
    snprintf(g_status_pend[k].nick, sizeof g_status_pend[k].nick, "%s", from_nick);
    const char *target = self ? from_nick : who + (who[0] == '=');
    snprintf(g_status_pend[k].target, sizeof g_status_pend[k].target, "%.*s", irc_cut(target, sizeof g_status_pend[k].target - 1), target);
    g_status_pend[k].seen = seen;
    g_status_pend[k].full = !self || staff || sender_level(rec, from_nick);
    g_status_pend[k].hosts = self || staff;
    g_status_pend[k].fantasy = g_fantasy[0] != '\0';
    g_status_pend[k].step = 0;
    g_status_pend[k].at = time(NULL);
    wire_svcmember_one(chan, g_status_pend[k].target);
}

/* CLONE <#from> <#to> [ACCESS|AKICK|SETTINGS|BOT]: the founder of both. What #to had there is replaced. The founder, the password,
 * the successor, the topic, and what network staff decided (NOBOT, SUSPEND, NOEXPIRE) are each channel's own. */
static void cmd_clone(const char *from_nick, char *args) {
    static const struct { const char *what, *key; } PART[] = {
        {"ACCESS", "access"}, {"ACCESS", "access_info"}, {"AKICK", "akick"}, {"AKICK", "akick_info"}, {"BOT", "bs"},
        {"SETTINGS", "guard"}, {"SETTINGS", "topiclock"}, {"SETTINGS", "desc"}, {"SETTINGS", "url"}, {"SETTINGS", "entrymsg"}, {"SETTINGS", "private"},
        {"SETTINGS", "restricted"}, {"SETTINGS", "secureops"}, {"SETTINGS", "mlock"}, {"SETTINGS", "mlock_off"}, {"SETTINGS", "mlock_key"},
        {"SETTINGS", "mlock_limit"}, {"SETTINGS", "mlock_flood"}, {"SETTINGS", "mlock_jt"}, {"SETTINGS", "mlock_redirect"},
    };
    char *save = NULL, m[400];
    char *a = strtok_r(args, " ", &save), *b = strtok_r(NULL, " ", &save), *what = strtok_r(NULL, " ", &save);
    int known = !what;
    for (size_t i = 0; i < sizeof PART / sizeof *PART; i++) known |= what && strcasecmp(what, PART[i].what) == 0;
    if (!b || !known) { reply(from_nick, "Syntax: CLONE <#from> <#to> [ACCESS|AKICK|SETTINGS|BOT]"); return; }
    cJSON *from = store_get(a), *to = store_get(b);
    if (!from || !to) { if (from) a = b; snprintf(m, sizeof m, "%.*s isn't registered.", irc_cut(a, 60), a); reply(from_nick, m); return; }
    if (from == to) { reply(from_nick, "Those are the same channel."); return; }
    if (suspension(from) || suspension(to)) { reply(from_nick, "Network staff closed one of those channels -- see INFO."); return; }
    if (sender_level(from, from_nick) != 'F' || sender_level(to, from_nick) != 'F') {
        reply(from_nick, "CLONE is for the founder of both channels: log in to that account, or IDENTIFY to each with its password first.");
        return;
    }
    char chan[128];
    snprintf(chan, sizeof chan, "%s", rec_str(to, "name"));
    int sat = sits(to), locked = rec_bool(to, "topiclock"), nobot = rec_bool(cJSON_GetObjectItemCaseSensitive(to, "bs"), "nobot"), skipped = 0;
    cJSON *had = cJSON_Duplicate(cJSON_GetObjectItemCaseSensitive(to, "access"), 1);
    for (size_t i = 0; i < sizeof PART / sizeof *PART; i++) {
        if (what && strcasecmp(what, PART[i].what) != 0) continue;
        cJSON *v = cJSON_Duplicate(cJSON_GetObjectItemCaseSensitive(from, PART[i].key), 1);
        cJSON_DeleteItemFromObjectCaseSensitive(to, PART[i].key);
        if (v) cJSON_AddItemToObject(to, PART[i].key, v);
    }
    cJSON *bs = cJSON_GetObjectItemCaseSensitive(to, "bs");
    if (!bs && nobot) { bs = cJSON_CreateObject(); cJSON_AddItemToObject(to, "bs", bs); }
    if (bs) { cJSON_DeleteItemFromObjectCaseSensitive(bs, "nobot"); if (nobot) cJSON_AddTrueToObject(bs, "nobot"); }
    cJSON *info = cJSON_GetObjectItemCaseSensitive(to, "access_info"), *e;
    if (!what || strcasecmp(what, "ACCESS") == 0) {
        cJSON_ArrayForEach(e, info) cJSON_DeleteItemFromObjectCaseSensitive(e, "last"); /* they were seen in the other channel */
        cJSON *access = cJSON_GetObjectItemCaseSensitive(to, "access"), *next;
        for (e = access ? access->child : NULL; e; e = next) {
            next = e->next;
            if (e->string[0] != '=' || strcasecmp(e->string + 1, g_from_account) == 0 || cJSON_HasObjectItem(had, e->string) || !ns_refuses(e->string + 1, NS_NEVEROP)) continue;
            entry_info_set(to, "access", e->string, NULL, NULL);
            cJSON_Delete(cJSON_DetachItemViaPointer(access, e));
            skipped++;
        }
    }
    cJSON_Delete(had);
    if (!locked) rec_set_str(to, "topic", ""); /* TOPICLOCK came with it: the topic it has now is the one locked (SVCTOPIC, from the sweep below) */
    store_save();
    if (sits(to) && !sat) wire_join(chan);
    else if (sat && !sits(to)) wire_part(chan);
    apply_mlock(to, chan);
    wire_svcmembers(chan);
    snprintf(m, sizeof m, "%s of %s now %s %s's%s", !what ? "The access list, AKICK list, settings and bot settings" : !strcasecmp(what, "ACCESS") ? "The access list" :
             !strcasecmp(what, "AKICK") ? "The AKICK list" : !strcasecmp(what, "BOT") ? "The BotServ settings" : "The settings", chan,
             what && (!strcasecmp(what, "ACCESS") || !strcasecmp(what, "AKICK")) ? "is" : "are", rec_str(from, "name"), skipped ? ", without those who don't want to be given access (NEVEROP)" : "");
    reply(from_nick, m);
    audit(from_nick, chan, "CLONE from %s: %s", rec_str(from, "name"), what ? what : "everything");
}

/* TOPIC sets the topic outright. TOPICAPPEND/TOPICPREPEND/TOPICSWAP build on the live topic, which ChanServ only
 * tracks under TOPICLOCK, so they ask the hub (SVCTOPIC <chan>) and finish in topic_pending_done when it answers. */
enum { TOP_SET, TOP_APPEND, TOP_PREPEND, TOP_SWAP };
#define CS_TOPICLEN 307 /* the ircd's TOPICLEN (TOPIC_MAX_LEN) */
/* ponytail: 8 slots, the oldest is overwritten; an unanswered request ages out after 30s */
static struct { char chan[128], nick[64], text[CS_TOPICLEN + 1]; int op, fantasy; time_t at; } g_topic_pend[8];
static int g_topic_pend_next;

static void cmd_svc_topic(const char *from_nick, char *args, const char *verb, int op) {
    char *save = NULL;
    char *chan = strtok_r(args, " ", &save);
    const char *syn = op == TOP_SWAP ? "<search>:<replace>" : "<text>";
    char err[200];
    if (!chan) { snprintf(err, sizeof err, "Syntax: %s <#channel> %s [password]", verb, syn); reply(from_nick, err); return; }
    if (!authorize(from_nick, chan, save, 'h', NULL)) return;
    char topic[CS_TOPICLEN + 1];
    snprintf(topic, sizeof topic, "%.*s", save ? irc_cut(save, CS_TOPICLEN) : 0, save ? save : "");
    if (op != TOP_SET && (!topic[0] || (op == TOP_SWAP && (topic[0] == ':' || !strchr(topic, ':'))))) {
        snprintf(err, sizeof err, "Syntax: %s <#channel> %s [password]", verb, syn); reply(from_nick, err); return;
    }
    audit(from_nick, chan, "%s %s", verb, topic);
    if (op == TOP_SET) {
        wire_topic(chan, topic);
        char msg[300]; snprintf(msg, sizeof msg, topic[0] ? "Topic set on %s" : "Topic cleared on %s", chan);
        reply_seen(from_nick, msg);
        return;
    }
    int k = g_topic_pend_next++ % 8;
    snprintf(g_topic_pend[k].chan, sizeof g_topic_pend[k].chan, "%s", chan);
    snprintf(g_topic_pend[k].nick, sizeof g_topic_pend[k].nick, "%s", from_nick);
    snprintf(g_topic_pend[k].text, sizeof g_topic_pend[k].text, "%s", topic);
    g_topic_pend[k].op = op;
    g_topic_pend[k].fantasy = g_fantasy[0] != '\0';
    g_topic_pend[k].at = time(NULL);
    char line[300];
    irc_build(line, sizeof line, NULL, 0, NULL, "SVCTOPIC", (const char *[]){chan}, 1, NULL);
    queue_line(line);
}

/* SVCTOPIC <chan> [:<topic>] from the hub: finish any TOPICAPPEND/TOPICPREPEND/TOPICSWAP waiting on it. No topic
 * parameter = no such channel. */
static void topic_pending_done(const irc_message_t *msg) {
    char want[128], have[128];
    irc_casefold(want, sizeof want, msg->params[0]);
    time_t now = time(NULL);
    for (int k = 0; k < 8; k++, g_fantasy[0] = '\0') {
        if (!g_topic_pend[k].at) continue;
        if (now - g_topic_pend[k].at > 30) { g_topic_pend[k].at = 0; continue; }
        irc_casefold(have, sizeof have, g_topic_pend[k].chan);
        if (strcmp(want, have) != 0) continue;
        g_topic_pend[k].at = 0;
        if (g_topic_pend[k].fantasy) snprintf(g_fantasy, sizeof g_fantasy, "%s", g_topic_pend[k].chan);
        const char *nick = g_topic_pend[k].nick, *text = g_topic_pend[k].text;
        char out[700], note[400];
        if (msg->nparams < 2) {
            snprintf(note, sizeof note, "%s is empty right now (nobody in it), so it has no topic to change", msg->params[0]);
            reply(nick, note);
            continue;
        }
        const char *cur = msg->params[msg->nparams - 1];
        if (g_topic_pend[k].op == TOP_SWAP) {
            const char *colon = strchr(text, ':');
            size_t sl = (size_t)(colon - text);
            const char *hit = NULL;
            for (const char *q = cur; *q && !hit; q++) if (strncmp(q, text, sl) == 0) hit = q;
            if (!hit) {
                snprintf(note, sizeof note, "\"%.*s\" isn't in the topic of %s", (int)sl, text, msg->params[0]);
                reply(nick, note);
                continue;
            }
            snprintf(out, sizeof out, "%.*s%s%s", (int)(hit - cur), cur, colon + 1, hit + sl);
        } else if (!cur[0]) {
            snprintf(out, sizeof out, "%s", text);
        } else if (g_topic_pend[k].op == TOP_APPEND) {
            snprintf(out, sizeof out, "%s | %s", cur, text);
        } else {
            snprintf(out, sizeof out, "%s | %s", text, cur);
        }
        if (strlen(out) > CS_TOPICLEN) {
            snprintf(note, sizeof note, "That would make the topic of %s %zu characters; the limit is %d",
                     msg->params[0], strlen(out), CS_TOPICLEN);
            reply(nick, note);
            continue;
        }
        wire_topic(msg->params[0], out);
        snprintf(note, sizeof note, "Topic set on %s", msg->params[0]);
        reply_seen(nick, note);
    }
}

static int help_name_is(const char *names, const char *want, size_t wlen, int prefix) {
    for (const char *p = names; *p;) {
        size_t len = strcspn(p, "|");
        if (prefix ? (len > wlen && p[wlen] == ' ' && strncasecmp(p, want, wlen) == 0)
                   : (len == wlen && strncasecmp(p, want, wlen) == 0)) return 1;
        p += len;
        if (*p) p++;
    }
    return 0;
}

/* A help line starting with one of these labels shows the label in bold (\002), so syntax and examples stand out. */
static size_t help_label(const char *p, size_t len) {
    static const char *const L[] = {"Syntax:", "Examples:", "Example:", "Levels:", "Note:", "Tip:"};
    for (size_t i = 0; i < sizeof L / sizeof *L; i++) {
        size_t n = strlen(L[i]);
        if (n <= len && strncmp(p, L[i], n) == 0) return n;
    }
    return 0;
}

static void help_entry(const svc_help_t *e, void (*out)(const char *, const char *), const char *to) {
    char line[400];
    for (const char *p = e->text; *p;) {
        size_t len = strcspn(p, "\n"), lab = help_label(p, len);
        if (lab) snprintf(line, sizeof line, "\002%.*s\002%.*s", (int)lab, p, (int)(len - lab), p + lab);
        else snprintf(line, sizeof line, "%.*s", (int)len, p);
        out(to, line);
        p += len;
        if (*p) p++;
    }
}

void svc_help(const char *svc, const char *intro, const svc_help_t *t, size_t n, const char *args, int admin,
              void (*out)(const char *to, const char *line), const char *to) {
    char want[100], line[400];
    size_t w = 0;
    if (!args) args = "";
    for (const char *p = args, *end = args + irc_cut(args, sizeof want - 1); p < end; p++) /* "  set   mlock " -> "set mlock" */
        if (*p != ' ' || (w && want[w - 1] != ' ')) want[w++] = *p;
    while (w && want[w - 1] == ' ') w--;
    want[w] = '\0';
    if (!w) {
        snprintf(line, sizeof line, "%s commands -- /msg %s HELP <command> for details and examples:", svc, svc);
        out(to, line);
        if (intro) help_entry(&(svc_help_t){NULL, NULL, intro, 0}, out, to);
        for (size_t i = 0; i < n; i++) {
            if (t[i].admin && !admin) continue;
            int nl = (int)strcspn(t[i].names, "|"); /* the name in bold, padded outside the bold so the summaries line up */
            snprintf(line, sizeof line, "  \002%.*s\002%*s %s", nl, t[i].names, nl < 16 ? 16 - nl : 0, "", t[i].summary);
            out(to, line);
        }
        return;
    }
    /* Exact name; else every entry under it (HELP SET); else the first word alone (HELP ACCESS ADD #chan). */
    for (int pass = 0; pass < 3; pass++) {
        size_t len = pass == 2 ? strcspn(want, " ") : w;
        if (pass == 2 && len == w) break;
        int shown = 0;
        for (size_t i = 0; i < n; i++) {
            if ((t[i].admin && !admin) || !help_name_is(t[i].names, want, len, pass == 1)) continue;
            if (shown++) out(to, " ");
            help_entry(&t[i], out, to);
        }
        if (shown) return;
    }
    snprintf(line, sizeof line, "No help for %s -- /msg %s HELP lists the commands", want, svc);
    out(to, line);
}

static const svc_help_t CS_HELP[] = {
    {"LEVELS|ACCESS LEVELS", "what each access level (v h o a q) may do",
     "Logged in to NickServ (or SASL)? No password needed: the founder account can do everything, and an\n"
     "=account ACCESS entry can do what its level allows:\n"
     "  v  VOICE/DEVOICE yourself, INVITE/UNBAN yourself, GETKEY, ACCESS LIST, AKICK LIST, STATUS and SEEN of others\n"
     "  h  + KICK, BAN, MUTE/UNMUTE, TOPIC/TOPICAPPEND/TOPICPREPEND/TOPICSWAP, HALFOP yourself, VOICE/INVITE/UNBAN others\n"
     "  o  + OP/DEOP, HALFOP others, MODE, AKICK ADD/DEL, CLEAR BANS\n"
     "  a  + TOPICLOCK, SYNC, ACCESS ADD/DEL (below your level), ADMIN yourself\n"
     "  q  + SET (not FOUNDER), JOIN/PART, OWNER yourself, ADMIN others\n"
     "  founder  DROP, SETPASS, SET FOUNDER, SUCCESSOR, CLEAR USERS, CLONE, OWNER others\n"
     "KICK, BAN, MUTE, AKICK and taking a rank away never work on someone at or above your own level (the founder can act\n"
     "on anyone).\n"
     "The channel password still works for everything; IDENTIFY with it counts as founder until you quit.\n"
     "Kicks and bans carry the nick of whoever asked for them, and the services log keeps who changed what.", 0},
    {"REGISTER", "register a channel you op",
     "Syntax: REGISTER #channel <password>\n"
     "Registers a channel you hold ops (@) in, so it is yours even when everyone leaves. Log in to NickServ\n"
     "first: your account becomes the founder, so you never need the password yourself. The password is the\n"
     "channel's master key -- keep it safe, whoever has it is founder too.\n"
     "How to: /join #mychan (an empty channel makes you its op), then REGISTER it. Afterwards the channel\n"
     "shows +r, you are opped on join, and ACCESS, AKICK, MLOCK and the rest are yours to set up.\n"
     "An account can found a limited number of channels; DROP one you no longer use.\n"
     "\"You must be a channel operator there\" means someone else holds the channel: ask them to op you.\n"
     "Example: /msg ChanServ REGISTER #mychan s3cretpass", 0},
    {"IDENTIFY", "become founder for this session",
     "Syntax: IDENTIFY #channel [password]\n"
     "Counts you as founder until you quit, so later commands need no password, and gives you founder\n"
     "status in the channel now. Without a password it works when you are logged in to the founder account.\n"
     "Use it when you are not logged in to that account, e.g. a founder sharing the channel password.\n"
     "Example: /msg ChanServ IDENTIFY #mychan s3cretpass", 0},
    {"DROP", "unregister a channel (founder)",
     "Syntax: DROP #channel [password]\n"
     "Unregisters the channel: its access list, AKICKs, mode lock and settings are deleted, and anyone can\n"
     "register it again. Cannot be undone. Founder only. To hand the channel over instead, use SET FOUNDER.\n"
     "Example: /msg ChanServ DROP #mychan s3cretpass", 0},
    {"JOIN", "ChanServ joins and keeps the channel alive",
     "Syntax: JOIN #channel [password]\n"
     "ChanServ joins and stays, so the channel never empties out and is never destroyed (modes, bans and topic\n"
     "survive). ENTRYMSG is only sent while ChanServ is in the channel. Needs level q. A bot assigned with\n"
     "BotServ stays in its place.\n"
     "Example: /msg ChanServ JOIN #mychan", 0},
    {"PART", "ChanServ leaves (undoes JOIN)",
     "Syntax: PART #channel [password]\n"
     "ChanServ leaves the channel. Needs level q.\n"
     "Example: /msg ChanServ PART #mychan", 0},
    {"SETPASS", "change the channel password (founder)",
     "Syntax: SETPASS #channel [old-password] <new-password>\n"
     "Changes the founder password. The old one can be left out when you are IDENTIFY'd or logged in to the\n"
     "founder account.\n"
     "Examples: /msg ChanServ SETPASS #mychan oldpass newpass\n"
     "          /msg ChanServ SETPASS #mychan newpass", 0},
    {"TOPICLOCK", "restore the topic when ChanServ rejoins",
     "Syntax: TOPICLOCK #channel ON|OFF [password]\n"
     "ON remembers the current topic and puts it back whenever ChanServ (re)joins: after a server restart,\n"
     "or when the channel emptied out. Needs level a.\n"
     "Example: /msg ChanServ TOPICLOCK #mychan ON", 0},
    {"INFO", "registration, founder and settings of a channel",
     "Syntax: INFO #channel\n"
     "Shows when the channel was registered, its founder, DESC, URL, and whether JOIN (guard), TOPICLOCK and\n"
     "the SET options are on. Anyone can ask; it is also how to find out who to contact about a channel. The\n"
     "successor is shown to those on the access list only.\n"
     "Example: /msg ChanServ INFO #mychan", 0},
    {"LIST", "registered channels",
     "Syntax: LIST [pattern]\n"
     "Lists registered channels matching a * and ? pattern (all of them without one), with their DESC.\n"
     "PRIVATE channels are left out unless they are yours. At most 50 are shown.\n"
     "Examples: /msg ChanServ LIST\n"
     "          /msg ChanServ LIST #sekur*", 0},
    {"ACCESS|ACCESS ADD|ACCESS DEL|ACCESS LIST|NOAUTO", "who gets +v/+h/+o/+a/+q, on join or when they ask",
     "Syntax: ACCESS #channel ADD <mask> <v|h|o|a|q> [NOAUTO] [password]\n"
     "        ACCESS #channel DEL <mask> [password]\n"
     "        ACCESS #channel LIST [password]\n"
     "ADD gives everyone matching <mask> that rank on every JOIN, and lets them use the ChanServ commands of\n"
     "that level (HELP LEVELS). The mask is a host (*.example.com), user@host or nick!user@host -- a host is\n"
     "always required, so a nick alone never matches. =account matches a NickServ account instead: use it when\n"
     "host masking is on, since a cloaked host changes and a hostmask can stop matching. !group matches every\n"
     "member of a GroupServ group (HELP in GroupServ): manage a team once, use it in many channels. You can only\n"
     "add or remove levels below your own (level a and up), but you may always DEL your own =account. LIST needs level\n"
     "v; it shows who added each and when, and when somebody it matches was last in the channel. An account that set\n"
     "NEVEROP in NickServ can't be added by others.\n"
     "NOAUTO, for an =account or !group: they join without the mode and take it when they need it (OP #channel,\n"
     "HALFOP #channel ...). If another entry matches them too, that one still gives its own mode on join.\n"
     "To change an entry, ADD it again with or without NOAUTO.\n"
     "Examples: /msg ChanServ ACCESS #mychan ADD =alice o\n"
     "          /msg ChanServ ACCESS #mychan ADD =bob h NOAUTO\n"
     "          /msg ChanServ ACCESS #mychan ADD !staff o\n"
     "          /msg ChanServ ACCESS #mychan ADD *!*@*.example.com v\n"
     "          /msg ChanServ ACCESS #mychan DEL =alice\n"
     "          /msg ChanServ ACCESS #mychan LIST", 0},
    {"AKICK|AKICK ADD|AKICK DEL|AKICK LIST", "auto-kick and ban on join",
     "Syntax: AKICK #channel ADD <mask> [+time] [reason] [password]\n"
     "        AKICK #channel DEL <mask> [password]\n"
     "        AKICK #channel LIST [password]\n"
     "Anyone matching <mask> is banned and kicked when they join. Same mask forms as ACCESS (but not a !group);\n"
     "=account is the one that still holds when someone's host or cloak changes. They see the reason when they are\n"
     "kicked. It never applies to the founder, nor a host mask to anyone with level o or above: name their =account,\n"
     "for which your level must be above theirs. With a time (+90m, +12h, +30d) the entry and its ban go away by themselves. ADD the same mask again to\n"
     "change the reason or the time. LIST also shows who added each, and when. ADD and DEL need level o, LIST v.\n"
     "Examples: /msg ChanServ AKICK #mychan ADD =spammer advertising in private\n"
     "          /msg ChanServ AKICK #mychan ADD =troll +7d come back when you are calmer\n"
     "          /msg ChanServ AKICK #mychan ADD *!*@203.0.113.*\n"
     "          /msg ChanServ AKICK #mychan DEL =spammer", 0},
    {"SUCCESSOR|SUCCESSOR SET", "who gets the channel when your account is gone (founder)",
     "Syntax: SUCCESSOR #channel SET <account|-> [password]\n"
     "Names the NickServ account that becomes founder by itself if the founder's account is ever dropped or\n"
     "expires. Until then it gives them nothing: being offline, however long, doesn't pass the channel on. The old\n"
     "channel password stops working then, and the new founder gets a memo. - clears it. To hand the channel over\n"
     "now, use SET FOUNDER. Founder only.\n"
     "Example: /msg ChanServ SUCCESSOR #mychan SET bob", 0},
    {"SET MLOCK|MLOCK", "lock channel modes on or off",
     "Syntax: SET #channel MLOCK <+modes-modes [params]> [password]\n"
     "ChanServ puts back any locked mode that gets changed. k l f j L take their parameters in order; no sign\n"
     "means +. An empty lock clears it. Needs level q.\n"
     "Examples: /msg ChanServ SET #mychan MLOCK +nt-s\n"
     "          /msg ChanServ SET #mychan MLOCK +ntk secretkey\n"
     "          /msg ChanServ SET #mychan MLOCK", 0},
    {"SET FOUNDER|FOUNDER", "the founder account (founder)",
     "Syntax: SET #channel FOUNDER <account|-> [password]\n"
     "Makes a NickServ account the founder: whoever is logged in to it is recognised on join and needs no\n"
     "password (or * where a password is asked). This is how to give a channel to someone else: they get\n"
     "full control, so change the channel password too (SETPASS). - clears the founder account.\n"
     "Example: /msg ChanServ SET #mychan FOUNDER alice s3cretpass", 0},
    {"SET PRIVATE|SET RESTRICTED|SET SECUREOPS|PRIVATE|RESTRICTED|SECUREOPS", "PRIVATE, RESTRICTED, SECUREOPS",
     "Syntax: SET #channel PRIVATE|RESTRICTED|SECUREOPS ON|OFF [password]\n"
     "  PRIVATE     hides the channel from ChanServ LIST\n"
     "  RESTRICTED  kicks anyone who joins without an ACCESS entry\n"
     "  SECUREOPS   takes +o away from anyone the access list doesn't give it to\n"
     "Needs level q.\n"
     "Example: /msg ChanServ SET #mychan SECUREOPS ON", 0},
    {"SET DESC|SET URL|SET ENTRYMSG|DESC|URL|ENTRYMSG", "description, URL, message on join",
     "Syntax: SET #channel DESC|URL|ENTRYMSG <text> [password]\n"
     "DESC and URL are shown by INFO (DESC also by LIST); ENTRYMSG is sent as a notice to whoever joins,\n"
     "while ChanServ sits in the channel (JOIN). Empty text clears it. Needs level q.\n"
     "Examples: /msg ChanServ SET #mychan DESC Talk about anything\n"
     "          /msg ChanServ SET #mychan ENTRYMSG Welcome! Read the topic first.", 0},
    {"OP|DEOP|VOICE|DEVOICE|HALFOP|DEHALFOP|ADMIN|DEADMIN|OWNER|DEOWNER", "also DEOP, (DE)VOICE, (DE)HALFOP, (DE)ADMIN, (DE)OWNER",
     "Syntax: OP|DEOP|VOICE|DEVOICE|HALFOP|DEHALFOP|ADMIN|DEADMIN|OWNER|DEOWNER #channel [nick] [password]\n"
     "Gives or takes that rank (+o +v +h +a +q). Without a nick it is you. Each needs a level: HELP LEVELS.\n"
     "Examples: /msg ChanServ OP #mychan\n"
     "          /msg ChanServ VOICE #mychan bob\n"
     "          /msg ChanServ DEOP #mychan bob", 0},
    {"INVITE", "invite yourself or someone in",
     "Syntax: INVITE #channel [nick] [password]\n"
     "Invites you (or nick) into the channel. Yourself needs level v, someone else h.\n"
     "Examples: /msg ChanServ INVITE #mychan\n"
     "          /msg ChanServ INVITE #mychan bob", 0},
    {"UNBAN", "remove the bans matching you or someone",
     "Syntax: UNBAN #channel [nick] [password]\n"
     "Removes every ban that matches you, or nick by the host everyone sees or their account (a ban on somebody's real\n"
     "address stays: take it off with /mode -b). Yourself needs level v, someone else h. Banned from your\n"
     "own channel? Send this from outside it, then /join again (an AKICK still applies: AKICK DEL it first).\n"
     "Examples: /msg ChanServ UNBAN #mychan\n"
     "          /msg ChanServ UNBAN #mychan bob", 0},
    {"KICK", "kick someone out",
     "Syntax: KICK #channel <nick> [reason] [password]\n"
     "Kicks nick, who must be below your level. Your nick is added to the reason. Needs level h. To keep someone\n"
     "out for good, AKICK them.\n"
     "Example: /msg ChanServ KICK #mychan troll stop flooding", 0},
    {"BAN", "ban someone and kick them",
     "Syntax: BAN #channel <nick|mask> [+time] [reason] [password]\n"
     "Bans a nick that is in the channel by the host everyone sees, and kicks it; they must be below your level.\n"
     "A mask (*!*@host, user@host, =account) is only banned, for someone who isn't there now. With a time (+90m,\n"
     "+12h, +30d) it is lifted by itself, else with UNBAN; AKICK also remembers it when the channel empties. To let\n"
     "them stay but not talk, use MUTE. Needs level h.\n"
     "Examples: /msg ChanServ BAN #mychan troll enough now\n"
     "          /msg ChanServ BAN #mychan troll +2h enough now\n"
     "          /msg ChanServ BAN #mychan *!*@*.example.com", 0},
    {"MUTE", "let someone stay, but not talk",
     "Syntax: MUTE #channel <nick|mask> [+time] [reason] [password]\n"
     "They can stay and read, but nothing they say gets through, whatever nick they take. Somebody with a voice loses it.\n"
     "Ops and halfops can't be muted: take that first. They are told, with the reason. A time (+30m, +2h) ends it by\n"
     "itself, else UNMUTE. A mask (*!*@host, =account) works too. Needs level h; they must be below your level.\n"
     "Examples: /msg ChanServ MUTE #mychan bob +30m calm down\n"
     "          /msg ChanServ MUTE #mychan *!*@*.example.com", 0},
    {"UNMUTE", "let someone talk again",
     "Syntax: UNMUTE #channel [nick] [password]\n"
     "Removes every mute that matches nick (you, without one): by the host everyone sees, or their account. Bans stay:\n"
     "UNBAN is for those. Needs level h.\n"
     "Example: /msg ChanServ UNMUTE #mychan bob", 0},
    {"MODE", "see or change the channel's modes",
     "Syntax: MODE #channel [<+modes-modes> [params]] [password]\n"
     "Changes channel modes as an op would, without having ops now. Without modes it shows the ones that are set.\n"
     "k l f j L take their parameters in order; -k needs none. A mode locked by SET MLOCK can't be changed here.\n"
     "Ranks have their own commands (OP, VOICE ...), and so do bans (BAN, MUTE). Needs level o.\n"
     "Examples: /msg ChanServ MODE #mychan +ml 50\n"
     "          /msg ChanServ MODE #mychan -k\n"
     "          /msg ChanServ MODE #mychan", 0},
    {"GETKEY", "the key (+k) of a channel you have access to",
     "Syntax: GETKEY #channel [password]\n"
     "Tells you the key, so you can join. Needs level v.\n"
     "Example: /msg ChanServ GETKEY #mychan", 0},
    {"STATUS|WHY", "your access, or somebody's, and where it comes from",
     "Syntax: STATUS #channel [nick] [password]\n"
     "Shows the level, the ACCESS entries it comes from (their account, a !group, a host), the AKICK entries that match,\n"
     "why ChanServ gives no mode on join, and the mode they have now. Works for people who are not in the channel too.\n"
     "About yourself anybody can ask; about others you need level v, and it leaves out the entries for a host, because\n"
     "they would tell you somebody's real address. WHY is the same command.\n"
     "Examples: /msg ChanServ STATUS #mychan\n"
     "          /msg ChanServ STATUS #mychan bob", 0},
    {"SEEN", "when somebody on the access list was last here",
     "Syntax: SEEN #channel <nick> [password]\n"
     "Kept for accounts on the channel's access list (through a !group too) and the founder. Needs level v.\n"
     "Example: /msg ChanServ SEEN #mychan bob", 0},
    {"SYNC", "give everybody here the mode of their access",
     "Syntax: SYNC #channel [password]\n"
     "Goes through everybody in the channel and gives them the mode they would get on join, e.g. after many ACCESS\n"
     "changes or when somebody took the modes away. It never gives one to NOAUTO entries. Needs level a.\n"
     "Example: /msg ChanServ SYNC #mychan", 0},
    {"CLEAR|CLEAR USERS|CLEAR BANS", "empty the ban list, or the channel",
     "Syntax: CLEAR #channel BANS [password]\n"
     "        CLEAR #channel USERS [reason] [password]\n"
     "BANS removes every ban and mute (level o); the AKICK list stays. USERS kicks everybody but you (founder). They\n"
     "can come back: lock the channel first (SET MLOCK +i) if they shouldn't.\n"
     "Examples: /msg ChanServ CLEAR #mychan BANS\n"
     "          /msg ChanServ CLEAR #mychan USERS we start again in five minutes", 0},
    {"CLONE", "copy one channel's setup to another (founder)",
     "Syntax: CLONE #from #to [ACCESS|AKICK|SETTINGS|BOT]\n"
     "Gives #to the access list, AKICK list, settings (SET, JOIN, TOPICLOCK, MLOCK) and bot settings of #from, or only the\n"
     "part you name. What #to had there is replaced. You must be the founder of both; founder, password, successor,\n"
     "topic and the bot itself are not copied, nor accounts that set NEVEROP in NickServ.\n"
     "Example: /msg ChanServ CLONE #mychan #mychan-dev ACCESS", 0},
    {"TOPIC", "set the topic",
     "Syntax: TOPIC #channel <text> [password]\n"
     "Sets the topic through ChanServ, even when you have no ops; without <text> it is cleared. Needs level h.\n"
     "Example: /msg ChanServ TOPIC #mychan Welcome to #mychan | rules: be nice", 0},
    {"TOPICAPPEND|TOPICPREPEND", "also TOPICPREPEND: add to the topic",
     "Syntax: TOPICAPPEND|TOPICPREPEND #channel <text> [password]\n"
     "Adds <text> after (APPEND) or before (PREPEND) the current topic, joined by \" | \". Needs level h.\n"
     "Example: /msg ChanServ TOPICAPPEND #mychan meeting Friday 18:00 UTC", 0},
    {"TOPICSWAP", "replace part of the topic",
     "Syntax: TOPICSWAP #channel <search>:<replace> [password]\n"
     "Replaces the first <search> in the topic with <replace>. Needs level h.\n"
     "Example: /msg ChanServ TOPICSWAP #mychan Friday:Saturday", 0},
    {"HELP", "this list, or HELP <command>",
     "Syntax: HELP [command [subcommand]]\n"
     "Examples: /msg ChanServ HELP ACCESS\n"
     "          /msg ChanServ HELP SET MLOCK\n"
     "          /msg ChanServ HELP SET", 0},
    {"SUSPEND", "(admin) close a channel",
     "Syntax: SUSPEND #channel [+time] [reason]\n"
     "Closes a registered channel: everyone is kicked, nobody can join, and its founder and access list can't use\n"
     "ChanServ on it. It stays registered, so nobody else can take it, and doesn't expire. With a time (+12h, +30d) it\n"
     "opens again by itself. SUSPEND it again to change the time or the reason, which everyone can see in INFO.\n"
     "Example: /msg ChanServ SUSPEND #warez +30d illegal downloads", 1},
    {"UNSUSPEND", "(admin) open a suspended channel again",
     "Syntax: UNSUSPEND #channel\n"
     "Example: /msg ChanServ UNSUSPEND #warez", 1},
    {"FTRANSFER", "(admin) give a channel to another account",
     "Syntax: FTRANSFER #channel <account>\n"
     "Makes the account the founder without the channel's password, for a channel whose founder is gone or whose\n"
     "password was stolen. The old password stops working and the successor is cleared; the access list stays, so\n"
     "the new founder should look through it. They get a memo.\n"
     "Example: /msg ChanServ FTRANSFER #oldchan alice", 1},
    {"FDROP", "(admin) unregister a channel",
     "Syntax: FDROP #channel\n"
     "Unregisters a channel without its password. Cannot be undone, and anyone can register it again: to keep it\n"
     "closed, SUSPEND it.\n"
     "Example: /msg ChanServ FDROP #oldchan", 1},
    {"NOEXPIRE", "(admin) keep a channel from expiring",
     "Syntax: NOEXPIRE #channel ON|OFF\n"
     "With [chanserv] expire_days set, a channel nobody on its access list uses for that long is dropped. ON keeps\n"
     "this one forever.\n"
     "Example: /msg ChanServ NOEXPIRE #help ON", 1},
    {"LIST SUSPENDED|LIST NOEXPIRE", "(admin) only the suspended, or the never expiring, channels",
     "Syntax: LIST <pattern> SUSPENDED|NOEXPIRE\n"
     "For services admins LIST shows PRIVATE channels too.\n"
     "Example: /msg ChanServ LIST * SUSPENDED", 1},
};

static void cmd_help(const char *from_nick, char *args) {
    svc_help("ChanServ", "  ChanServ keeps registered channels yours: founder, access list (auto-op/voice), bans and locks.\n"
             "  Logged in to NickServ? Your account's access level decides what you may do (HELP LEVELS);\n"
             "  [password] is the channel password, needed only without that. New here? HELP REGISTER.",
             CS_HELP, sizeof CS_HELP / sizeof *CS_HELP, args, ns_is_admin_account(g_from_account), reply, from_nick);
}

#define CTCP_DELIM '\x01'

/* CTCP VERSION only -- matches Python's _handle_ctcp (unrecognized CTCPs are
 * silently dropped, never a noisy error reply, since some clients/bots probe
 * this speculatively). */
static void handle_ctcp(const char *from_nick, const char *text) {
    size_t len = strlen(text);
    if (len < 2 || text[0] != CTCP_DELIM) return;
    char inner[256];
    size_t n = len - 1;
    if (text[len - 1] == CTCP_DELIM) n--;
    if (n >= sizeof inner) n = sizeof inner - 1;
    memcpy(inner, text + 1, n);
    inner[n] = '\0';
    char *save = NULL;
    char *verb = strtok_r(inner, " ", &save);
    if (verb && strcasecmp(verb, "VERSION") == 0) {
        char line[300];
        snprintf(line, sizeof line, "%cVERSION ChanServ v%s -- SekurIRCd channel services (services/chanserv.c), "
                 "https://github.com/gcanosa/SekurIRCd%c", CTCP_DELIM, CHANSERV_VERSION, CTCP_DELIM);
        reply(from_nick, line);
    }
}

static void dispatch_privmsg(const char *from_nick, const char *from_prefix, const char *text) {
    if (text[0] == CTCP_DELIM) { handle_ctcp(from_nick, text); return; }
    char buf[512];
    snprintf(buf, sizeof buf, "%s", text);
    char *save = NULL;
    char *verb = strtok_r(buf, " ", &save);
    if (!verb) return;
    char *rest = save;
    char empty[1] = "";
    if (!rest) rest = empty;

    if (strcasecmp(verb, "REGISTER") == 0) cmd_register(from_nick, rest);
    else if (strcasecmp(verb, "IDENTIFY") == 0) cmd_identify(from_nick, rest);
    else if (strcasecmp(verb, "DROP") == 0) cmd_drop(from_nick, rest);
    else if (strcasecmp(verb, "JOIN") == 0) cmd_guard_join(from_nick, rest);
    else if (strcasecmp(verb, "PART") == 0) cmd_guard_part(from_nick, rest);
    else if (strcasecmp(verb, "SETPASS") == 0) cmd_setpass(from_nick, rest);
    else if (strcasecmp(verb, "TOPICLOCK") == 0) cmd_topiclock(from_nick, rest);
    else if (strcasecmp(verb, "INFO") == 0) cmd_info(from_nick, rest);
    else if (strcasecmp(verb, "ACCESS") == 0) cmd_access(from_nick, rest);
    else if (strcasecmp(verb, "AKICK") == 0) cmd_akick(from_nick, rest);
    else if (strcasecmp(verb, "SUCCESSOR") == 0) cmd_successor(from_nick, rest);
    else if (strcasecmp(verb, "SET") == 0) cmd_set(from_nick, rest);
    else if (strcasecmp(verb, "LIST") == 0) cmd_list_channels(from_nick, rest);
    else if (strcasecmp(verb, "OWNER") == 0) cmd_chanmode_one(from_nick, rest, "OWNER", '+', 'q');
    else if (strcasecmp(verb, "DEOWNER") == 0) cmd_chanmode_one(from_nick, rest, "DEOWNER", '-', 'q');
    else if (strcasecmp(verb, "ADMIN") == 0) cmd_chanmode_one(from_nick, rest, "ADMIN", '+', 'a');
    else if (strcasecmp(verb, "DEADMIN") == 0) cmd_chanmode_one(from_nick, rest, "DEADMIN", '-', 'a');
    else if (strcasecmp(verb, "OP") == 0) cmd_chanmode_one(from_nick, rest, "OP", '+', 'o');
    else if (strcasecmp(verb, "DEOP") == 0) cmd_chanmode_one(from_nick, rest, "DEOP", '-', 'o');
    else if (strcasecmp(verb, "VOICE") == 0) cmd_chanmode_one(from_nick, rest, "VOICE", '+', 'v');
    else if (strcasecmp(verb, "DEVOICE") == 0) cmd_chanmode_one(from_nick, rest, "DEVOICE", '-', 'v');
    else if (strcasecmp(verb, "HALFOP") == 0) cmd_chanmode_one(from_nick, rest, "HALFOP", '+', 'h');
    else if (strcasecmp(verb, "DEHALFOP") == 0) cmd_chanmode_one(from_nick, rest, "DEHALFOP", '-', 'h');
    else if (strcasecmp(verb, "INVITE") == 0) cmd_svc_invite(from_nick, rest);
    else if (strcasecmp(verb, "UNBAN") == 0) cmd_svc_unban(from_nick, rest, 0);
    else if (strcasecmp(verb, "UNMUTE") == 0) cmd_svc_unban(from_nick, rest, 1);
    else if (strcasecmp(verb, "KICK") == 0) cmd_svc_kick(from_nick, rest);
    else if (strcasecmp(verb, "BAN") == 0) cmd_svc_ban(from_nick, rest, 0);
    else if (strcasecmp(verb, "MUTE") == 0) cmd_svc_ban(from_nick, rest, 1);
    else if (strcasecmp(verb, "MODE") == 0) cmd_svc_mode(from_nick, rest);
    else if (strcasecmp(verb, "GETKEY") == 0) cmd_getkey(from_nick, rest);
    else if (strcasecmp(verb, "CLEAR") == 0) cmd_clear(from_nick, rest);
    else if (strcasecmp(verb, "SYNC") == 0) cmd_sync(from_nick, rest);
    else if (strcasecmp(verb, "STATUS") == 0 || strcasecmp(verb, "WHY") == 0) cmd_status(from_nick, rest, 0);
    else if (strcasecmp(verb, "SEEN") == 0) cmd_status(from_nick, rest, 1);
    else if (strcasecmp(verb, "CLONE") == 0) cmd_clone(from_nick, rest);
    else if (strcasecmp(verb, "TOPIC") == 0) cmd_svc_topic(from_nick, rest, "TOPIC", TOP_SET);
    else if (strcasecmp(verb, "TOPICAPPEND") == 0) cmd_svc_topic(from_nick, rest, "TOPICAPPEND", TOP_APPEND);
    else if (strcasecmp(verb, "TOPICPREPEND") == 0) cmd_svc_topic(from_nick, rest, "TOPICPREPEND", TOP_PREPEND);
    else if (strcasecmp(verb, "TOPICSWAP") == 0) cmd_svc_topic(from_nick, rest, "TOPICSWAP", TOP_SWAP);
    else if (strcasecmp(verb, "HELP") == 0) cmd_help(from_nick, rest);
    else if (!strcasecmp(verb, "SUSPEND") || !strcasecmp(verb, "UNSUSPEND") || !strcasecmp(verb, "FDROP") || !strcasecmp(verb, "FTRANSFER") || !strcasecmp(verb, "NOEXPIRE"))
        cmd_staff(from_nick, verb, rest);
    else reply(from_nick, "Unknown command. Try HELP.");
}

/* BotServ fantasy: "!op bob" typed in the channel runs OP #channel bob, for people on its access list (botserv.c checked that).
 * The commands left out change who owns the channel, or take a password. */
static const struct { const char *word, *verb; } FANTASY[] = {
    {"op", "OP"}, {"deop", "DEOP"}, {"voice", "VOICE"}, {"devoice", "DEVOICE"}, {"halfop", "HALFOP"}, {"dehalfop", "DEHALFOP"},
    {"admin", "ADMIN"}, {"deadmin", "DEADMIN"}, {"owner", "OWNER"}, {"deowner", "DEOWNER"}, {"kick", "KICK"}, {"k", "KICK"},
    {"ban", "BAN"}, {"b", "BAN"}, {"kickban", "BAN"}, {"kb", "BAN"}, {"unban", "UNBAN"}, {"invite", "INVITE"}, {"topic", "TOPIC"},
    {"topicappend", "TOPICAPPEND"}, {"topicprepend", "TOPICPREPEND"}, {"topicswap", "TOPICSWAP"}, {"akick", "AKICK"},
    {"access", "ACCESS"}, {"info", "INFO"}, {"mute", "MUTE"}, {"unmute", "UNMUTE"}, {"mode", "MODE"}, {"sync", "SYNC"},
    {"status", "STATUS"}, {"why", "STATUS"}, {"seen", "SEEN"}, {"help", "HELP"},
};
void cs_fantasy(const char *chan, const char *nick, const char *account, const char *text) {
    size_t n = strcspn(text, " ");
    const char *rest = text + n, *verb = NULL;
    while (*rest == ' ') rest++;
    for (size_t i = 0; i < sizeof FANTASY / sizeof *FANTASY; i++)
        if (strlen(FANTASY[i].word) == n && strncasecmp(text, FANTASY[i].word, n) == 0) verb = FANTASY[i].verb;
    if (!verb) return; /* another bot's command, or just an exclamation */
    snprintf(g_fantasy, sizeof g_fantasy, "%s", chan);
    snprintf(g_from_account, sizeof g_from_account, "%s", account);
    if (strcmp(verb, "HELP") == 0) {
        reply(nick, "Commands here, as far as your access goes: !op !deop !voice !devoice !halfop !dehalfop !admin !deadmin !owner !deowner");
        reply(nick, "  !kick !ban !mute (nick or mask, +time) !unban !unmute !invite !mode !topic !topicappend !topicprepend !topicswap");
        reply(nick, "  !akick !access !sync !status !seen !info");
        reply(nick, "Without a nick they are about you. /msg ChanServ HELP <command> explains each, HELP LEVELS who may use it.");
    } else if (strcmp(verb, "TOPIC") == 0 && !*rest) reply(nick, "Syntax: !topic <text>"); /* TOPIC alone clears it: too easy to do here */
    else {
        char line[600];
        snprintf(line, sizeof line, "%s %s %s", verb, chan, rest);
        dispatch_privmsg(nick, "", line);
    }
    g_from_account[0] = g_fantasy[0] = '\0';
}

/* Kept out by the AKICK list? Then banned and kicked: 1. The ban comes first, or a client could JOIN / get kicked / JOIN again as
 * fast as the server's flood limits let it. */
static int akicked(cJSON *rec, const char *chan, const char *nick, const char *user, const char *host, const char *account, int ident_confirmed) {
    char ban[300], why[AKICK_REASON + 60];
    const char *entry = akick_matches(rec, nick, user, host, account, ident_confirmed, ban, sizeof ban);
    if (!entry) return 0;
    const char *reason = rec_str(entry_info(rec, "akick", entry), "reason");
    snprintf(why, sizeof why, "Banned from this channel (AKICK)%s%s", reason[0] ? ": " : "", reason);
    wire_mode(chan, "+b", ban);
    wire_kick(chan, nick, why);
    return 1;
}

/* A suspended channel lets nobody in but services admins (who may look at it). 1 = it is one, and this member is dealt with. */
static int suspended_kick(cJSON *rec, const char *chan, const char *nick, const char *account) {
    cJSON *s = suspension(rec);
    if (!s) return 0;
    if (ns_is_admin_account(account)) return 1;
    char why[300];
    snprintf(why, sizeof why, "This channel is suspended%s%.*s", rec_str(s, "reason")[0] ? ": " : "", irc_cut(rec_str(s, "reason"), 200), rec_str(s, "reason"));
    wire_kick(chan, nick, why);
    return 1;
}

/* --- SVCJOIN: someone joined a channel ChanServ is sitting in (GUARD) --
 * apply AKICK, an ENTRYMSG notice, or an ACCESS auto-op/halfop/voice. --- */
static void handle_svcjoin(irc_message_t *msg) {
    if (msg->nparams < 4) return;
    const char *chan = msg->params[0], *nick = msg->params[1];
    const char *user = msg->params[2], *host = msg->params[3];
    const char *account = msg->nparams >= 5 ? msg->params[4] : "*";
    /* 6th field (added alongside irc_mask_match's ident_confirmed parameter);
     * an older ircd that doesn't send it degrades to the pre-fix behaviour. */
    int ident_confirmed = msg->nparams >= 6 && msg->params[5][0] == '1';
    cJSON *rec = store_get(chan);
    if (!rec) return;
    if (suspended_kick(rec, chan, nick, account) || akicked(rec, chan, nick, user, host, account, ident_confirmed)) return;
    /* The founder's account is recognised on join: no password, no IDENTIFY. */
    const char *fa = rec_str(rec, "founder");
    int is_founder = fa[0] && account[0] && account[0] != '*' && strcasecmp(fa, account) == 0;
    char autolvl;
    const char *level = access_level_for(rec, nick, user, host, account, ident_confirmed, &autolvl);

    if (rec_bool(rec, "restricted") && !is_founder && !level[0] && !is_identified(chan, nick)) {
        /* RESTRICTED: only the access list (and the founder) may be here. Ban the host too, so it can't rejoin in a loop. */
        char rban[300];
        snprintf(rban, sizeof rban, "*!*@%s", msg->nparams >= 7 ? msg->params[6] : host); /* the host others see: `host` is the real one */
        wire_mode(chan, "+b", rban);
        wire_kick(chan, nick, "This channel is restricted to its access list");
        return;
    }
    if (is_founder || level[0] || is_identified(chan, nick)) touch_last_used(rec);
    if (is_founder || level[0]) seen_here(rec, nick, user, host, account, ident_confirmed);
    const char *entrymsg = rec_str(rec, "entrymsg");
    if (entrymsg[0]) {
        char prefix[320];
        actor_prefix(chan, prefix, sizeof prefix);
        notice_as(prefix, nick, entrymsg);
    }
    if (is_founder || level[0]) bs_joined(rec, chan, nick, account);

    if (is_founder) {
        mark_identified(chan, nick);
        granted_mark(chan, nick);
        char fm[3] = {'+', g_cfg.founder_mode, '\0'};
        if (ns_autoop(account)) wire_mode(chan, fm, nick);
        return;
    }
    if (autolvl) {
        char modestring[3] = {'+', autolvl, '\0'};
        wire_mode(chan, modestring, nick);
    }
    if (level[0]) granted_mark(chan, nick); /* also without a mode now: the one they take goes when their access does */
}

/* SVCNEW: a channel was just created on the ircd. If it's registered, restore what the ircd forgets when a channel
 * dies (+r, MLOCK, GUARD) -- guard_join_all only covers channels that already exist when the link comes up. */
/* Is this incarnation of a registered channel a takeover? Anope's rule: a channel whose TS is newer than the one
 * ChanServ last vetted was recreated since -- by whoever got there first, possibly while services were down or on the
 * far side of a split. The same (or an older) TS is the channel ChanServ already knows: a relinking server bringing
 * it back, not a new one. With no TS stored yet (a record from before this, or a fresh REGISTER) the hub's hint
 * decides. Decided once per incarnation (`g_inc`): the SVCSYNC / SVCMEMBER lines that follow reuse the verdict, and a
 * takeover gets its modes and lists reset (SVCRESET) and +r / MLOCK / the locked topic put back. */
static struct { char chan[128]; long ts; int takeover; } g_inc;

/* `restore`: also put back MLOCK and the locked topic after the reset (the relink sweep; SVCNEW does that itself). */
static int judge_incarnation(cJSON *rec, const char *chan, long ts, int hint, int restore) {
    char cf[128];
    irc_casefold(cf, sizeof cf, chan);
    if (ts > 0 && g_inc.ts == ts && strcmp(g_inc.chan, cf) == 0) return g_inc.takeover;
    long known = (long)rec_num(rec, "ts");
    int takeover = known > 0 ? ts > known : hint;
    if (ts > 0 && ts != known) { rec_set_num(rec, "ts", (double)ts); store_save(); }
    snprintf(g_inc.chan, sizeof g_inc.chan, "%s", cf);
    g_inc.ts = ts;
    g_inc.takeover = takeover;
    if (takeover) {
        wire_svcreset(chan);
        if (restore) apply_mlock(rec, chan); /* SVCRESET never touches +r */
        const char *locked = rec_str(rec, "topic");
        if (rec_bool(rec, "topiclock") && locked[0]) wire_topic(chan, locked);
        log_info("chanserv", "%s was recreated without services watching -- resetting it", chan);
    }
    return takeover;
}

/* Was the last SVCNEW / sync verdict for `chan` a takeover? (SVCSYNC lines come right after their SVCNEW.) */
static int is_takeover(const char *chan) {
    char cf[128];
    irc_casefold(cf, sizeof cf, chan);
    return g_inc.takeover && strcmp(g_inc.chan, cf) == 0;
}

static void handle_svcnew(irc_message_t *msg) {
    if (msg->nparams < 1) return;
    const char *chan = msg->params[0];
    cJSON *rec = store_get(chan);
    if (!rec) return;
    if (suspension(rec)) { hold_closed(chan); return; }
    /* SVCNEW <chan> [<TS> <hint>] -- an older hub sends the name alone: treat it as new, as it always was */
    judge_incarnation(rec, chan, msg->nparams >= 3 ? atol(msg->params[1]) : 0, msg->nparams >= 3 ? msg->params[2][0] == '1' : 1, 0);
    if (sits(rec)) wire_join(chan);
    wire_mode(chan, "+r", NULL);
    apply_mlock(rec, chan);
    /* A channel that arrived from another server can bring unranked members along with it (no SVCJOIN for them if it
     * came without +r): AKICK / RESTRICTED / auto-modes for everyone. The ranked ones also get an SVCSYNC. */
    wire_svcmembers(chan);
}

/* What a member may hold, applied -- Anope's SetCorrectModes. Shared by SVCSYNC (ranked members of a channel that was
 * just created or merged in a netsplit) and SVCMEMBER (answering SVCMEMBERS: a setting change, ChanServ relinking, or
 * SECUREOPS checking a +o). Params: <chan> <nick> <user> <realhost> <account|*> <ident 0|1> <ranks|-> [<flag>].
 *
 * `takeover`: the ranks were handed out while ChanServ couldn't watch (the channel was created, recreated on another
 * server, or recreated while services were down), so q/a/o/h that the access list doesn't back are taken back whatever
 * SECUREOPS says -- that is how a registered channel is protected against being grabbed after a restart or a split.
 * Otherwise only SECUREOPS takes them, plus anything ChanServ itself handed out that the list no longer backs.
 * Voice is never taken from someone ChanServ didn't voice. Each rank is checked against the access level, so a
 * VOICE entry no longer covers someone who got @ from a friend. */
static void enforce_member(irc_message_t *msg, int takeover) {
    if (msg->nparams < 7) return;
    const char *chan = msg->params[0], *nick = msg->params[1], *user = msg->params[2], *host = msg->params[3];
    const char *account = msg->params[4], *ranks = msg->params[6];
    int ident_confirmed = msg->params[5][0] == '1';
    cJSON *rec = store_get(chan);
    if (!rec || is_ours(rec, nick)) return;
    if (suspended_kick(rec, chan, nick, account) || akicked(rec, chan, nick, user, host, account, ident_confirmed)) return;
    const char *fa = rec_str(rec, "founder");
    if (fa[0] && account[0] && account[0] != '*' && strcasecmp(fa, account) == 0) {
        if (ns_autoop(account) && !strchr(ranks, g_cfg.founder_mode)) { char fm[3] = {'+', g_cfg.founder_mode, '\0'}; wire_mode(chan, fm, nick); }
        mark_identified(chan, nick);
        granted_mark(chan, nick);
        touch_last_used(rec);
        seen_here(rec, nick, user, host, account, ident_confirmed);
        return;
    }
    if (is_identified(chan, nick)) { touch_last_used(rec); return; } /* IDENTIFY'd with the channel password: founder-equivalent */
    char autolvl;
    const char *level = access_level_for(rec, nick, user, host, account, ident_confirmed, &autolvl);
    if (level[0]) { touch_last_used(rec); seen_here(rec, nick, user, host, account, ident_confirmed); }
    int allowed = level[0] ? access_level_rank(level) : -1;
    int was_granted = granted_has(chan, nick);
    int secure = takeover || rec_bool(rec, "secureops");
    if (rec_bool(rec, "restricted") && !level[0] && (takeover || !strpbrk(ranks, "qao"))) {
        /* RESTRICTED leaves ops someone legitimately gave in place (whoever just turned it on is usually one of
         * them), but not ones nobody vetted. Ban the host too, so it can't rejoin in a loop. */
        char rban[300];
        snprintf(rban, sizeof rban, "*!*@%s", msg->nparams >= 9 ? msg->params[8] : host); /* as in handle_svcjoin */
        wire_mode(chan, "+b", rban);
        wire_kick(chan, nick, "This channel is restricted to its access list");
        return;
    }
    char ms[24] = "", args[512] = "";
    size_t n = 0;
    char cur = 0;
    for (const char *c = ranks; *c && n < sizeof ms - 4; c++) {
        int r = access_level_rank((char[]){*c, 0});
        if (r < 0 || r <= allowed) continue;              /* "-" / within what the list grants */
        if (!(*c == 'v' ? was_granted : (secure || was_granted))) continue;
        if (cur != '-') ms[n++] = cur = '-';
        ms[n++] = *c;
        strncat(args, args[0] ? " " : "", sizeof args - strlen(args) - 1);
        strncat(args, nick, sizeof args - strlen(args) - 1);
    }
    if (autolvl && !strchr(ranks, autolvl)) {
        ms[n++] = '+';
        ms[n++] = autolvl;
        strncat(args, args[0] ? " " : "", sizeof args - strlen(args) - 1);
        strncat(args, nick, sizeof args - strlen(args) - 1);
    }
    ms[n] = '\0';
    if (n) wire_mode_args(chan, ms, args);
    if (level[0]) granted_mark(chan, nick); else granted_unmark(chan, nick);
}

/* SVCSYNC: ranked members of a channel that just appeared (takeover check), or that a same-TS netsplit merge brought
 * back ("merge": only SECUREOPS applies -- the channel itself never went away). */
static void handle_svcsync(irc_message_t *msg) {
    int merge = msg->nparams >= 8 && strcasecmp(msg->params[7], "merge") == 0;
    enforce_member(msg, !merge && msg->nparams >= 1 && is_takeover(msg->params[0]));
}

/* SVCMEMBER: flag "<hint>:<TS>" = ChanServ just relinked (SVCMEMBERS ... SYNC); judge the channel's incarnation. */
static void handle_svcmember(irc_message_t *msg) {
    if (member_pending_done(msg) || status_pending_done(msg, 0)) return;
    int takeover = 0;
    if (msg->nparams >= 8) {
        const char *colon = strchr(msg->params[7], ':');
        cJSON *rec = colon ? store_get(msg->params[0]) : NULL;
        if (rec) takeover = judge_incarnation(rec, msg->params[0], atol(colon + 1), msg->params[7][0] == '1', 1);
    }
    enforce_member(msg, takeover);
}

/* --- link handshake + main loop --------------------------------------------- */

/* connect() with a deadline: a hub on another machine that drops packets would otherwise hold the daemon for minutes. */
static int connect_bounded(int fd, const struct sockaddr *sa, socklen_t len, int timeout_ms) {
    int fl = fcntl(fd, F_GETFL, 0), rc = -1;
    fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    if (connect(fd, sa, len) == 0) rc = 0;
    else if (errno == EINPROGRESS) {
        struct pollfd pfd = {.fd = fd, .events = POLLOUT};
        int e = 0;
        socklen_t el = sizeof e;
        if (poll(&pfd, 1, timeout_ms) == 1 && getsockopt(fd, SOL_SOCKET, SO_ERROR, &e, &el) == 0 && e == 0) rc = 0;
    }
    fcntl(fd, F_SETFL, fl);
    return rc;
}

static int connect_hub(void) {
    struct addrinfo hints, *res;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_UNSPEC; /* link_host may be an IPv6 address; a name is tried address by address */
    hints.ai_socktype = SOCK_STREAM;
    char portbuf[16];
    snprintf(portbuf, sizeof portbuf, "%d", g_cfg.link_port);
    if (getaddrinfo(g_cfg.link_host, portbuf, &hints, &res) != 0) return -1;

    int fd = -1;
    for (struct addrinfo *ai = res; ai && fd < 0; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd >= 0 && connect_bounded(fd, ai->ai_addr, ai->ai_addrlen, 10000) != 0) { close(fd); fd = -1; }
    }
    freeaddrinfo(res);
    if (fd >= 0) { /* the handshake (TLS included) blocks, but never for long */
        struct timeval tv = {10, 0};
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    }
    return fd;
}

/* Is the hub on this machine? Judged by where the socket really connected, not by what [link] host says. */
static int peer_is_loopback(int fd) {
    struct sockaddr_storage ss;
    socklen_t sl = sizeof ss;
    if (getpeername(fd, (struct sockaddr *)&ss, &sl) != 0) return 0;
    if (ss.ss_family == AF_INET) return (ntohl(((struct sockaddr_in *)&ss)->sin_addr.s_addr) >> 24) == 127;
    if (ss.ss_family == AF_INET6) {
        struct in6_addr *a = &((struct sockaddr_in6 *)&ss)->sin6_addr;
        return IN6_IS_ADDR_LOOPBACK(a) || (IN6_IS_ADDR_V4MAPPED(a) && a->s6_addr[12] == 127);
    }
    return 0;
}

/* After the TCP connect: TLS if [link] tls is on (fingerprint / certificate checked before any password goes out); otherwise
 * say once if the link is plain text to another machine. Not refused: installs that always ran it this way keep working. */
static int link_secure(void) {
    if (g_cfg.link_tls.enabled) {
        g_ssl = svc_tls_connect(g_fd, g_cfg.link_host, &g_cfg.link_tls);
        return g_ssl ? 0 : -1;
    }
    if (peer_is_loopback(g_fd)) return 0;
    if (g_cfg.link_tls.require) { /* the operator asked for TLS or nothing: no password leaves in plain text */
        log_error("services", "not linking to %s:%d: it is another machine, the link would be plain text and [link] require_tls is on -- "
                              "set tls = true (and [links] tls on the hub)", g_cfg.link_host, g_cfg.link_port);
        return -1;
    }
    static int warned;
    if (!warned) {
        warned = 1;
        log_warn("services", "the link to %s:%d is plain text: IDENTIFY and SASL passwords cross the network unencrypted -- "
                             "set tls = true in [link] (and [links] tls on the hub)", g_cfg.link_host, g_cfg.link_port);
    }
    return 0;
}

static int read_line_blocking(char *out, size_t outsz, int timeout_ms) {
    size_t len = 0;
    time_t deadline = time(NULL) + (timeout_ms / 1000) + 1;
    while (time(NULL) < deadline && len + 1 < outsz) {
        if (!svc_tls_pending(g_ssl)) { /* TLS may already hold the next bytes: poll() on the socket can't see them */
            struct pollfd pfd = {.fd = g_fd, .events = POLLIN};
            int rc = poll(&pfd, 1, timeout_ms);
            if (rc <= 0) return -1;
        }
        char c;
        ssize_t n = link_read(&c, 1);
        if (n < 0 && errno == EAGAIN) continue;
        if (n <= 0) return -1;
        if (c == '\n') { out[len] = '\0'; return 0; }
        if (c != '\r') out[len++] = c;
    }
    return -1;
}

/* write(2) can accept fewer bytes than asked; loop until the whole string is out. */
static int write_all(const char *s) {
    size_t left = strlen(s);
    while (left > 0) {
        ssize_t n = link_write(s, left);
        if (n < 0) { if (errno == EINTR) continue; return -1; }
        s += n; left -= (size_t)n;
    }
    return 0;
}

static int do_handshake(void) {
    char line[512];
    snprintf(line, sizeof line, "PASS %s", g_cfg.link_password);
    if (write_all(line) < 0 || write_all("\r\n") < 0) return -1;

    const char *p[] = {g_cfg.link_name, "1"};
    irc_build(line, sizeof line, NULL, 0, NULL, "SERVER", p, 2, "ChanServ services (C port)");
    if (write_all(line) < 0 || write_all("\r\n") < 0) return -1;

    char resp[512];
    if (read_line_blocking(resp, sizeof resp, 5000) != 0) return -1;
    irc_message_t msg;
    if (irc_parse_line(resp, &msg) != 0 || strcasecmp(msg.command, "SERVER") != 0) return -1;
    log_info("chanserv", "linked to hub '%s'", msg.nparams > 0 ? msg.params[0] : "?");
    g_hub_bots = g_hub_cmds = 0;
    for (int i = 1; i < msg.nparams; i++) { g_hub_bots |= strcmp(msg.params[i], "BOTSERV") == 0; g_hub_cmds |= strcmp(msg.params[i], "CHANCMDS") == 0; }

    const char *np[] = {g_cfg.nick, g_cfg.user, g_cfg.host};
    irc_build(line, sizeof line, NULL, 0, NULL, "NICK", np, 3, g_cfg.realname);
    if (write_all(line) < 0 || write_all("\r\n") < 0) return -1;
    return 0;
}

/* Rejoins every GUARDed channel, and reasserts +r/MLOCK for EVERY registered
 * channel regardless of GUARD -- covers both a fresh start and a reconnect
 * after a dropped link (guard_join in upstream's terms). Channel state
 * (including +r and any locked mode) lives only in the ircd's memory, not in
 * this store, so an ircd restart/rehash wipes it; a MODE for a channel that
 * doesn't currently exist there (nobody in it right now) is simply ignored
 * by the hub (see link.c's MODE handler), so this is safe to send broadly --
 * a non-GUARDed registered channel used to only get +r/MLOCK back if someone
 * happened to run /SAMODE by hand, since ChanServ was never in it to see
 * anything reset. */
static void guard_join_all(void) {
    cJSON *entry;
    cJSON_ArrayForEach(entry, g_store) {
        if (!cJSON_IsObject(entry)) continue; /* hand-edited/corrupt record */
        const char *chan = rec_str(entry, "name");
        if (!chan[0]) chan = entry->string ? entry->string : ""; /* fall back to the store key */
        if (!chan[0]) continue;
        if (suspension(entry)) { hold_closed(chan); continue; }
        if (sits(entry)) {
            wire_join(chan);
            /* TOPICLOCK: same reasoning as +r/MLOCK below -- the ircd's live
             * topic is memory-only too, so a restart/recreate loses it. Only
             * meaningful once ChanServ has actually (re)joined. Ported from
             * Python's guard_join baseline restore. */
            if (rec_bool(entry, "topiclock")) {
                const char *stored_topic = rec_str(entry, "topic");
                if (stored_topic[0]) wire_topic(chan, stored_topic);
            }
        }
        wire_mode(chan, "+r", NULL);
        apply_mlock(entry, chan);
        /* Everything that happened while we were away: ops grabbed in a channel recreated meanwhile, ACCESS members
         * without their modes, AKICK/RESTRICTED members who walked in. A channel that doesn't exist is a no-op. */
        wire_svcmembers_sync(chan);
    }
}

void cs_user_quit(const char *nick) { leaving(NULL, nick); clear_identified_nick(nick); granted_clear_nick(nick); }
void cs_user_nick(const char *old_nick, const char *new_nick) {
    rename_identified_nick(old_nick, new_nick);
    granted_rename(old_nick, new_nick);
}

/* Logged in after joining: SVCMEMBERS * <nick> has the hub answer with an SVCMEMBER for each registered (+r) channel
 * the nick is in, and enforce_member grants what SVCJOIN would have. */
void cs_user_login(const char *nick) { wire_svcmember_one("*", nick); }

/* "nick!user@host" -> "nick" (or the whole thing if there's no '!'). */
static void nick_from_prefix(const char *prefix, char *out, size_t outsz) {
    const char *bang = strchr(prefix, '!');
    size_t nl = bang ? (size_t)(bang - prefix) : strlen(prefix);
    if (nl >= outsz) nl = outsz - 1;
    memcpy(out, prefix, nl);
    out[nl] = '\0';
}

static void process_line(char *line) {
    irc_message_t msg;
    if (irc_parse_line(line, &msg) != 0) return;
    if (strcasecmp(msg.command, "PING") == 0) { queue_line("PONG"); return; }
    if (strcasecmp(msg.command, "PONG") == 0) return;
    if (strcasecmp(msg.command, "ERROR") == 0) {
        const char *why = msg.nparams ? msg.params[msg.nparams - 1] : "";
        log_error("services", "the ircd closed the link: %s", why);
        if (strstr(why, "Services already running")) g_refused = 1; /* another daemon is the network's: retry slowly */
        return;
    }

    /* QUIT/NICK for a shared-channel member reach us like any other channel
     * event (see link.c's client_send/server_send_common_channels fan-out --
     * no purpose-built relay needed here, unlike SVCJOIN). Only ever
     * observed for a GUARDed channel's members (see MAX_IDENTIFIED's doc
     * comment above); QUIT clears identified status, NICK carries it over. */
    if (strcasecmp(msg.command, "QUIT") == 0) {
        if (!msg.prefix) return;
        char from_nick[64];
        nick_from_prefix(msg.prefix, from_nick, sizeof from_nick);
        cs_user_quit(from_nick);
        return;
    }
    if (strcasecmp(msg.command, "PART") == 0) {
        char from_nick[64];
        if (!msg.prefix || msg.nparams < 1) return;
        nick_from_prefix(msg.prefix, from_nick, sizeof from_nick);
        leaving(msg.params[0], from_nick);
        return;
    }
    if (strcasecmp(msg.command, "NICK") == 0) {
        if (!msg.prefix || msg.nparams < 1) return;
        char old_nick[64];
        nick_from_prefix(msg.prefix, old_nick, sizeof old_nick);
        rename_identified_nick(old_nick, msg.params[0]);
        granted_rename(old_nick, msg.params[0]);
        return;
    }

    /* KICK of ChanServ itself (the ircd refuses it from users; another service or a desync could still do it): come
     * straight back, or every GUARD protection silently stops for that channel. */
    if (strcasecmp(msg.command, "KICK") == 0) {
        cJSON *rec = msg.nparams < 2 ? NULL : store_get(msg.params[0]);
        if (rec && is_ours(rec, msg.params[1]) && sits(rec)) wire_join(msg.params[0]);
        else if (rec) leaving(msg.params[0], msg.params[1]);
        return;
    }

    /* TOPICLOCK: only ChanServ's own TOPIC (the TOPIC command) changes the locked topic; anyone else's /TOPIC is put
     * back. The stored topic is also the baseline restored on a later guard_join. It used to just record every
     * change, so the "lock" locked nothing. */
    if (strcasecmp(msg.command, "TOPIC") == 0) {
        if (msg.nparams < 1) return;
        const char *topic = msg.nparams > 1 ? msg.params[msg.nparams - 1] : "";
        cJSON *rec = store_get(msg.params[0]);
        if (!rec || !rec_bool(rec, "topiclock")) return;
        char setter[64] = "";
        if (msg.prefix) nick_from_prefix(msg.prefix, setter, sizeof setter);
        const char *locked = rec_str(rec, "topic");
        if (is_ours(rec, setter) || !locked[0]) {
            if (strcmp(locked, topic) != 0) { rec_set_str(rec, "topic", topic); store_save(); }
        } else if (strcmp(locked, topic) != 0) {
            wire_topic(msg.params[0], locked);
        }
        return;
    }

    /* MODE changes the hub relays for channels ChanServ sits in (GUARD): enforce MLOCK (flags, key, limit, flood, join
     * throttle, redirect) and SECUREOPS. Our own corrections are idempotent, so seeing them again does nothing. */
    if (strcasecmp(msg.command, "MODE") == 0) {
        if (msg.nparams < 2 || msg.params[0][0] != '#') return;
        cJSON *rec = store_get(msg.params[0]);
        if (!rec) return;
        char setter[64] = "";
        if (msg.prefix) nick_from_prefix(msg.prefix, setter, sizeof setter);
        int by_us = is_ours(rec, setter);
        const char *on = rec_str(rec, "mlock"), *off = rec_str(rec, "mlock_off");
        int secureops = rec_bool(rec, "secureops");
        char fix_on[16] = "", fix_off[16] = "", fix_args[200] = "", fix_off_args[40] = "";
        int argi = 2;
        char sign = '+';
        for (const char *c = msg.params[1]; *c && !by_us; c++) {
            if (*c == '+' || *c == '-') { sign = *c; continue; }
            const char *arg = NULL;
            int takes = strchr("kbeIohvqa", *c) != NULL || (sign == '+' && strchr("lfjL", *c) != NULL);
            if (takes && argi < msg.nparams) arg = msg.params[argi++];
            if (strchr("ohvqabeI", *c)) {
                /* SECUREOPS: ops only for the access list (at a level covering the rank) and the founder. The MODE
                 * only names a nick, so ask the hub who that really is; handle_svcmember decides. A server's MODE is
                 * a netsplit merge, which the hub already sent as SVCSYNC. */
                if (sign == '+' && secureops && arg && strchr("qaoh", *c) && !is_ours(rec, arg) &&
                    msg.prefix && strchr(msg.prefix, '!'))
                    wire_svcmember_one(msg.params[0], arg);
                continue;
            }
            int pi = -1;
            for (int i = 0; i < N_MLOCK_PARAMS; i++) if (MLOCK_PARAMS[i].letter == *c) pi = i;
            if (pi >= 0) {
                const char *want = rec_str(rec, MLOCK_PARAMS[pi].field);
                if (sign == '+' && strchr(off, *c)) { strncat(fix_off, ((char[]){*c, 0}), sizeof fix_off - strlen(fix_off) - 1); if (*c == 'k') strncat(fix_off_args, "*", sizeof fix_off_args - strlen(fix_off_args) - 1); }
                else if (want[0] && ((sign == '-') || (arg && strcmp(arg, want) != 0))) {
                    strncat(fix_on, ((char[]){*c, 0}), sizeof fix_on - strlen(fix_on) - 1);
                    strncat(fix_args, fix_args[0] ? " " : "", sizeof fix_args - strlen(fix_args) - 1);
                    strncat(fix_args, want, sizeof fix_args - strlen(fix_args) - 1);
                }
                continue;
            }
            if (sign == '-' && strchr(on, *c) && !strchr(fix_on, *c) && strlen(fix_on) < sizeof fix_on - 1) strncat(fix_on, ((char[]){*c, 0}), sizeof fix_on - strlen(fix_on) - 1);
            if (sign == '+' && strchr(off, *c) && !strchr(fix_off, *c) && strlen(fix_off) < sizeof fix_off - 1) strncat(fix_off, ((char[]){*c, 0}), sizeof fix_off - strlen(fix_off) - 1);
        }
        if (fix_on[0] || fix_off[0]) {
            char modes[40] = "";
            if (fix_on[0]) { strncat(modes, "+", sizeof modes - 1); strncat(modes, fix_on, sizeof modes - strlen(modes) - 1); }
            if (fix_off[0]) { strncat(modes, "-", sizeof modes - strlen(modes) - 1); strncat(modes, fix_off, sizeof modes - strlen(modes) - 1); }
            char args[260];
            snprintf(args, sizeof args, "%s%s%s", fix_args, fix_args[0] && fix_off_args[0] ? " " : "", fix_off_args);
            wire_mode_args(msg.params[0], modes, args);
        }
        return;
    }

    if (strcasecmp(msg.command, "433") == 0) { if (msg.nparams >= 2) bs_refused(msg.params[1]); return; } /* a bot's nick was taken */
    int is_notice = strcasecmp(msg.command, "NOTICE") == 0;
    if (is_notice || strcasecmp(msg.command, "PRIVMSG") == 0) {
        if (msg.nparams < 2 || !msg.prefix) return;
        char from_nick[64];
        nick_from_prefix(msg.prefix, from_nick, sizeof from_nick);
        if (msg.params[0][0] == '#') { /* said in a channel we sit in: its bot's kickers and fantasy commands */
            const char *account = "";
            for (int i = 0; i < msg.ntags; i++) if (strcmp(msg.tags[i].key, "account") == 0) account = msg.tags[i].val;
            bs_chan_msg(msg.params[0], msg.prefix, from_nick, account, msg.params[msg.nparams - 1], is_notice);
            return;
        }
        if (is_notice) return;
        char *said = msg.params[msg.nparams - 1]; /* "SET GREET OFF ": a space after the last word means nothing */
        for (size_t l = strlen(said); l && said[l - 1] == ' '; l--) said[l - 1] = '\0';
        if (ns_privmsg(msg.params[0], from_nick, msg.params[msg.nparams - 1])) return;
        if (ms_privmsg(msg.params[0], from_nick, msg.params[msg.nparams - 1])) return;
        if (gs_privmsg(msg.params[0], from_nick, msg.params[msg.nparams - 1])) return;
        if (hs_privmsg(msg.params[0], from_nick, msg.params[msg.nparams - 1])) return;
        if (bs_privmsg(msg.params[0], from_nick, msg.params[msg.nparams - 1])) return;
        if (strcasecmp(msg.params[0], g_cfg.nick) != 0) return; /* not addressed to us */
        g_from_account[0] = '\0';
        for (int i = 0; i < msg.ntags; i++)
            if (strcmp(msg.tags[i].key, "account") == 0) snprintf(g_from_account, sizeof g_from_account, "%s", msg.tags[i].val);
        dispatch_privmsg(from_nick, msg.prefix, msg.params[msg.nparams - 1]);
        g_from_account[0] = '\0';
        return;
    }
    if (strcasecmp(msg.command, "SVCREHASH") == 0) { g_hup = 1; return; } /* the hub was rehashed: services.toml again */
    if (st_event(&msg)) return;
    if (ns_event(&msg)) return;
    if (strcasecmp(msg.command, "SVCOFFLINE") == 0) { ms_offline(&msg); return; }
    if (strcasecmp(msg.command, "SVCJOIN") == 0) { handle_svcjoin(&msg); return; }
    if (strcasecmp(msg.command, "SVCNEW") == 0) { handle_svcnew(&msg); return; }
    if (strcasecmp(msg.command, "SVCSYNC") == 0) { handle_svcsync(&msg); return; }
    if (strcasecmp(msg.command, "SVCMEMBER") == 0) { handle_svcmember(&msg); return; }
    if (strcasecmp(msg.command, "SVCMODES") == 0) { modes_pending_done(&msg); return; }
    if (strcasecmp(msg.command, "WHOISUSERREPLY") == 0) { status_pending_done(&msg, 1); return; }
    if (strcasecmp(msg.command, "SVCTOPIC") == 0) {
        /* TOPICLOCK ON just asked for the live topic: it becomes the locked one (an empty one leaves the first topic
         * set afterwards as the baseline). */
        if (msg.nparams < 1) return;
        topic_pending_done(&msg);
        cJSON *rec = store_get(msg.params[0]);
        if (rec && rec_bool(rec, "topiclock") && !rec_str(rec, "topic")[0] && msg.nparams > 1) {
            rec_set_str(rec, "topic", msg.params[msg.nparams - 1]);
            store_save();
        }
        return;
    }
    if (strcasecmp(msg.command, "WHOISCHANREPLY") == 0) {
        if (msg.nparams < 3 || !g_pending_register.active) return;
        char cf1[128], cf2[128];
        irc_casefold(cf1, sizeof cf1, msg.params[0]);
        irc_casefold(cf2, sizeof cf2, g_pending_register.chan);
        if (strcmp(cf1, cf2) != 0 || strcasecmp(msg.params[1], g_pending_register.nick) != 0) return;
        g_pending_register.active = 0;
        g_pending_register.ts = msg.nparams >= 4 ? atol(msg.params[3]) : 0;
        if (strcmp(msg.params[2], "o") == 0) finish_register();
        else reply(g_pending_register.nick, "You must be a channel operator there to register it.");
        return;
    }
}

static int run_session(void) {
    g_refused = 0;
    g_fd = connect_hub();
    if (g_fd < 0) return -1;
    if (link_secure() != 0 || do_handshake() != 0) { link_close(); return -1; }
    int flags = fcntl(g_fd, F_GETFL, 0);
    fcntl(g_fd, F_SETFL, flags | O_NONBLOCK);
    g_rbuf_len = 0;
    /* A previous session's queued-but-unsent output (e.g. a MODE left in
     * g_sbuf when the link dropped mid-write) must not bleed into this new
     * one -- it would be sent before NICK even reintroduces the service
     * pseudo-client, applying to whatever a nick/channel means on THIS
     * connection, not the one it was meant for. */
    g_sbuf_len = 0;
    /* Likewise, "who's identified" can't survive a lost link: any QUIT/NICK
     * that happened while disconnected was never seen, so a stale entry
     * could make whoever took that nick since then founder. */
    g_n_identified = 0;
    g_n_granted = 0;
    g_expire_asked = 0; /* its answer went with the old link: ask again */
    memset(&g_inc, 0, sizeof g_inc);
    g_last_activity = time(NULL);
    log_info("services", "session established as '%s'%s", g_cfg.nick, ns_enabled() ? " + NickServ" : "");
    ns_session_start();
    ms_session_start();
    gs_session_start();
    hs_session_start();
    bs_session_start(g_hub_bots); /* before guard_join_all: the bots join their channels there */
    st_session_start();
    guard_join_all();

    while (!g_term) {
        if (g_hup) { g_hup = 0; services_rehash(); }
        struct pollfd pfd;
        pfd.fd = g_fd;
        pfd.events = POLLIN | (g_sbuf_len > 0 ? POLLOUT : 0);
        int pend = svc_tls_pending(g_ssl); /* decrypted bytes already waiting: read them now, don't sleep on the socket */
        int rc = poll(&pfd, 1, pend ? 0 : 1000);
        if (rc < 0) { if (errno == EINTR) continue; break; }
        if (pend) { pfd.revents |= POLLIN; rc = 1; }
        if (rc > 0) {
            if ((pfd.revents & (POLLHUP | POLLERR)) && !(pfd.revents & POLLIN)) break; /* read a parting ERROR first */
            if (pfd.revents & POLLIN) {
                char tmp[4096];
                ssize_t n = link_read(tmp, sizeof tmp);
                if (n <= 0) { if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) { /* spurious */ } else break; }
                else {
                    g_last_activity = time(NULL);
                    if (g_rbuf_len + (size_t)n + 1 > sizeof g_rbuf) break; /* line too long */
                    memcpy(g_rbuf + g_rbuf_len, tmp, (size_t)n);
                    g_rbuf_len += (size_t)n;
                    size_t start = 0;
                    for (size_t i = 0; i < g_rbuf_len; i++) {
                        if (g_rbuf[i] != '\n') continue;
                        size_t end = i;
                        if (end > start && g_rbuf[end - 1] == '\r') end--;
                        g_rbuf[end] = '\0';
                        process_line(g_rbuf + start);
                        start = i + 1;
                    }
                    memmove(g_rbuf, g_rbuf + start, g_rbuf_len - start);
                    g_rbuf_len -= start;
                }
            }
            if (pfd.revents & POLLOUT) flush_sbuf();
        }
        if (g_sbuf_len > 0) flush_sbuf();
        expire_sweep();
        time_sweep();
        store_flush();
        ns_tick();
        gs_tick();
        ms_tick();
        hs_tick();
        bs_tick();
        st_tick();
        if (g_pending_register.active && difftime(time(NULL), g_pending_register.sent_at) > 5) {
            g_pending_register.active = 0;
            reply(g_pending_register.nick, "Timed out waiting for the server -- try REGISTER again.");
        }
        if (difftime(time(NULL), g_last_activity) > 240) break; /* link keepalive timeout */
    }
    st_session_end();
    link_close();
    return g_refused ? 2 : 0;
}

/* --- CLI: -d/--daemon, --pidfile, --stop (mirrors sekurircd's own main.c) --- */

static int g_ready_fd = -1; /* the daemon's end of the start-up handshake (see daemonize) */

/* The daemon is up (pidfile written, store loaded, signal handlers installed): the first parent, still waiting in
 * daemonize(), may now exit. A daemon that dies before this makes the parent exit non-zero. */
static void daemon_ready(void) {
    if (g_ready_fd < 0) return;
    (void)!write(g_ready_fd, "1", 1);
    close(g_ready_fd);
    g_ready_fd = -1;
}

static void daemonize(void) {
    int p[2];
    if (pipe(p) != 0) p[0] = p[1] = -1; /* no pipe: the old behaviour, the parent just exits */
    pid_t pid = fork();
    if (pid > 0) { /* wait for the daemon to write its pidfile, or to die first: a Type=forking systemd unit (and the
                    * ./sekurircd wrapper) looks for the pidfile the moment this command returns */
        int ok = 1;
        if (p[0] >= 0) {
            char b;
            struct pollfd pf = {p[0], POLLIN, 0};
            close(p[1]);
            int r = poll(&pf, 1, 60000);
            ok = r == 0 || (r > 0 && read(p[0], &b, 1) == 1); /* a slow start still counts; only a daemon that died first fails */
        }
        _exit(ok ? 0 : 1);
    }
    if (p[0] >= 0) { close(p[0]); g_ready_fd = p[1]; }
    setsid();
    if (fork() > 0) _exit(0);
    umask(0022);
    int devnull = open("/dev/null", O_RDWR);
    if (devnull >= 0) { dup2(devnull, 0); dup2(devnull, 1); dup2(devnull, 2); if (devnull > 2) close(devnull); }
}

/* SIGHUP (services --rehash): services.toml again. ChanServ's founder_mode and expire_days and every NickServ policy
 * (admins, enforce_*, always_on*, max_accounts, email_command, network, backup counts) apply at once. The [link] to the
 * hub, the bots' nick/user/host/realname and the database paths stay until a restart: the link is one session, the
 * bots are introduced when it starts, and the databases are loaded at start (a new path would leave the loaded data
 * behind or overwrite another file). */
static void services_rehash(void) {
    void *ns_old = ns_save(), *ms_old = ms_save(), *gs_old = gs_save(), *hs_old = hs_save(), *bs_old = bs_save();
    app_cfg_t n;
    char err[256], kept[400] = "";
    if (load_app_config(g_config_path, &n, err, sizeof err) != 0) {
        ns_restore(ns_old);
        ms_restore(ms_old);
        gs_restore(gs_old);
        hs_restore(hs_old);
        bs_restore(bs_old);
        log_error("services", "rehash failed: %s -- still running the previous config", err);
        return;
    }
#define KEEP(cond, what, restore) do { if (cond) { restore; size_t l_ = strlen(kept); snprintf(kept + l_, sizeof kept - l_, "%s" what, l_ ? ", " : ""); } } while (0)
    KEEP(strcmp(n.link_host, g_cfg.link_host) || n.link_port != g_cfg.link_port || strcmp(n.link_name, g_cfg.link_name) ||
         strcmp(n.link_password, g_cfg.link_password) || !svc_tls_cfg_equal(&n.link_tls, &g_cfg.link_tls), "[link]",
         (n.link_tls = g_cfg.link_tls, memcpy(n.link_host, g_cfg.link_host, sizeof n.link_host), n.link_port = g_cfg.link_port,
          memcpy(n.link_name, g_cfg.link_name, sizeof n.link_name), memcpy(n.link_password, g_cfg.link_password, sizeof n.link_password)));
    KEEP(strcmp(n.nick, g_cfg.nick) || strcmp(n.user, g_cfg.user) || strcmp(n.host, g_cfg.host) || strcmp(n.realname, g_cfg.realname),
         "[chanserv] nick/user/host/realname",
         (memcpy(n.nick, g_cfg.nick, sizeof n.nick), memcpy(n.user, g_cfg.user, sizeof n.user), memcpy(n.host, g_cfg.host, sizeof n.host),
          memcpy(n.realname, g_cfg.realname, sizeof n.realname)));
    KEEP(strcmp(n.storage_path, g_cfg.storage_path), "[storage] path", memcpy(n.storage_path, g_cfg.storage_path, sizeof n.storage_path));
#undef KEEP
    ns_rehashed(ns_old, kept, sizeof kept);
    ms_rehashed(ms_old, kept, sizeof kept);
    gs_rehashed(gs_old, kept, sizeof kept);
    hs_rehashed(hs_old, kept, sizeof kept);
    bs_rehashed(bs_old, kept, sizeof kept);
    g_cfg = n;
    if (kept[0]) log_warn("services", "rehashed %s; these stay as they were until a restart: %s", g_config_path, kept);
    else log_info("services", "rehashed %s", g_config_path);
}

static long read_pidfile(const char *path) {
    FILE *fp = fopen(path, "r");
    if (!fp) return -1;
    long pid;
    int ok = fscanf(fp, "%ld", &pid) == 1;
    fclose(fp);
    return ok ? pid : -1;
}

static int pidfile_is_live(const char *path) {
    long pid = read_pidfile(path);
    if (pid <= 0) return 0;
    return kill((pid_t)pid, 0) == 0;
}

static int rehash_daemon(const char *pidfile) {
    long pid = read_pidfile(pidfile);
    if (pid <= 0) { fprintf(stderr, "services:  no running daemon (can't read a pid from %s)\n", pidfile); return 1; }
    if (kill((pid_t)pid, SIGHUP) != 0) { fprintf(stderr, "services:  could not signal process %ld: %s\n", pid, strerror(errno)); return 1; }
    printf("services:  asked pid %ld to reload its config (see its log for the result)\n", pid);
    return 0;
}

static int stop_daemon(const char *pidfile) {
    long pid = read_pidfile(pidfile);
    if (pid <= 0) { fprintf(stderr, "services:  no running daemon (can't read a pid from %s)\n", pidfile); return 1; }
    if (kill((pid_t)pid, SIGTERM) != 0) {
        fprintf(stderr, "services:  could not signal process %ld: %s\n", pid, strerror(errno));
        return 1;
    }
    time_t deadline = time(NULL) + 10;
    while (time(NULL) < deadline) {
        if (kill((pid_t)pid, 0) != 0 && errno == ESRCH) { printf("services:  stopped (pid %ld)\n", pid); return 0; }
        struct timespec ts = {0, 200000000L};
        nanosleep(&ts, NULL);
    }
    fprintf(stderr, "services:  process %ld did not stop in time\n", pid);
    return 1;
}

int main(int argc, char **argv) {
    const char *config_path = "services/services.toml";
    const char *pidfile = getenv("SERVICES_PIDFILE");
    if (!pidfile) pidfile = getenv("CHANSERV_PIDFILE");
    if (!pidfile) pidfile = "services.pid";
    int do_daemon = 0, do_stop = 0, do_check = 0;

    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if ((strcmp(a, "-c") == 0 || strcmp(a, "--config") == 0) && i + 1 < argc) config_path = argv[++i];
        else if (strcmp(a, "-d") == 0 || strcmp(a, "--daemon") == 0) do_daemon = 1;
        else if (strcmp(a, "--pidfile") == 0 && i + 1 < argc) pidfile = argv[++i];
        else if (strcmp(a, "--stop") == 0) do_stop = 1;
        else if (strcmp(a, "--rehash") == 0) do_stop = 2;
        else if (strcmp(a, "-t") == 0 || strcmp(a, "--check") == 0) do_check = 1;
        else if (strcmp(a, "--version") == 0) { /* under its old name (bin/chanserv, see the Makefile) it answers as that */
            const char *b = strrchr(argv[0], '/');
            printf("%s %s\n", strcmp(b ? b + 1 : argv[0], "chanserv") == 0 ? "chanserv" : "services", SERVICES_VERSION);
            return 0;
        }
        else { fprintf(stderr, "unrecognized argument: %s\n", a); return 2; }
    }

    if (do_stop) return do_stop == 2 ? rehash_daemon(pidfile) : stop_daemon(pidfile);
    g_config_path = config_path;

    char errbuf[256];
    if (load_app_config(config_path, &g_cfg, errbuf, sizeof errbuf) != 0) {
        fprintf(stderr, "services:  %s\n", errbuf);
        return 2;
    }
    if (do_check) { printf("services:  configuration OK (%s)\n", config_path); return 0; }

    /* Unlike sekurircd's own main.c (see its pidfile_is_live), this was
     * missing entirely -- starting chanserv twice against the same pidfile
     * silently ran two live daemons, the second one clobbering the pidfile
     * while the first kept its link to the hub, showing up as the same
     * peer name twice in /MAP. */
    if (pidfile[0] && pidfile_is_live(pidfile)) {
        long existing = read_pidfile(pidfile);
        fprintf(stderr, "services:  a daemon is already running (pid %ld, pidfile %s) "
                         "-- refusing to start a second one and clobber its pidfile\n",
                existing, pidfile);
        return 2;
    }

    if (do_daemon) daemonize();
    if (pidfile[0]) {
        FILE *fp = fopen(pidfile, "w");
        if (fp) { fprintf(fp, "%d\n", (int)getpid()); fclose(fp); }
    }

    log_config_t lcfg = {0};
    lcfg.enabled = 0; /* console only -- chanserv has no [logging] section of its own */
    lcfg.level = LOG_INFO;
    if (do_daemon) {
        /* daemonize() points stderr at /dev/null, so without a file every
         * store-write failure / hub-unreachable message would vanish. Log to
         * logs/ with the other daemons'; where the working directory has none
         * (a make install), next to the store. */
        char dir[sizeof g_cfg.storage_path];
        snprintf(dir, sizeof dir, "%s", g_cfg.storage_path);
        char *slash = strrchr(dir, '/');
        if (slash) *slash = '\0'; else snprintf(dir, sizeof dir, ".");
        if (access("logs", W_OK) == 0) {
            /* up to 1.3.7 the log was next to the store: bring it and its rotations along, never over a newer one */
            static const char *const sfx[] = {"", ".1", ".2", ".3"};
            for (int i = 0; i < 4; i++) {
                char from[sizeof dir + 32], to[32];
                snprintf(from, sizeof from, "%s/services.log%s", dir, sfx[i]);
                snprintf(to, sizeof to, "logs/services.log%s", sfx[i]);
                if (access(to, F_OK) != 0) rename(from, to);
            }
            snprintf(dir, sizeof dir, "logs");
        }
        lcfg.enabled = 1;
        snprintf(lcfg.directory, sizeof lcfg.directory, "%s", dir);
        snprintf(lcfg.file, sizeof lcfg.file, "services.log");
        lcfg.max_bytes = 1 << 20;
        lcfg.backup_count = 3;
    }
    log_init(&lcfg, 0);

    signal(SIGPIPE, SIG_IGN);
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_term;
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
    sa.sa_handler = on_hup;
    sigaction(SIGHUP, &sa, NULL);

    if (store_load() != 0) {
        if (pidfile[0]) unlink(pidfile);
        return 1;
    }
    store_index_all();
    if (ns_start(errbuf, sizeof errbuf) != 0) {
        log_error("nickserv", "%s", errbuf);
        fprintf(stderr, "services:  %s\n", errbuf);
        if (pidfile[0]) unlink(pidfile);
        return 1;
    }
    if (gs_start(errbuf, sizeof errbuf) != 0) {
        log_error("groupserv", "%s", errbuf);
        fprintf(stderr, "services:  %s\n", errbuf);
        if (pidfile[0]) unlink(pidfile);
        return 1;
    }
    if (ms_start(errbuf, sizeof errbuf) != 0) {
        log_error("memoserv", "%s", errbuf);
        fprintf(stderr, "services:  %s\n", errbuf);
        if (pidfile[0]) unlink(pidfile);
        return 1;
    }
    if (hs_start(errbuf, sizeof errbuf) != 0) {
        log_error("hostserv", "%s", errbuf);
        fprintf(stderr, "services:  %s\n", errbuf);
        if (pidfile[0]) unlink(pidfile);
        return 1;
    }
    if (bs_start(errbuf, sizeof errbuf) != 0) {
        log_error("botserv", "%s", errbuf);
        fprintf(stderr, "services:  %s\n", errbuf);
        if (pidfile[0]) unlink(pidfile);
        return 1;
    }
    log_info("services", "starting (v%s), ChanServ storage=%s", SERVICES_VERSION, g_cfg.storage_path);
    st_config(config_path);
    st_started();
    if (geteuid() == 0)
        log_warn("chanserv", "running as root is not recommended: services never need it; "
                             "use a dedicated unprivileged user");

    daemon_ready(); /* the store and NickServ loaded and the signal handlers are in: a --daemon start may return */
    int backoff = 2;
    while (!g_term) {
        int rc = run_session();
        store_flush(); /* the link is down; don't sit on unwritten changes */
        if (rc == 2) {
            backoff = 60;
            log_error("services", "refused: another services daemon already serves this network -- stop this one "
                                  "(only the hub should run services); retrying in %ds", backoff);
        } else if (rc != 0) {
            log_warn("chanserv", "could not reach hub %s:%d -- retrying in %ds",
                      g_cfg.link_host, g_cfg.link_port, backoff);
        } else {
            /* The session actually established before it ended, so the hub is
             * reachable -- drop any penalty accumulated by earlier failures.
             * Without this a long-lived daemon drifts to the 60s ceiling and
             * stays there reconnecting to a perfectly healthy hub. */
            backoff = 2;
            log_warn("chanserv", "link session ended -- reconnecting in %ds", backoff);
        }
        if (g_term) break;
        struct timespec ts = {backoff, 0};
        nanosleep(&ts, NULL);
        if (g_hup) { g_hup = 0; services_rehash(); } /* link down: the next session dials the hub with the old [link] */
        if (rc < 0) backoff = backoff < 60 ? backoff * 2 : 60;
    }

    log_info("services", "shutting down");
    st_stopping();
    store_flush();
    bs_shutdown();
    hs_shutdown();
    ms_shutdown();
    gs_shutdown();
    ns_shutdown();
    if (pidfile[0]) unlink(pidfile);
    store_index_clear();
    cJSON_Delete(g_store);
    return 0;
}
