/* MemoServ -- notes left for a registered user, read when they are next around (the part of Anope's MemoServ people use:
 * SEND, LIST, READ, DEL, CANCEL, IGNORE, SET NOTIFY, INFO, channel memos). Hosted by the services daemon next to NickServ
 * and ChanServ; needs NickServ (memos belong to accounts).
 *
 * Memos live on the recipient's record in NickServ's account database, so they follow the account everywhere -- backups,
 * DROP, FDROP and expiry included -- and need no file or link verb of their own:
 *   "memos":       [{"from": "alice", "ts": 1764700000, "text": "...", "read": false, "chan": "#x"}]  (oldest first, LIST
 *                  numbers them from 1; "chan" only on a channel memo)
 *                  "fwd": who wrote a memo that was FORWARDed ("from" is who passed it on)
 *   "memo_ignore": ["bob", ...]   accounts whose memos are refused
 *   "memo_off": true              SET MEMOS OFF: every memo is refused
 *   "memo_notify": false          only when the owner turned new-memo notices off
 *
 * The NEWS (Anope's logon news: what everybody is told on connecting) has its own file, memoserv.json beside services.toml:
 *   {"3": {"name": "3", "created_at": ..., "text": "...", "by": "staffer", "expires": ...}}   (oldest first) */
#include "svc.h"

#include "../src/log.h"

#include <ctype.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

#define MS_TEXT_MAX 350   /* bytes of memo text: READ shows it in one NOTICE */
#define MS_IGNORE_MAX 32
#define MS_READ_MAX 20    /* memos shown by one READ (the rest: READ NEW again) */
#define MS_SEND_DELAY 3   /* ponytail: fixed seconds between two SENDs from one account (Anope's senddelay); a config key if asked */
#define MS_CHAN_MAX 200   /* accounts one channel or group memo reaches (a group holds at most 200) */
#define MS_BOX_MAX 1000   /* max_memos' ceiling: READ/DEL selections are sized for it */
#define MS_NEWS_MAX 20    /* news items kept */
#define MS_NEWS_SHOWN 3   /* ponytail: the newest ones, shown to whoever connects; a config key if asked */
#define MS_NEWS_TEXT 300  /* bytes: fits one NOTICE with its number, date, author and end */
#define MS_NEWS_DAYS 30   /* an item without a time leaves after this */

typedef struct {
    int enabled;
    char nick[64], user[64], host[256], realname[256];
    int max_memos; /* per account: a full box refuses new memos */
    int offline_hint; /* "leave a memo" to whoever messages a registered nick that is offline */
    char store_file[512]; /* the news */
} ms_cfg_t;
static ms_cfg_t M;
static account_store_t g_news;
static int g_loaded; /* memoserv.json loaded */
static int g_introduced; /* MemoServ was introduced this link session (off while NickServ is off) */

int ms_config(toml_node_t *raw, const char *config_path, char *err, size_t errsz) {
    memset(&M, 0, sizeof M);
    toml_node_t *t = tx_table(raw, "memoserv"), *d;
    M.enabled = !(t && (d = tx_bool(t, "enabled")) && !d->u.boolean);
    snprintf(M.nick, sizeof M.nick, "MemoServ");
    snprintf(M.user, sizeof M.user, "MemoServ");
    snprintf(M.host, sizeof M.host, "services.sekurircd.local");
    svc_toml_str(tx_table(raw, "chanserv"), "host", M.host, sizeof M.host); /* same services host as ChanServ unless set */
    snprintf(M.realname, sizeof M.realname, "Memo Service");
    svc_toml_str(t, "nick", M.nick, sizeof M.nick);
    svc_toml_str(t, "user", M.user, sizeof M.user);
    svc_toml_str(t, "host", M.host, sizeof M.host);
    svc_toml_str(t, "realname", M.realname, sizeof M.realname);
    M.offline_hint = !(t && (d = tx_bool(t, "offline_hint")) && !d->u.boolean);
    M.max_memos = 30;
    if (t && (d = tx_int(t, "max_memos"))) {
        if (d->u.int64 < 1 || d->u.int64 > MS_BOX_MAX) { snprintf(err, errsz, "[memoserv] max_memos must be 1-1000"); return -1; }
        M.max_memos = (int)d->u.int64;
    }
    if (!irc_valid_nick(M.nick, 30)) { snprintf(err, errsz, "[memoserv] nick is not a valid nickname"); return -1; }
    char rel[512] = "memoserv.json";
    svc_toml_str(t, "store_file", rel, sizeof rel);
    const char *slash = strrchr(config_path, '/');
    if (rel[0] == '/' || !slash) snprintf(M.store_file, sizeof M.store_file, "%s", rel);
    else snprintf(M.store_file, sizeof M.store_file, "%.*s/%s", (int)(slash - config_path), config_path, rel);
    return 0;
}

int ms_start(char *err, size_t errsz) {
    if (!M.enabled || !ns_accounts()) return 0;
    char note[700];
    if (accounts_load(&g_news, M.store_file, 5, note, sizeof note) != 0) { snprintf(err, errsz, "%s", note); return -1; }
    if (note[0]) log_warn("memoserv", "%s", note);
    g_loaded = 1;
    return 0;
}

void ms_shutdown(void) { if (g_loaded) accounts_free(&g_news); g_loaded = 0; }

void *ms_save(void) {
    ms_cfg_t *o = malloc(sizeof *o);
    if (o) *o = M;
    return o;
}
void ms_restore(void *old) { if (old) M = *(ms_cfg_t *)old; free(old); }
void ms_rehashed(void *old, char *kept, size_t keptsz) {
    ms_cfg_t *o = old;
    if (!o) return;
    /* On or off, the bot's identity and the file: introduced and loaded at start. max_memos applies at once. */
    if (o->enabled != M.enabled || strcmp(o->nick, M.nick) || strcmp(o->user, M.user) || strcmp(o->host, M.host) ||
        strcmp(o->realname, M.realname) || strcmp(o->store_file, M.store_file)) {
        M.enabled = o->enabled;
        memcpy(M.nick, o->nick, sizeof M.nick);
        memcpy(M.user, o->user, sizeof M.user);
        memcpy(M.host, o->host, sizeof M.host);
        memcpy(M.realname, o->realname, sizeof M.realname);
        memcpy(M.store_file, o->store_file, sizeof M.store_file);
        size_t l = strlen(kept);
        snprintf(kept + l, keptsz - l, "%s[memoserv] enabled/nick/user/host/realname/store_file", l ? ", " : "");
    }
    free(o);
}

void ms_session_start(void) {
    g_introduced = 0;
    if (!M.enabled) return;
    if (!ns_accounts()) { log_warn("memoserv", "[memoserv] is on but NickServ is off -- memos need accounts, MemoServ stays away"); return; }
    char line[600];
    irc_build(line, sizeof line, NULL, 0, NULL, "NICK", (const char *[]){M.nick, M.user, M.host}, 3, M.realname);
    svc_queue_line(line);
    g_introduced = 1;
}

/* --- helpers ------------------------------------------------------------------------------------------------------ */

static void say(const char *to, const char *text) {
    char prefix[400], line[IRC_LINE_SZ];
    irc_prefix_for(prefix, sizeof prefix, M.nick, M.user, M.host);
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

static account_store_t *st(void) { return ns_accounts(); }

static cJSON *box(cJSON *rec, int create) {
    cJSON *a = cJSON_GetObjectItemCaseSensitive(rec, "memos");
    if (!cJSON_IsArray(a)) {
        if (!create) return NULL;
        cJSON_DeleteItemFromObjectCaseSensitive(rec, "memos");
        a = cJSON_AddArrayToObject(rec, "memos");
    }
    return a;
}

static const char *m_str(cJSON *m, const char *k) {
    cJSON *v = cJSON_GetObjectItemCaseSensitive(m, k);
    return cJSON_IsString(v) ? v->valuestring : "";
}
static int m_read(cJSON *m) { return cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(m, "read")); }

static int count_new(cJSON *rec) {
    int n = 0;
    cJSON *m;
    cJSON_ArrayForEach(m, box(rec, 0)) n += !m_read(m);
    return n;
}

static int is_off(cJSON *rec) { return cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(rec, "memo_off")); }
static int notify_on(cJSON *rec) { return !cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(rec, "memo_notify")); }

static int ignoring(cJSON *rec, const char *account) {
    cJSON *e;
    cJSON_ArrayForEach(e, cJSON_GetObjectItemCaseSensitive(rec, "memo_ignore"))
        if (cJSON_IsString(e) && strcasecmp(e->valuestring, account) == 0) return 1;
    return 0;
}

void ms_account_renamed(const char *was, const char *now) { /* who sent a memo (CANCEL and READ go by it), and whose are refused */
    account_store_t *st = ns_accounts();
    cJSON *rec, *e;
    if (st) cJSON_ArrayForEach(rec, st->data) {
        int hit = 0;
        cJSON_ArrayForEach(e, cJSON_GetObjectItemCaseSensitive(rec, "memo_ignore"))
            if (cJSON_IsString(e) && strcasecmp(e->valuestring, was) == 0) { cJSON_SetValuestring(e, now); hit = 1; }
        cJSON_ArrayForEach(e, box(rec, 0)) {
            cJSON *f = cJSON_GetObjectItemCaseSensitive(e, "from"), *w = cJSON_GetObjectItemCaseSensitive(e, "fwd");
            if (cJSON_IsString(f) && strcasecmp(f->valuestring, was) == 0) { cJSON_SetValuestring(f, now); hit = 1; }
            if (cJSON_IsString(w) && strcasecmp(w->valuestring, was) == 0) { cJSON_SetValuestring(w, now); hit = 1; }
        }
        if (hit) accounts_changed(st, rec);
    }
}

static void when(cJSON *m, char *out, size_t outsz) {
    cJSON *ts = cJSON_GetObjectItemCaseSensitive(m, "ts");
    time_t t = cJSON_IsNumber(ts) ? (time_t)ts->valuedouble : 0;
    strftime(out, outsz, "%b %d %Y %H:%M UTC", gmtime(&t));
}

/* "alice", "alice to #chan", "alice, written by bob" (alice forwarded it) */
#define FROM_MAX 300
static void from_str(cJSON *m, char *out, size_t outsz) {
    const char *ch = m_str(m, "chan"), *fwd = m_str(m, "fwd");
    snprintf(out, outsz, "%s%s%s%s%s", m_str(m, "from"), ch[0] ? " to " : "", ch, fwd[0] ? ", written by " : "", fwd);
}

/* The account a nick or account name belongs to (canonical spelling), or NULL. */
static const char *owner_of(const char *name) { return accounts_owner_of_nick(st(), name); }

struct notify_ctx { const char *text; };
static void notify_one(const char *nick, void *ctx) { say(nick, ((struct notify_ctx *)ctx)->text); }

/* --- SEND ----------------------------------------------------------------------------------------------------------- */

enum { DELIVERED, BOX_FULL, IGNORED, MEMOS_OFF };

/* `chan`: the #channel, !group, @staff or @all it was sent to (NULL = the account itself). `fwd`: who wrote it, if not `from`. */
static int deliver(const char *from, const char *to_account, const char *chan, const char *text, const char *fwd) {
    cJSON *rec = accounts_record(st(), to_account);
    if (!rec) return BOX_FULL;
    if (is_off(rec)) return MEMOS_OFF;
    if (ignoring(rec, from)) return IGNORED;
    cJSON *b = box(rec, 1);
    if (cJSON_GetArraySize(b) >= M.max_memos) return BOX_FULL;
    cJSON *m = cJSON_CreateObject();
    cJSON_AddStringToObject(m, "from", from);
    cJSON_AddNumberToObject(m, "ts", (double)time(NULL));
    cJSON_AddStringToObject(m, "text", text);
    cJSON_AddFalseToObject(m, "read");
    if (chan) cJSON_AddStringToObject(m, "chan", chan);
    if (fwd) cJSON_AddStringToObject(m, "fwd", fwd);
    cJSON_AddItemToArray(b, m);
    int num = cJSON_GetArraySize(b);
    if (notify_on(rec)) {
        char line[300];
        snprintf(line, sizeof line, "You have a new memo (#%d) from %s%s%s -- /msg %s READ %d", num, from, chan ? " to " : "", chan ? chan : "",
                 M.nick, num);
        ns_each_login(to_account, notify_one, &(struct notify_ctx){line});
    }
    accounts_changed(st(), rec);
    return DELIVERED;
}

int ms_system_memo(const char *from, const char *account, const char *text) {
    return g_introduced && deliver(from, account, NULL, text, NULL) == DELIVERED;
}

/* One account's delivered memos are spaced MS_SEND_DELAY apart; a refused SEND (typo, unregistered nick) doesn't count. */
static struct { char account[64]; time_t at; } g_sent[128];

static int send_throttled(const char *account) {
    for (int i = 0; i < 128; i++)
        if (strcasecmp(g_sent[i].account, account) == 0) return time(NULL) - g_sent[i].at < MS_SEND_DELAY;
    return 0;
}

static void send_done(const char *account) {
    int pick = 0;
    for (int i = 0; i < 128; i++) {
        if (strcasecmp(g_sent[i].account, account) == 0) { pick = i; break; }
        if (g_sent[i].at < g_sent[pick].at) pick = i; /* else the oldest entry makes room */
    }
    snprintf(g_sent[pick].account, sizeof g_sent[pick].account, "%s", account);
    g_sent[pick].at = time(NULL);
}

struct chan_ctx { const char *me; char sender_level; char acc[MS_CHAN_MAX][64]; int n; };
static void chan_collect(const char *account, char level, void *vctx) {
    struct chan_ctx *c = vctx;
    if (strcasecmp(account, c->me) == 0) { c->sender_level = level; return; } /* never a memo to yourself */
    if (!strchr("Fqao", level) || c->n >= MS_CHAN_MAX) return;
    const char *own = owner_of(account);
    if (!own) return; /* a stale =account entry */
    for (int i = 0; i < c->n; i++) if (strcasecmp(c->acc[i], own) == 0) return;
    snprintf(c->acc[c->n++], sizeof c->acc[0], "%s", own);
}

static void staff_collect(const char *account, void *ctx) { chan_collect(account, 'F', ctx); }

/* The accounts a #channel, !group or @staff memo goes to, in c (the sender left out; c->sender_level set when the sender may send
 * there). -1 after telling `to` why there is nothing to send to. */
static int recipients(const char *to, const char *me, const char *target, struct chan_ctx *c) {
    if (target[0] == '@') {
        if (strcasecmp(target, "@staff") != 0) { sayf(to, "%s is nobody I know: @staff reaches the network's staff, @all everybody (services admins only)", target); return -1; }
        ns_each_staff_account(staff_collect, c);
        c->sender_level = 'F'; /* anybody may write to them */
        return 0;
    }
    if (target[0] == '!') {
        if (!gs_enabled() || !gs_exists(target)) { sayf(to, "%s is not a registered group (/msg GroupServ LIST shows them)", target); return -1; }
        char m[200][64];
        int n = gs_members(target, m, 200);
        for (int i = 0; i < n; i++) chan_collect(m[i], 'F', c);
        return 0;
    }
    if (cs_chan_accounts(target, chan_collect, c) != 0) {
        sayf(to, "%s is not registered with ChanServ -- channel memos go to a registered channel's founder and op-level access list", target);
        return -1;
    }
    return 0;
}

/* SEND @all: a copy in every box, for services admins. */
static void send_all(const char *to, const char *me, const char *text, const char *fwd) {
    if (!ns_is_admin_account(me)) { say(to, "Only services admins can send a memo to everybody -- @staff reaches the network's staff"); return; }
    int sent = 0, skipped = 0;
    cJSON *rec;
    cJSON_ArrayForEach(rec, st()->data) {
        if (!rec->string || strcasecmp(m_str(rec, "name"), me) == 0) continue;
        if (deliver(me, rec->string, "@all", text, fwd) == DELIVERED) sent++; else skipped++;
    }
    if (sent) send_done(me);
    sayf(to, "Memo sent to %d accounts (%d refuse memos or have a full box) -- CANCEL @all takes back the ones not read yet", sent, skipped);
    log_info("memoserv", "%s sent a memo to all accounts (%d)", me, sent);
}

static void cmd_send(const char *to, const char *me, const char *target, const char *text, const char *fwd) {
    if (!me) { sayf(to, "You must be logged in to send memos -- /msg NickServ IDENTIFY <password> (no account? /msg NickServ HELP REGISTER)"); return; }
    if (!target || !text[0]) { sayf(to, "Syntax: SEND <nick|account|#channel> <message> -- e.g. /msg %s SEND alice Call me when you're back", M.nick); return; }
    size_t len = strlen(text);
    if (len > MS_TEXT_MAX) { sayf(to, "That memo is too long (%zu bytes; at most %d) -- split it in two", len, MS_TEXT_MAX); return; }
    if (send_throttled(me)) { sayf(to, "Please wait %d seconds between memos", MS_SEND_DELAY); return; }
    if (strcasecmp(target, "@all") == 0) { send_all(to, me, text, fwd); return; }
    if (strchr("#!@", target[0])) {
        struct chan_ctx c = {.me = me};
        if (recipients(to, me, target, &c) != 0) return;
        if (!c.sender_level) {
            if (target[0] == '!') sayf(to, "Only members of %s can send it memos", target);
            else sayf(to, "Only the founder and accounts on %s's access list (=account or !group entries) can send it memos", target);
            return;
        }
        if (!c.n) { sayf(to, "%s has nobody else to send it to%s", target, target[0] == '#' ? " at op level or above on its access list" : ""); return; }
        int sent = 0, skipped = 0;
        for (int i = 0; i < c.n; i++) {
            if (deliver(me, c.acc[i], target, text, fwd) == DELIVERED) sent++;
            else skipped++;
        }
        if (sent) send_done(me);
        if (target[0] == '@') sayf(to, "Memo sent to %d of the network's staff%s", sent, skipped ? " (some boxes were full or take no memos)" : "");
        else sayf(to, "Memo sent to %d of %s's %s%s", sent, target, target[0] == '!' ? "members" : "operators", skipped ? " (some boxes were full, ignore you or take no memos)" : "");
        log_info("memoserv", "%s sent a channel memo to %s (%d recipients)", me, target, sent);
        return;
    }
    const char *own = owner_of(target);
    if (!own) { sayf(to, "%s is not a registered nick or account -- memos can only be left for registered users", target); return; }
    char account[64];
    snprintf(account, sizeof account, "%s", own);
    int r = deliver(me, account, NULL, text, fwd);
    if (r == DELIVERED) send_done(me);
    if (r == IGNORED) sayf(to, "%s is not accepting memos from you", account);
    else if (r == MEMOS_OFF) sayf(to, "%s doesn't accept memos", account);
    else if (r == BOX_FULL) sayf(to, "%s's memo box is full (%d memos) -- try again after they delete some", account, M.max_memos);
    else sayf(to, "Memo sent to %s -- CANCEL %s takes it back while it is unread", account, account);
}

/* --- reading -------------------------------------------------------------------------------------------------------- */

/* "3", "1,4", "2-5", "1,3-4 7": the memos picked, as sel[0..n-1] = 1. -1 + reply on a bad number. */
static int pick(const char *to, const char *spec, int n, char *sel) {
    char buf[512]; /* a whole IRC line: a list cut short would end in another memo's number */
    snprintf(buf, sizeof buf, "%s", spec);
    char *save = NULL;
    for (char *tok = strtok_r(buf, ", ", &save); tok; tok = strtok_r(NULL, ", ", &save)) {
        char *dash = strchr(tok, '-'), *end;
        long a = strtol(tok, &end, 10), b = a;
        if (dash && end == dash) b = strtol(dash + 1, &end, 10);
        if (*end || a < 1 || b < a || b > n) {
            if (n) sayf(to, "No memo %s -- you have %d (numbers 1-%d; /msg %s LIST shows them)", tok, n, n, M.nick);
            else say(to, "You have no memos");
            return -1;
        }
        for (long i = a; i <= b; i++) sel[i - 1] = 1;
    }
    return 0;
}

static void cmd_list(const char *to, cJSON *rec, int only_new) {
    cJSON *b = box(rec, 0), *m;
    int n = cJSON_GetArraySize(b), nn = count_new(rec), i = 0;
    if (!n) { say(to, "You have no memos"); return; }
    if (only_new && !nn) { sayf(to, "No new memos (%d read; LIST shows them all)", n); return; }
    sayf(to, "Memos for %s: %d, %d new (box holds %d). * = new", m_str(rec, "name"), n, nn, M.max_memos);
    cJSON_ArrayForEach(m, b) {
        i++;
        if (only_new && m_read(m)) continue;
        char w[48], from[FROM_MAX];
        when(m, w, sizeof w);
        from_str(m, from, sizeof from);
        const char *tx = m_str(m, "text");
        sayf(to, " %c%3d  %-24s %s  %.*s%s", m_read(m) ? ' ' : '*', i, from, w, irc_cut(tx, 40), tx, strlen(tx) > 40 ? "..." : "");
    }
    sayf(to, "End of list -- READ <number> or READ NEW to read, DEL <number> to delete");
}

static void show(const char *to, cJSON *m, int num) {
    char w[48], from[FROM_MAX];
    when(m, w, sizeof w);
    from_str(m, from, sizeof from);
    sayf(to, "Memo %d from %s, %s:", num, from, w);
    sayf(to, "  %s", m_str(m, "text")); /* indented: a memo starting with \001 can't pass for a CTCP reply */
    cJSON_DeleteItemFromObjectCaseSensitive(m, "read");
    cJSON_AddTrueToObject(m, "read");
}

static void cmd_read(const char *to, cJSON *rec, const char *spec) {
    cJSON *b = box(rec, 0), *m;
    int n = cJSON_GetArraySize(b), i = 0, shown = 0, more = 0;
    if (n > MS_BOX_MAX) n = MS_BOX_MAX; /* a hand-edited store */
    if (!spec) { sayf(to, "Syntax: READ <number|list|NEW|LAST> -- e.g. READ 2, READ 1-3, READ NEW (LIST shows the numbers)"); return; }
    if (!n) { say(to, "You have no memos"); return; }
    char sel[MS_BOX_MAX] = {0};
    if (strcasecmp(spec, "NEW") == 0) {
        cJSON_ArrayForEach(m, b) { if (i < n) sel[i] = !m_read(m); i++; }
        if (!count_new(rec)) { say(to, "You have no new memos -- LIST shows the ones you have read"); return; }
    } else if (strcasecmp(spec, "LAST") == 0) sel[n - 1] = 1;
    else if (pick(to, spec, n, sel) != 0) return;
    i = 0;
    cJSON_ArrayForEach(m, b) {
        if (i < n && sel[i]) { if (shown < MS_READ_MAX) { show(to, m, i + 1); shown++; } else more++; }
        i++;
    }
    if (more) sayf(to, "%d more not shown -- READ them next (READ NEW picks up the unread ones)", more);
    accounts_changed(st(), rec);
}

/* FORWARD <number> <target>: as SEND, with who wrote it kept beside who passed it on. */
static void cmd_forward(const char *to, const char *me, cJSON *rec, const char *num, const char *target) {
    char *end = NULL;
    long n = num ? strtol(num, &end, 10) : 0;
    if (!target) { say(to, "Syntax: FORWARD <number> <nick|account|#channel|!group|@staff> -- LIST shows the numbers"); return; }
    cJSON *m = !*end && n >= 1 ? cJSON_GetArrayItem(box(rec, 0), (int)(n > MS_BOX_MAX ? MS_BOX_MAX : n) - 1) : NULL;
    if (!m) { sayf(to, "You have no memo %s -- LIST shows the numbers", num); return; }
    char text[MS_TEXT_MAX + 1], who[64]; /* copies: a forward to a channel may change this very box */
    snprintf(text, sizeof text, "%s", m_str(m, "text"));
    snprintf(who, sizeof who, "%s", m_str(m, "fwd")[0] ? m_str(m, "fwd") : m_str(m, "from"));
    cmd_send(to, me, target, text, who);
}

static void cmd_del(const char *to, cJSON *rec, const char *spec) {
    cJSON *b = box(rec, 0), *m;
    int n = cJSON_GetArraySize(b);
    if (n > MS_BOX_MAX) n = MS_BOX_MAX; /* a hand-edited store */
    if (!spec) { say(to, "Syntax: DEL <number|list|READ|ALL> -- e.g. DEL 3, DEL 1-4, DEL READ (every memo you have read)"); return; }
    if (!n) { say(to, "You have no memos"); return; }
    char sel[MS_BOX_MAX] = {0};
    int i = 0;
    if (strcasecmp(spec, "ALL") == 0) memset(sel, 1, (size_t)n);
    else if (strcasecmp(spec, "READ") == 0) cJSON_ArrayForEach(m, b) { if (i < n) sel[i] = (char)m_read(m); i++; }
    else if (pick(to, spec, n, sel) != 0) return;
    int gone = 0;
    for (i = n - 1; i >= 0; i--) if (sel[i]) { cJSON_DeleteItemFromArray(b, i); gone++; }
    accounts_changed(st(), rec);
    if (!gone) say(to, "Nothing to delete");
    else sayf(to, "Deleted %d memo%s -- %d left%s", gone, gone == 1 ? "" : "s", n - gone, n - gone ? " (they are renumbered: LIST)" : "");
}

/* CANCEL: the newest memo `me` sent `account` that is still unread (on a channel memo, the one for `chan`). */
static int cancel_one(const char *me, const char *account, const char *chan) {
    cJSON *rec = accounts_record(st(), account), *b = rec ? box(rec, 0) : NULL;
    for (int i = cJSON_GetArraySize(b) - 1; i >= 0; i--) {
        cJSON *m = cJSON_GetArrayItem(b, i);
        if (m_read(m) || strcasecmp(m_str(m, "from"), me) || strcasecmp(m_str(m, "chan"), chan ? chan : "")) continue;
        cJSON_DeleteItemFromArray(b, i);
        accounts_changed(st(), rec);
        return 1;
    }
    return 0;
}

static void cmd_cancel(const char *to, const char *me, const char *target) {
    if (!target) { say(to, "Syntax: CANCEL <nick|account|#channel> -- takes back the last memo you sent there, if it is still unread"); return; }
    if (strchr("#!@", target[0])) {
        struct chan_ctx c = {.me = me};
        int n = 0;
        if (strcasecmp(target, "@all") == 0) {
            cJSON *rec;
            cJSON_ArrayForEach(rec, st()->data) if (rec->string) n += cancel_one(me, rec->string, target);
        } else if (recipients(to, me, target, &c) != 0) return;
        for (int i = 0; i < c.n; i++) n += cancel_one(me, c.acc[i], target);
        if (n) sayf(to, "Your last memo to %s was taken back from %d unread box%s", target, n, n == 1 ? "" : "es");
        else sayf(to, "No unread memo from you to %s is left to cancel", target);
        return;
    }
    const char *own = owner_of(target);
    if (!own) { sayf(to, "%s is not a registered nick or account", target); return; }
    char account[64];
    snprintf(account, sizeof account, "%s", own);
    if (cancel_one(me, account, NULL)) sayf(to, "Your last unread memo to %s was cancelled", account);
    else sayf(to, "%s has no unread memo from you (one already read can't be cancelled)", account);
}

static void cmd_ignore(const char *to, cJSON *rec, const char *sub, const char *who) {
    cJSON *ig = cJSON_GetObjectItemCaseSensitive(rec, "memo_ignore"), *e;
    if (!sub || strcasecmp(sub, "LIST") == 0) {
        char list[800] = "";
        cJSON_ArrayForEach(e, ig) if (cJSON_IsString(e)) {
            size_t l = strlen(list);
            snprintf(list + l, sizeof list - l, "%s%s", l ? ", " : "", e->valuestring);
        }
        if (list[0]) sayf(to, "You ignore memos from: %s", list);
        else sayf(to, "Your memo ignore list is empty -- IGNORE ADD <account> refuses someone's memos");
        return;
    }
    int add = strcasecmp(sub, "ADD") == 0;
    if ((!add && strcasecmp(sub, "DEL") != 0) || !who) { say(to, "Syntax: IGNORE ADD|DEL <nick|account>, or IGNORE LIST"); return; }
    if (add) {
        const char *own = owner_of(who);
        if (!own) { sayf(to, "%s is not registered -- only registered users can send memos, so there is nothing to ignore", who); return; }
        if (ignoring(rec, own)) { sayf(to, "You already ignore %s", own); return; }
        if (cJSON_GetArraySize(ig) >= MS_IGNORE_MAX) { sayf(to, "Your ignore list is full (%d) -- IGNORE DEL someone first", MS_IGNORE_MAX); return; }
        if (!cJSON_IsArray(ig)) { cJSON_DeleteItemFromObjectCaseSensitive(rec, "memo_ignore"); ig = cJSON_AddArrayToObject(rec, "memo_ignore"); }
        cJSON_AddItemToArray(ig, cJSON_CreateString(own));
        accounts_changed(st(), rec);
        sayf(to, "Memos from %s are now refused (they are told so)", own);
        return;
    }
    const char *own = owner_of(who);
    int i = 0;
    cJSON_ArrayForEach(e, ig) {
        if (cJSON_IsString(e) && (strcasecmp(e->valuestring, who) == 0 || (own && strcasecmp(e->valuestring, own) == 0))) {
            sayf(to, "Memos from %s are accepted again", e->valuestring);
            cJSON_DeleteItemFromArray(ig, i);
            accounts_changed(st(), rec);
            return;
        }
        i++;
    }
    sayf(to, "%s is not on your ignore list", who);
}

static void cmd_set(const char *to, cJSON *rec, const char *opt, const char *val) {
    int memos = opt && strcasecmp(opt, "MEMOS") == 0;
    if (!opt || (!memos && strcasecmp(opt, "NOTIFY") != 0) || !val || (strcasecmp(val, "ON") && strcasecmp(val, "OFF"))) {
        say(to, "Syntax: SET MEMOS ON|OFF, or SET NOTIFY ON|OFF");
        return;
    }
    int on = strcasecmp(val, "ON") == 0;
    if (memos) {
        cJSON_DeleteItemFromObjectCaseSensitive(rec, "memo_off");
        if (!on) cJSON_AddTrueToObject(rec, "memo_off");
        accounts_changed(st(), rec);
        say(to, on ? "Your box takes memos again" : "Your box takes no more memos, from anybody (network services included); who tries is told so. The ones you have stay");
        return;
    }
    cJSON_DeleteItemFromObjectCaseSensitive(rec, "memo_notify");
    if (!on) cJSON_AddFalseToObject(rec, "memo_notify");
    accounts_changed(st(), rec);
    say(to, on ? "You will be told about new memos when they arrive and when you log in"
               : "New-memo notices are off -- memos still arrive; check with LIST");
}

static void cmd_info(const char *to, cJSON *rec) {
    int n = cJSON_GetArraySize(box(rec, 0));
    sayf(to, "You have %d memo%s (%d new); your box holds %d. New-memo notices are %s. Ignoring %d account%s.", n, n == 1 ? "" : "s",
         count_new(rec), M.max_memos, notify_on(rec) ? "ON" : "OFF", cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(rec, "memo_ignore")),
         cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(rec, "memo_ignore")) == 1 ? "" : "s");
    if (is_off(rec)) say(to, "Your box takes no memos (SET MEMOS ON changes that)");
}

void ms_login(const char *nick, const char *account) {
    if (!g_introduced) return;
    cJSON *rec = accounts_record(st(), account);
    int nn = rec ? count_new(rec) : 0;
    if (nn && notify_on(rec))
        sayf(nick, "You have %d new memo%s -- /msg %s READ NEW to read %s, LIST to see them all", nn, nn == 1 ? "" : "s", M.nick, nn == 1 ? "it" : "them");
}

/* --- NEWS --------------------------------------------------------------------------------------------------------- */

static time_t n_time(cJSON *item, const char *k) {
    cJSON *v = cJSON_GetObjectItemCaseSensitive(item, k);
    return cJSON_IsNumber(v) ? (time_t)v->valuedouble : 0;
}
static void n_date(time_t t, const char *fmt, char *out, size_t outsz) { strftime(out, outsz, fmt, gmtime(&t)); }

void ms_tick(void) {
    if (!g_loaded) return;
    time_t now = time(NULL);
    for (cJSON *n = g_news.data->child, *next; n; n = next) {
        next = n->next;
        if (n_time(n, "expires") > now) continue;
        char id[24];
        snprintf(id, sizeof id, "%s", m_str(n, "name"));
        log_info("memoserv", "news #%s expired", id);
        accounts_drop(&g_news, id);
    }
    accounts_flush(&g_news);
}

void ms_connected(const char *nick) {
    if (!g_introduced || !g_loaded) return;
    int skip = accounts_count(&g_news) - MS_NEWS_SHOWN;
    cJSON *n;
    cJSON_ArrayForEach(n, g_news.data) {
        if (skip-- > 0) continue;
        char day[40];
        n_date(n_time(n, "created_at"), "%b %d %Y", day, sizeof day);
        sayf(nick, "\002News\002 (%s): %s", day, m_str(n, "text"));
    }
}

/* NEWS, for everybody; NEWS ADD [+time] <text> and NEWS DEL <number>, for services admins. */
static void cmd_news(const char *to, const char *me, const char *sub, const char *text) {
    int admin = ns_is_admin_account(me);
    char till[40];
    cJSON *n;
    if (!sub || strcasecmp(sub, "LIST") == 0) {
        if (!accounts_count(&g_news)) { say(to, "There is no news"); return; }
        cJSON_ArrayForEach(n, g_news.data) {
            char day[40], more[140] = "";
            n_date(n_time(n, "created_at"), "%b %d %Y", day, sizeof day);
            n_date(n_time(n, "expires"), "%b %d %Y %H:%M UTC", till, sizeof till);
            if (admin) snprintf(more, sizeof more, " (by %s, until %s)", m_str(n, "by"), till);
            sayf(to, "  #%s %s: %s%s", m_str(n, "name"), day, m_str(n, "text"), more);
        }
        return;
    }
    int add = strcasecmp(sub, "ADD") == 0;
    if (!add && strcasecmp(sub, "DEL") != 0) { say(to, admin ? "Syntax: NEWS, NEWS ADD [+time] <text>, or NEWS DEL <number>" : "Syntax: NEWS"); return; }
    if (!admin) { say(to, "Only services admins can change the news"); return; }
    if (!add) {
        char id[24];
        snprintf(id, sizeof id, "%s", text + (*text == '#'));
        if (!id[0]) { say(to, "Syntax: NEWS DEL <number>"); return; }
        if (!accounts_drop(&g_news, id)) { sayf(to, "There is no news #%s -- NEWS shows the numbers", id); return; }
        sayf(to, "News #%s is deleted", id);
        log_info("memoserv", "%s deleted news #%s", me, id);
        return;
    }
    long secs = svc_take_time(&text);
    if (!text[0]) { say(to, "Syntax: NEWS ADD [+time] <text> -- e.g. NEWS ADD +3d Maintenance on Saturday, 22:00 UTC"); return; }
    if (strlen(text) > MS_NEWS_TEXT) { sayf(to, "That is too long (%zu bytes; at most %d)", strlen(text), MS_NEWS_TEXT); return; }
    if (accounts_count(&g_news) >= MS_NEWS_MAX) { sayf(to, "There are %d news items already -- delete one first (NEWS DEL <number>)", MS_NEWS_MAX); return; }
    long last = 0;
    cJSON_ArrayForEach(n, g_news.data) if (atol(m_str(n, "name")) > last) last = atol(m_str(n, "name"));
    char id[24];
    snprintf(id, sizeof id, "%ld", last + 1);
    time_t end = time(NULL) + (secs ? secs : MS_NEWS_DAYS * 86400L);
    n = accounts_create(&g_news, id);
    cJSON_AddStringToObject(n, "text", text);
    cJSON_AddStringToObject(n, "by", me);
    cJSON_AddNumberToObject(n, "expires", (double)end);
    accounts_changed(&g_news, n);
    n_date(end, "%b %d %Y %H:%M UTC", till, sizeof till);
    if (ns_hub_marks_new()) sayf(to, "News #%s is added: whoever connects until %s is told. Who is online now isn't -- /GNOTICE reaches them", id, till);
    else sayf(to, "News #%s is added, until %s, but only NEWS shows it: the hub is older and doesn't tell services who has just connected", id, till);
    log_info("memoserv", "%s added news #%s (until %s): %s", me, id, till, text);
}

/* At most one hint per sender and offline nick every OFFLINE_HINT_EVERY seconds: a script retrying a dead nick hears it once. */
#define OFFLINE_HINT_EVERY 600
#define OFFLINE_HINT_SLOTS 256

void ms_offline(irc_message_t *msg) {
    if (!g_introduced || !M.offline_hint || msg->nparams < 2) return;
    const char *to = ns_nick_of_uid(msg->params[0]), *nick = msg->params[1];
    if (!to || !owner_of(nick) || is_off(accounts_record(st(), owner_of(nick)))) return; /* the sender left meanwhile, or no memo can be left: say nothing */
    static struct { char key[100]; time_t at; } seen[OFFLINE_HINT_SLOTS];
    char key[100], cf[64];
    irc_casefold(cf, sizeof cf, nick);
    snprintf(key, sizeof key, "%s %s", msg->params[0], cf);
    time_t now = time(NULL);
    int slot = 0;
    for (int i = 0; i < OFFLINE_HINT_SLOTS; i++) {
        if (strcmp(seen[i].key, key) == 0) {
            if (now - seen[i].at < OFFLINE_HINT_EVERY) return;
            slot = i;
            break;
        }
        if (seen[i].at < seen[slot].at) slot = i; /* else the oldest entry makes room */
    }
    snprintf(seen[slot].key, sizeof seen[slot].key, "%s", key);
    seen[slot].at = now;
    sayf(to, "%s is not online, but the nick is registered: leave a memo they will get when they are back -- /msg %s SEND %s <message>",
         nick, M.nick, nick);
}

/* --- HELP --------------------------------------------------------------------------------------------------------- */

static const svc_help_t MS_HELP[] = {
    {"SEND", "leave a memo for a registered user, a channel's ops or a group",
     "Syntax: SEND <nick|account> <message>\n"
     "        SEND <#channel|!group|@staff> <message>\n"
     "Leaves a message that waits for its reader, online or not. They are told about it at once if they are\n"
     "online, else when they next log in. You must be logged in to NickServ, and the recipient must be\n"
     "registered (a nick grouped to an account reaches that account). At most 350 bytes, and one memo every\n"
     "3 seconds.\n"
     "To a #channel: every account at op level or above (o, a, q and the founder) on its ChanServ access list\n"
     "gets a copy. Only the founder and accounts on the access list can send channel memos.\n"
     "To a !group (GroupServ): every member gets a copy; only members can send one.\n"
     "To @staff: the network's staff, for help or to report something. Anybody can.\n"
     "Examples: /msg MemoServ SEND alice Your bot is flooding #help, can you check it?\n"
     "          /msg MemoServ SEND #help The FAQ link in the topic is dead\n"
     "          /msg MemoServ SEND !staff Meeting moved to Friday\n"
     "          /msg MemoServ SEND @staff Somebody is using my nick, can you help?", 0},
    {"SEND @ALL", "(admin) leave a memo for everybody",
     "Syntax: SEND @all <message>\n"
     "A copy for every registered account, but for those who turned memos off or have a full box. CANCEL @all takes\n"
     "back the copies nobody has read yet.\n"
     "Example: /msg MemoServ SEND @all The network moves to a new host on Sunday, 10:00 UTC", 1},
    {"NEWS", "the network's news",
     "Syntax: NEWS\n"
     "What the network's staff has announced, oldest first. The newest three are shown to you when you connect.\n"
     "Example: /msg MemoServ NEWS", 0},
    {"NEWS ADD|NEWS DEL", "(admin) change the news everybody sees on connecting",
     "Syntax: NEWS ADD [+time] <text>\n"
     "        NEWS DEL <number>\n"
     "Whoever connects is told the newest three, registered or not, until their time is over (+12h, +3d; 30 days\n"
     "without one). At most 300 bytes each, and 20 of them. Who is online already isn't told: use /GNOTICE for that.\n"
     "Examples: /msg MemoServ NEWS ADD +3d Maintenance on Saturday, 22:00 UTC: expect a short split\n"
     "          /msg MemoServ NEWS DEL 2", 1},
    {"FORWARD", "pass a memo on to somebody else",
     "Syntax: FORWARD <number> <nick|account|#channel|!group|@staff>\n"
     "Sends a copy of one of your memos (LIST shows the numbers), as SEND would. The reader sees who wrote it and\n"
     "that it came from you.\n"
     "Example: /msg MemoServ FORWARD 3 alice", 0},
    {"LIST", "your memos, newest last (* = not read yet)",
     "Syntax: LIST [NEW]\n"
     "Every memo in your box with its number, sender, date and the start of its text; * marks the ones you\n"
     "have not read. NEW lists only those. The numbers are what READ and DEL take.\n"
     "Examples: /msg MemoServ LIST\n"
     "          /msg MemoServ LIST NEW", 0},
    {"READ", "read memos by number, NEW or LAST",
     "Syntax: READ <number|list|NEW|LAST>\n"
     "Shows memos in full and marks them read. A list is numbers and ranges: 1,3 or 2-5. NEW reads every\n"
     "unread memo, LAST the newest one. At most 20 are shown at a time.\n"
     "Examples: /msg MemoServ READ NEW\n"
     "          /msg MemoServ READ 3\n"
     "          /msg MemoServ READ 1-4", 0},
    {"DEL", "delete memos by number, READ or ALL",
     "Syntax: DEL <number|list|READ|ALL>\n"
     "Deletes memos for good. READ deletes every memo you have read, ALL empties the box. The memos left are\n"
     "renumbered, so LIST again before the next DEL. A full box refuses new memos -- keep it tidy.\n"
     "Examples: /msg MemoServ DEL 2\n"
     "          /msg MemoServ DEL 1,4-6\n"
     "          /msg MemoServ DEL READ", 0},
    {"CANCEL", "take back a memo you sent, while it is unread",
     "Syntax: CANCEL <nick|account|#channel|!group|@staff>\n"
     "Removes the last memo you sent there, as long as it has not been read. For a #channel or !group, it comes out of\n"
     "every box that has not read it yet.\n"
     "Examples: /msg MemoServ CANCEL alice\n"
     "          /msg MemoServ CANCEL #help", 0},
    {"IGNORE|IGNORE ADD|IGNORE DEL|IGNORE LIST", "refuse memos from someone",
     "Syntax: IGNORE ADD <nick|account>\n"
     "        IGNORE DEL <nick|account>\n"
     "        IGNORE LIST\n"
     "Memos from an ignored account are refused (the sender is told). Up to 32 accounts. Ignoring works on\n"
     "accounts, so a nick is turned into the account it belongs to.\n"
     "Examples: /msg MemoServ IGNORE ADD spammer\n"
     "          /msg MemoServ IGNORE LIST", 0},
    {"SET MEMOS|MEMOS", "take memos at all (on by default)",
     "Syntax: SET MEMOS ON|OFF\n"
     "OFF: nobody can leave you a memo, the network's services included, and who tries is told so. The memos you\n"
     "have stay. To refuse only some people, use IGNORE.\n"
     "Example: /msg MemoServ SET MEMOS OFF", 0},
    {"SET NOTIFY|NOTIFY", "be told about new memos (on by default)",
     "Syntax: SET NOTIFY ON|OFF\n"
     "ON: a notice when a memo arrives while you are online, and a count of new memos when you log in.\n"
     "OFF: no notices; memos still arrive, LIST shows them.\n"
     "Example: /msg MemoServ SET NOTIFY OFF", 0},
    {"INFO", "how full your box is and your settings",
     "Syntax: INFO\n"
     "How many memos you have, how many are new, how many your box holds, and your NOTIFY and IGNORE settings.\n"
     "Example: /msg MemoServ INFO", 0},
    {"HELP", "this list, or HELP <command>",
     "Syntax: HELP [command]\n"
     "Examples: /msg MemoServ HELP SEND\n"
     "          /msg MemoServ HELP IGNORE", 0},
};

/* --- dispatch ------------------------------------------------------------------------------------------------------- */

int ms_privmsg(const char *target, const char *from_nick, const char *text) {
    if (!g_introduced || strcasecmp(target, M.nick) != 0) return 0;
    if (text[0] == '\001') {
        if (strncasecmp(text + 1, "VERSION", 7) == 0)
            sayf(from_nick, "\001VERSION MemoServ v%s -- SekurIRCd services, https://github.com/gcanosa/SekurIRCd\001", SERVICES_VERSION);
        return 1;
    }
    char buf[420];
    snprintf(buf, sizeof buf, "%s", text);
    char *save = NULL, *cmd = strtok_r(buf, " ", &save);
    char *a = cmd ? strtok_r(NULL, " ", &save) : NULL, *b = cmd ? strtok_r(NULL, " ", &save) : NULL;
    if (!cmd || strcasecmp(cmd, "HELP") == 0) {
        svc_help(M.nick, "  Memos are messages that wait for a registered user until they read them -- for when someone\n"
                         "  is offline. Sending and reading need you logged in to NickServ. Short version:\n"
                         "  /msg MemoServ SEND alice <message>, then alice does /msg MemoServ READ NEW.",
                 MS_HELP, sizeof MS_HELP / sizeof *MS_HELP, cmd ? svc_skip_words(text, 1) : "", ns_is_admin_account(ns_account_of(from_nick)), say, from_nick);
        return 1;
    }
    char me[64] = "";
    const char *acc = ns_account_of(from_nick);
    if (acc) snprintf(me, sizeof me, "%s", acc);
    if (strcasecmp(cmd, "SEND") == 0) { cmd_send(from_nick, me[0] ? me : NULL, a, a ? svc_skip_words(text, 2) : "", NULL); return 1; }
    if (strcasecmp(cmd, "NEWS") == 0) { cmd_news(from_nick, me, a, a ? svc_skip_words(text, 2) : ""); return 1; }
    int known = !strcasecmp(cmd, "LIST") || !strcasecmp(cmd, "READ") || !strcasecmp(cmd, "DEL") || !strcasecmp(cmd, "CANCEL") ||
                !strcasecmp(cmd, "FORWARD") || !strcasecmp(cmd, "IGNORE") || !strcasecmp(cmd, "SET") || !strcasecmp(cmd, "INFO");
    if (!known) { sayf(from_nick, "Unknown command %s -- /msg %s HELP lists them", cmd, M.nick); return 1; }
    cJSON *rec = me[0] ? accounts_record(st(), me) : NULL;
    if (!rec) { say(from_nick, "You must be logged in to use your memo box -- /msg NickServ IDENTIFY <password>"); return 1; }
    if (!strcasecmp(cmd, "LIST")) cmd_list(from_nick, rec, a && strcasecmp(a, "NEW") == 0);
    else if (!strcasecmp(cmd, "READ")) cmd_read(from_nick, rec, a ? svc_skip_words(text, 1) : NULL);
    else if (!strcasecmp(cmd, "DEL")) cmd_del(from_nick, rec, a ? svc_skip_words(text, 1) : NULL);
    else if (!strcasecmp(cmd, "FORWARD")) cmd_forward(from_nick, me, rec, a, b);
    else if (!strcasecmp(cmd, "CANCEL")) cmd_cancel(from_nick, me, a);
    else if (!strcasecmp(cmd, "IGNORE")) cmd_ignore(from_nick, rec, a, b);
    else if (!strcasecmp(cmd, "SET")) cmd_set(from_nick, rec, a, b);
    else cmd_info(from_nick, rec);
    return 1;
}
