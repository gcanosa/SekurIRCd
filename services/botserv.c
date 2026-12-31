/* BotServ -- bots for people's channels. Network staff make a bot (a nick, ident, host and real name of their choosing) and say
 * who may use it; the owner of a registered channel ASSIGNs it. It then sits in the channel in ChanServ's place: ops, kicks,
 * topics and the entry message come from it, it answers "!op bob" (fantasy commands) for people on the access list, says what
 * SAY and ACT tell it to, shows greets, and kicks for caps, colors, floods, repeats, bad words and the like. The command set is
 * Anope's BotServ. Needs NickServ.
 *
 * Who is staff: as for HostServ, [nickserv] admins and [[opers]] accounts with the `host` privilege.
 *
 * Bots have their own file (botserv.json beside services.toml, the same kind of store as the accounts):
 *   {"name": "CoolBot", "user": "cool", "host": "bots/CoolBot", "realname": "...", "by": "alice", "allow": ["bob", "!staff", "*"]}
 * A channel's bot and settings are on its ChanServ record: "bot", and "bs" {"fantasy", "greet", "dontkickops", "dontkickvoices",
 * "nobot", "banexpire", "kick": {"caps": {"ttb", "a", "b"}, ...}, "badwords": [{"w", "t"}]}.
 *
 * The hub sees every bot as one more service nick on this link (src/link.h: NICK ... +B, QUIT, PRIVMSG to a channel). */
#include "svc.h"

#include "../src/log.h"
#include "../src/vendor/uthash.h"

#include <ctype.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

#define BS_MAX_BOTS 100     /* within the hub's LINK_MAX_BOTS, with room for the services themselves */
#define BS_MAX_ALLOW 50
#define BS_MAX_BADWORDS 100
#define BS_WORD_MAX 60
#define BS_FORGET 1800      /* seconds after which a kicked or idle user starts from zero */

typedef struct {
    int enabled;
    char nick[64], user[64], host[256], realname[256];
    char store_file[512];
    int backup_count;
    char default_bot[64]; /* goes to every channel that gets registered; "" = none */
} bs_cfg_t;
static bs_cfg_t B;
static account_store_t g_bots;
static int g_loaded;     /* botserv.json loaded */
static int g_introduced; /* BotServ is on the network this link session */

/* --- config and lifecycle ------------------------------------------------------------------------------------------ */

int bs_config(toml_node_t *raw, const char *config_path, char *err, size_t errsz) {
    memset(&B, 0, sizeof B);
    toml_node_t *t = tx_table(raw, "botserv"), *d;
    B.enabled = !(t && (d = tx_bool(t, "enabled")) && !d->u.boolean);
    snprintf(B.nick, sizeof B.nick, "BotServ");
    snprintf(B.user, sizeof B.user, "BotServ");
    snprintf(B.host, sizeof B.host, "services.sekurircd.local");
    svc_toml_str(tx_table(raw, "chanserv"), "host", B.host, sizeof B.host); /* same services host as ChanServ unless set */
    snprintf(B.realname, sizeof B.realname, "Channel Bot Service");
    svc_toml_str(t, "nick", B.nick, sizeof B.nick);
    svc_toml_str(t, "user", B.user, sizeof B.user);
    svc_toml_str(t, "host", B.host, sizeof B.host);
    svc_toml_str(t, "realname", B.realname, sizeof B.realname);
    B.backup_count = 5;
    if (t && (d = tx_int(t, "backup_count"))) B.backup_count = d->u.int64 < 0 ? 0 : d->u.int64 > 50 ? 50 : (int)d->u.int64;
    svc_toml_str(t, "default_bot", B.default_bot, sizeof B.default_bot);
    if (!irc_valid_nick(B.nick, 30)) { snprintf(err, errsz, "[botserv] nick is not a valid nickname"); return -1; }
    char rel[512] = "botserv.json";
    svc_toml_str(t, "store_file", rel, sizeof rel);
    const char *slash = strrchr(config_path, '/');
    if (rel[0] == '/' || !slash) snprintf(B.store_file, sizeof B.store_file, "%s", rel);
    else snprintf(B.store_file, sizeof B.store_file, "%.*s/%s", (int)(slash - config_path), config_path, rel);
    return 0;
}

void *bs_save(void) {
    bs_cfg_t *o = malloc(sizeof *o);
    if (o) *o = B;
    return o;
}
void bs_restore(void *old) { if (old) B = *(bs_cfg_t *)old; free(old); }
void bs_rehashed(void *old, char *kept, size_t keptsz) {
    bs_cfg_t *o = old;
    if (!o) return;
    /* On/off, BotServ's identity and the file: introduced and loaded at start. */
    int backups = B.backup_count;
    char bot[sizeof B.default_bot];
    memcpy(bot, B.default_bot, sizeof bot);
    B.backup_count = o->backup_count;
    memcpy(B.default_bot, o->default_bot, sizeof bot);
    if (memcmp(o, &B, sizeof B) != 0) {
        size_t l = strlen(kept);
        snprintf(kept + l, keptsz - l, "%s[botserv] enabled/nick/user/host/realname/store_file", l ? ", " : "");
        B = *o;
    }
    B.backup_count = g_bots.backup_count = backups;
    memcpy(B.default_bot, bot, sizeof bot);
    free(o);
}

int bs_start(char *err, size_t errsz) {
    if (!B.enabled) return 0;
    if (!ns_accounts()) { log_warn("botserv", "[botserv] is on but NickServ is off -- who may use a bot goes by account, BotServ stays off"); return 0; }
    char note[700];
    if (accounts_load(&g_bots, B.store_file, B.backup_count, note, sizeof note) != 0) { snprintf(err, errsz, "%s", note); return -1; }
    if (note[0]) log_warn("botserv", "%s", note);
    g_loaded = 1;
    log_info("botserv", "bot database %s (%d bots)", B.store_file, accounts_count(&g_bots));
    return 0;
}

int bs_enabled(void) { return g_loaded; }

/* --- helpers ------------------------------------------------------------------------------------------------------- */

static void line_as(const char *prefix, const char *cmd, const char *to, const char *text) {
    char line[IRC_LINE_SZ];
    irc_build(line, sizeof line, NULL, 0, prefix, cmd, (const char *[]){to}, 1, text);
    svc_queue_line(line);
}

static void say(const char *to, const char *text) {
    char prefix[400];
    irc_prefix_for(prefix, sizeof prefix, B.nick, B.user, B.host);
    line_as(prefix, "NOTICE", to, text);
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

static const char *j_str(cJSON *rec, const char *k) {
    cJSON *v = cJSON_GetObjectItemCaseSensitive(rec, k);
    return cJSON_IsString(v) ? v->valuestring : "";
}
static long j_num(cJSON *rec, const char *k, long def) {
    cJSON *v = cJSON_GetObjectItemCaseSensitive(rec, k);
    return cJSON_IsNumber(v) ? (long)v->valuedouble : def;
}
static void j_set(cJSON *rec, const char *k, cJSON *v) {
    cJSON_DeleteItemFromObjectCaseSensitive(rec, k);
    if (v) cJSON_AddItemToObject(rec, k, v);
}

static int is_one_of(const char *cmd, const char *list) {
    size_t n = strlen(cmd);
    for (const char *p = list; p; p = strchr(p, ' '), p = p ? p + 1 : NULL)
        if (strncasecmp(p, cmd, n) == 0 && (p[n] == ' ' || !p[n])) return 1;
    return 0;
}

/* --- the bots on the network ----------------------------------------------------------------------------------------- */

static cJSON *bot_rec(const char *nick) { return g_loaded && nick && nick[0] ? accounts_record(&g_bots, nick) : NULL; }

/* A bot is on the network from the moment it is introduced, unless a user had its nick: then it is in here, ChanServ sits in
 * for it (cs_bot_moved), and it comes back when the nick is free. */
static struct { char cf[64]; time_t retry; int asked; } g_down[BS_MAX_BOTS + 1]; /* asked: introduced again, no refusal so far */
static int g_ndown;

static int down_slot(const char *nick) {
    char cf[64];
    irc_casefold(cf, sizeof cf, nick);
    for (int i = 0; i < g_ndown; i++) if (strcmp(g_down[i].cf, cf) == 0) return i;
    return -1;
}

int bs_prefix(const char *bot, char *out, size_t outsz) {
    cJSON *b = g_introduced ? bot_rec(bot) : NULL;
    if (!b || (g_ndown && down_slot(bot) >= 0)) return 0;
    irc_prefix_for(out, outsz, j_str(b, "name"), j_str(b, "user"), j_str(b, "host"));
    return 1;
}

int bs_is_bot(const char *nick) { return g_loaded && (bot_rec(nick) || strcasecmp(nick, B.nick) == 0); }

static void introduce(cJSON *b) {
    char line[600];
    irc_build(line, sizeof line, NULL, 0, NULL, "NICK", (const char *[]){j_str(b, "name"), j_str(b, "user"), j_str(b, "host"), "+B"}, 4, j_str(b, "realname"));
    svc_queue_line(line);
}

static void bot_quit(cJSON *b, const char *why) {
    char prefix[400], line[600];
    irc_prefix_for(prefix, sizeof prefix, j_str(b, "name"), j_str(b, "user"), j_str(b, "host"));
    irc_build(line, sizeof line, NULL, 0, prefix, "QUIT", NULL, 0, why);
    svc_queue_line(line);
}

/* `retry`: when to try again by ourselves (0 = when the nick is freed). */
static void bot_down(cJSON *b, time_t retry) {
    int i = down_slot(j_str(b, "name"));
    if (i < 0) {
        if (g_ndown > BS_MAX_BOTS) return;
        i = g_ndown++;
        irc_casefold(g_down[i].cf, sizeof g_down[i].cf, j_str(b, "name"));
        cs_bot_moved(j_str(b, "name"), 0);
    }
    g_down[i].retry = retry;
    g_down[i].asked = 0;
}
static void bot_up(cJSON *b) {
    int i = down_slot(j_str(b, "name"));
    if (i < 0 || !g_down[i].asked) introduce(b);
    if (i >= 0) g_down[i] = g_down[--g_ndown];
    cs_bot_moved(j_str(b, "name"), 1);
}

void bs_session_start(int hub_ok) {
    g_introduced = g_ndown = 0;
    if (!g_loaded) return;
    if (!hub_ok) { /* it would drop most of the bots and everything they say, and leave their channels with nobody */
        log_warn("botserv", "the hub is older than BotServ -- upgrade it. Until then there are no bots, and ChanServ sits in their channels");
        return;
    }
    char line[600];
    irc_build(line, sizeof line, NULL, 0, NULL, "NICK", (const char *[]){B.nick, B.user, B.host}, 3, B.realname);
    svc_queue_line(line);
    g_introduced = 1;
    for (cJSON *b = g_bots.data->child; b; b = b->next) if (irc_valid_nick(j_str(b, "name"), 30)) introduce(b);
}

/* The hub refused a bot we introduced. Whoever has the nick may not even be registered yet (no user feed line will come for
 * them), so it is tried again in a while as well. */
void bs_refused(const char *nick) {
    cJSON *b = g_introduced ? bot_rec(nick) : NULL;
    if (b) bot_down(b, time(NULL) + 10);
}
int bs_nick_taken(const char *nick) {
    cJSON *b = g_introduced ? bot_rec(nick) : NULL;
    if (!b) return 0;
    log_info("botserv", "a user has the nick of bot %s -- renaming them", j_str(b, "name"));
    bot_down(b, 0);
    return 1;
}
void bs_nick_freed(const char *nick) {
    if (!g_ndown || down_slot(nick) < 0) return;
    cJSON *b = bot_rec(nick);
    if (b) bot_up(b);
}

/* --- a channel's settings --------------------------------------------------------------------------------------------- */

static cJSON *settings(cJSON *rec) { return cJSON_GetObjectItemCaseSensitive(rec, "bs"); }
static cJSON *child_obj(cJSON *parent, const char *k) { /* made if it isn't there */
    cJSON *o = cJSON_GetObjectItemCaseSensitive(parent, k);
    if (cJSON_IsObject(o)) return o;
    j_set(parent, k, cJSON_CreateObject());
    return cJSON_GetObjectItemCaseSensitive(parent, k);
}
static const struct { const char *name, *key; int def; const char *on, *off; } FLAGS[] = {
    {"FANTASY", "fantasy", 1, "answers !commands typed in the channel by people on its access list", "ignores !commands"},
    {"GREET", "greet", 0, "shows the greet (NickServ SET GREET) of people on the access list when they join", "shows no greets"},
    {"DONTKICKOPS", "dontkickops", 1, "never kicks halfops and above", "kicks ops too"},
    {"DONTKICKVOICES", "dontkickvoices", 0, "never kicks voiced users", "kicks voiced users too"},
    {"NOBOT", "nobot", 0, "can't be given to this channel by its owner", "can be given to this channel again"},
};
#define N_FLAGS (sizeof FLAGS / sizeof *FLAGS)
static int flag(cJSON *rec, const char *key) {
    cJSON *v = cJSON_GetObjectItemCaseSensitive(settings(rec), key);
    if (cJSON_IsBool(v)) return cJSON_IsTrue(v);
    for (size_t i = 0; i < N_FLAGS; i++) if (strcmp(FLAGS[i].key, key) == 0) return FLAGS[i].def;
    return 0;
}

/* --- kickers --------------------------------------------------------------------------------------------------------- */

enum { K_BADWORDS, K_BOLDS, K_COLORS, K_ITALICS, K_REVERSES, K_UNDERLINES, K_CAPS, K_FLOOD, K_REPEAT, K_AMSGS, K_N }; /* in the order they are checked */
/* `a` and `b`: up to two numbers after the times-to-ban, with their default and range. */
static const struct {
    const char *name, *key, *reason, *params;
    struct { int def, min, max; } a, b;
} KICKERS[K_N] = {
    [K_BADWORDS]   = {"BADWORDS", "badwords", "Watch your language!", "", {0, 0, 0}, {0, 0, 0}},
    [K_BOLDS]      = {"BOLDS", "bolds", "Don't use bold in this channel!", "", {0, 0, 0}, {0, 0, 0}},
    [K_COLORS]     = {"COLORS", "colors", "Don't use colors in this channel!", "", {0, 0, 0}, {0, 0, 0}},
    [K_ITALICS]    = {"ITALICS", "italics", "Don't use italics in this channel!", "", {0, 0, 0}, {0, 0, 0}},
    [K_REVERSES]   = {"REVERSES", "reverses", "Don't use reverse in this channel!", "", {0, 0, 0}, {0, 0, 0}},
    [K_UNDERLINES] = {"UNDERLINES", "underlines", "Don't use underline in this channel!", "", {0, 0, 0}, {0, 0, 0}},
    [K_CAPS]       = {"CAPS", "caps", "Turn caps lock off!", " [letters] [percent]", {10, 1, 300}, {70, 1, 100}},
    [K_FLOOD]      = {"FLOOD", "flood", "Stop flooding!", " [lines] [seconds]", {6, 2, 100}, {10, 1, 300}},
    [K_REPEAT]     = {"REPEAT", "repeat", "Stop repeating yourself!", " [times]", {3, 1, 50}, {0, 0, 0}},
    [K_AMSGS]      = {"AMSGS", "amsgs", "Don't send the same line to several channels!", "", {0, 0, 0}, {0, 0, 0}},
};

/* What one user@host did in one channel lately ("#chan user@host"), or across channels ("* user@host": AMSGS), or when an
 * account was last greeted ("greet #chan account"). By host rather than nick, so a new nick or a rejoin doesn't start from zero.
 * ponytail: all of it is dropped past SEEN_MAX entries (in bs_tick, never while an entry is in use); an LRU if a network gets there. */
#define SEEN_MAX 50000
typedef struct {
    char key[400];
    char chan[128];                  /* "* user@host": where the last line went */
    unsigned hash;                   /* of the last line */
    int repeats, lines;
    time_t flood_start, seen, quiet; /* quiet: a kick is on its way, count nothing until then */
    time_t kicked_at;
    unsigned char kicks[K_N];        /* towards the times-to-ban */
    UT_hash_handle hh;
} seen_t;
static seen_t *g_seen;

static void seen_clear(time_t before) { /* entries idle since then */
    seen_t *s, *tmp;
    HASH_ITER(hh, g_seen, s, tmp) if (s->seen < before) { HASH_DEL(g_seen, s); free(s); }
}
static seen_t *seen_get(const char *a, const char *b, time_t now) {
    char raw[400], key[400];
    snprintf(raw, sizeof raw, "%s %s", a, b);
    irc_casefold(key, sizeof key, raw);
    seen_t *s;
    HASH_FIND_STR(g_seen, key, s);
    if (!s) {
        if (!(s = calloc(1, sizeof *s))) return NULL;
        snprintf(s->key, sizeof s->key, "%s", key);
        HASH_ADD_STR(g_seen, key, s);
    }
    s->seen = now;
    return s;
}

static int word_byte(unsigned char c) { return isalnum(c) || c >= 128; }
/* Is `word` in `text` (both lowercase), where its type allows? */
static int badword_in(const char *text, const char *word, const char *type) {
    int start = !strcmp(type, "SINGLE") || !strcmp(type, "START"), end = !strcmp(type, "SINGLE") || !strcmp(type, "END");
    size_t n = strlen(word);
    if (!n) return 0;
    for (const char *p = strstr(text, word); p; p = strstr(p + 1, word))
        if ((!start || p == text || !word_byte((unsigned char)p[-1])) && (!end || !word_byte((unsigned char)p[n]))) return 1;
    return 0;
}

/* Which kicker `text` runs into (K_N = none). `kick`: the channel's "kick" settings. */
static int offence(cJSON *rec, cJSON *kick, const char *chan, const char *who, seen_t *st, const char *text, time_t now) {
    char body[600], plain[600], low[600];
    int ctcp = text[0] == '\001';
    if (ctcp && strncmp(text, "\001ACTION ", 8) == 0) { text += 8; ctcp = 0; }
    snprintf(body, sizeof body, "%s", ctcp ? "" : text);
    body[strcspn(body, "\001")] = '\0';
    irc_strip_formatting(plain, sizeof plain, body);
    irc_casefold(low, sizeof low, plain);
    unsigned h = 2166136261u;
    for (const char *p = low; *p; p++) h = (h ^ (unsigned char)*p) * 16777619u;
    int up = 0, letters = 0;
    for (const char *p = plain; *p; p++) if (isalpha((unsigned char)*p)) { letters++; up += isupper((unsigned char)*p) != 0; }
    int found = K_N;
    for (int k = 0; k < K_N; k++) { /* all of them, so the counters run whichever comes first */
        cJSON *c = cJSON_GetObjectItemCaseSensitive(kick, KICKERS[k].key);
        if (!c) continue;
        long a = j_num(c, "a", KICKERS[k].a.def), b = j_num(c, "b", KICKERS[k].b.def);
        int hit = 0;
        switch (k) {
        case K_BADWORDS: {
            cJSON *w;
            cJSON_ArrayForEach(w, cJSON_GetObjectItemCaseSensitive(settings(rec), "badwords")) if (badword_in(low, j_str(w, "w"), j_str(w, "t"))) { hit = 1; break; }
            break;
        }
        case K_BOLDS: hit = strchr(body, '\x02') != NULL; break;
        case K_COLORS: hit = strpbrk(body, "\x03\x04") != NULL; break;
        case K_ITALICS: hit = strchr(body, '\x1d') != NULL; break;
        case K_REVERSES: hit = strchr(body, '\x16') != NULL; break;
        case K_UNDERLINES: hit = strchr(body, '\x1f') != NULL; break;
        case K_CAPS: hit = up >= a && up * 100 >= letters * b; break;
        case K_FLOOD:
            if (now - st->flood_start >= b) { st->flood_start = now; st->lines = 0; }
            if (++st->lines >= a) { hit = 1; st->lines = 0; }
            break;
        case K_REPEAT:
            if (!low[0]) break;
            st->repeats = st->hash == h ? st->repeats + 1 : 0;
            st->hash = h;
            if (st->repeats >= a) { hit = 1; st->repeats = 0; }
            break;
        case K_AMSGS: {
            seen_t *all = low[0] ? seen_get("*", who, now) : NULL;
            if (!all) break;
            hit = all->hash == h && strcasecmp(all->chan, chan) != 0 && now - all->flood_start <= 3;
            all->hash = h;
            all->flood_start = now;
            snprintf(all->chan, sizeof all->chan, "%s", chan);
            break;
        }
        }
        if (hit && found == K_N) found = k;
    }
    return found;
}

static void check_kickers(cJSON *rec, const char *chan, const char *prefix, const char *nick, char level, const char *text) {
    cJSON *kick = cJSON_GetObjectItemCaseSensitive(settings(rec), "kick");
    if (!kick || !kick->child || level == 'q' || level == 'F') return; /* whoever sets the kickers up isn't their target */
    time_t now = time(NULL);
    const char *bang = strchr(prefix, '!'), *who = bang ? bang + 1 : prefix;
    seen_t *st = seen_get(chan, who, now);
    if (!st || st->quiet > now) return;
    int k = offence(rec, kick, chan, who, st, text, now);
    if (k == K_N) return;
    long ttb = j_num(cJSON_GetObjectItemCaseSensitive(kick, KICKERS[k].key), "ttb", 0);
    if (now - st->kicked_at > BS_FORGET) memset(st->kicks, 0, sizeof st->kicks);
    if (st->kicks[k] < 255) st->kicks[k]++;
    int ban = ttb > 0 && st->kicks[k] >= ttb;
    if (ban) st->kicks[k] = 0;
    st->kicked_at = now;
    st->quiet = now + 2;
    cs_bot_kick(chan, nick, ban, (flag(rec, "dontkickops") ? CS_SPARE_OPS : 0) | (flag(rec, "dontkickvoices") ? CS_SPARE_VOICES : 0), KICKERS[k].reason);
}

void bs_chan_msg(const char *chan, const char *prefix, const char *nick, const char *account, const char *text, int is_notice) {
    cJSON *rec = g_introduced ? cs_chan(chan) : NULL;
    if (!rec || !j_str(rec, "bot")[0]) return;
    char level = cs_level(rec, nick, account);
    check_kickers(rec, chan, prefix, nick, level, text);
    if (level && !is_notice && text[0] == '!' && isalpha((unsigned char)text[1]) && flag(rec, "fantasy")) cs_fantasy(chan, nick, account, text + 1);
}

void bs_joined(cJSON *rec, const char *chan, const char *nick, const char *account) {
    char prefix[400], m[400];
    if (!g_introduced || !flag(rec, "greet") || !bs_prefix(j_str(rec, "bot"), prefix, sizeof prefix)) return;
    const char *greet = j_str(accounts_record(ns_accounts(), account), "greet");
    if (!greet[0]) return;
    char who[80];
    time_t now = time(NULL);
    snprintf(who, sizeof who, "greet %s", account);
    seen_t *st = seen_get(chan, who, now);
    if (!st || now - st->kicked_at < 60) return; /* leaving and joining over and over isn't a way to make the bot talk */
    st->kicked_at = now;
    snprintf(m, sizeof m, "[%s] %s", nick, greet);
    line_as(prefix, "PRIVMSG", chan, m);
}

/* --- who may do what --------------------------------------------------------------------------------------------------- */

/* May `me` ASSIGN this bot? Its ALLOW list names accounts, !groups, and "*" for everyone. */
static int may_use(cJSON *b, const char *me, int staff) {
    if (staff) return 1;
    cJSON *a;
    cJSON_ArrayForEach(a, cJSON_GetObjectItemCaseSensitive(b, "allow")) {
        if (!cJSON_IsString(a)) continue;
        const char *w = a->valuestring;
        if (strcmp(w, "*") == 0 || (me[0] && (w[0] == '!' ? gs_role(w, me) > 0 : strcasecmp(w, me) == 0))) return 1;
    }
    return 0;
}

/* The channel's record if `me` has level `need` on it (or is staff), else NULL (and told). */
static cJSON *channel_for(const char *to, const char *me, int staff, const char *chan, char need) {
    cJSON *rec = chan[0] == '#' ? cs_chan(chan) : NULL;
    if (!rec) { sayf(to, "%s isn't a registered channel -- its owner registers it with /msg ChanServ REGISTER", chan); return NULL; }
    if (!staff && cs_level_rank(cs_level(rec, to, me)) < cs_level_rank(need)) {
        sayf(to, "You need %s access on %s for that (ChanServ ACCESS)", need == 'q' ? "owner (q)" : need == 'o' ? "op (o)" : "voice (v)", j_str(rec, "name"));
        return NULL;
    }
    cs_touch(rec);
    return rec;
}

static void allow_drop(const char *who) {
    for (cJSON *b = g_loaded ? g_bots.data->child : NULL; b; b = b->next) {
        cJSON *list = cJSON_GetObjectItemCaseSensitive(b, "allow"), *a = list ? list->child : NULL;
        while (a) {
            cJSON *next = a->next;
            if (cJSON_IsString(a) && strcasecmp(a->valuestring, who) == 0) { cJSON_Delete(cJSON_DetachItemViaPointer(list, a)); accounts_changed(&g_bots, b); }
            a = next;
        }
    }
}
void bs_account_dropped(const char *account) { allow_drop(account); }
void bs_account_renamed(const char *was, const char *now) {
    for (cJSON *b = g_loaded ? g_bots.data->child : NULL, *a; b; b = b->next)
        cJSON_ArrayForEach(a, cJSON_GetObjectItemCaseSensitive(b, "allow"))
            if (cJSON_IsString(a) && strcasecmp(a->valuestring, was) == 0) { cJSON_SetValuestring(a, now); accounts_changed(&g_bots, b); }
}
void bs_group_dropped(const char *group) { allow_drop(group); }

/* --- staff: BOT -------------------------------------------------------------------------------------------------------- */

/* Why `nick` can't be a bot's, or NULL if it can. */
static const char *bad_nick(const char *nick) {
    size_t n = strlen(nick);
    if (!irc_valid_nick(nick, 30)) return "it isn't a valid nickname";
    if (n >= 4 && strcasecmp(nick + n - 4, "Serv") == 0) return "names that end in Serv are for the services themselves";
    if (bs_is_bot(nick)) return "there is a bot with that nick already";
    if (accounts_owner_of_nick(ns_accounts(), nick)) return "it is a registered nick";
    if (ns_online(nick)) return "someone is using it right now";
    return NULL;
}
static const char *bad_field(const char *what, const char *v) {
    if (!strcmp(what, "USER")) return irc_valid_user(v, 10) ? NULL : "an ident is at most 10 letters, digits, . _ or -";
    if (!strcmp(what, "HOST")) return strlen(v) > 63 ? "it is longer than 63 characters" : irc_valid_vhost(v) ? NULL : "a host has letters, digits, . - : and / only";
    return !v[0] ? "it is empty" : strlen(v) > 100 ? "it is longer than 100 characters" : NULL;
}

static void bot_add(const char *to, const char *me, const char *nick, const char *user, const char *host, const char *realname) {
    if (!host) { say(to, "Syntax: BOT ADD <nick> <ident> <host> [real name] -- e.g. BOT ADD CoolBot cool bots/CoolBot A cool bot"); return; }
    if (!realname[0]) realname = "Channel bot";
    const char *why = bad_nick(nick);
    if (why) { sayf(to, "%s can't be a bot: %s", nick, why); return; }
    if ((why = bad_field("USER", user))) { sayf(to, "%s can't be its ident: %s", user, why); return; }
    if ((why = bad_field("HOST", host))) { sayf(to, "%s can't be its host: %s", host, why); return; }
    if ((why = bad_field("REALNAME", realname))) { sayf(to, "That can't be its real name: %s", why); return; }
    if (accounts_count(&g_bots) >= BS_MAX_BOTS) { sayf(to, "There are %d bots already, the most this network can have", BS_MAX_BOTS); return; }
    cJSON *b = accounts_create(&g_bots, nick);
    cJSON_AddStringToObject(b, "user", user);
    cJSON_AddStringToObject(b, "host", host);
    cJSON_AddStringToObject(b, "realname", realname);
    cJSON_AddStringToObject(b, "by", me);
    accounts_changed(&g_bots, b);
    introduce(b);
    sayf(to, "Bot %s!%s@%s created. Only staff can use it until you ALLOW someone: BOT ALLOW %s <account|!group|everyone>", nick, user, host, nick);
    log_info("botserv", "%s created bot %s!%s@%s (%s)", me, nick, user, host, realname);
}

static void bot_change(const char *to, const char *me, cJSON *b, const char *what, const char *val) {
    if (!what || !val[0] || !is_one_of(what, "NICK USER HOST REALNAME") || (strcasecmp(what, "REALNAME") && strchr(val, ' '))) {
        say(to, "Syntax: BOT CHANGE <bot> NICK|USER|HOST|REALNAME <new value>");
        return;
    }
    char old[64], v[128];
    snprintf(old, sizeof old, "%s", j_str(b, "name"));
    if (strlen(val) >= sizeof v) { say(to, "That is too long"); return; }
    snprintf(v, sizeof v, "%s", val);
    if (!strcasecmp(what, "NICK")) {
        const char *why = strcasecmp(v, old) == 0 ? "it is only spelled differently -- change it to another nick first" : bad_nick(v);
        if (why) { sayf(to, "%s can't be a bot: %s", v, why); return; }
        cJSON *n = accounts_create(&g_bots, v); /* the new bot walks in first, then the old one leaves */
        static const char *const KEEP[] = {"user", "host", "realname", "by", "allow"};
        for (size_t i = 0; i < sizeof KEEP / sizeof *KEEP; i++) {
            cJSON *f = cJSON_GetObjectItemCaseSensitive(b, KEEP[i]);
            if (f) cJSON_AddItemToObject(n, KEEP[i], cJSON_Duplicate(f, 1));
        }
        accounts_changed(&g_bots, n);
        introduce(n);
        cs_bot_replace(old, v);
        bot_quit(b, "Renamed");
        int i = down_slot(old);
        if (i >= 0) g_down[i] = g_down[--g_ndown];
        accounts_drop(&g_bots, old);
    } else {
        const char *key = !strcasecmp(what, "USER") ? "user" : !strcasecmp(what, "HOST") ? "host" : "realname";
        const char *why = bad_field(!strcmp(key, "user") ? "USER" : !strcmp(key, "host") ? "HOST" : "REALNAME", v);
        if (why) { sayf(to, "%s can't be its %s: %s", v, key, why); return; }
        int was_down = down_slot(old) >= 0;
        if (!was_down) { bot_down(b, 0); bot_quit(b, "Changing"); } /* ChanServ holds its channels meanwhile */
        j_set(b, key, cJSON_CreateString(v));
        accounts_changed(&g_bots, b);
        if (!was_down) bot_up(b);
    }
    sayf(to, "%s: %s is now %s", old, what, v);
    log_info("botserv", "%s changed %s of bot %s to %s", me, what, old, v);
}

static void bot_del(const char *to, const char *me, cJSON *b) {
    char name[64];
    snprintf(name, sizeof name, "%s", j_str(b, "name"));
    int n = cs_bot_chans(name, NULL, 0);
    cs_bot_replace(name, "");
    bot_quit(b, "Bot removed");
    int i = down_slot(name);
    if (i >= 0) g_down[i] = g_down[--g_ndown];
    accounts_drop(&g_bots, name);
    sayf(to, "Bot %s is gone, and out of the %d channel%s it was in", name, n, n == 1 ? "" : "s");
    log_info("botserv", "%s removed bot %s (%d channels)", me, name, n);
}

static void tell_allowed(const char *nick, void *ctx) {
    sayf(nick, "You may now use the bot %s in your channels: /msg %s ASSIGN #channel %s", (const char *)ctx, B.nick, (const char *)ctx);
}

static void bot_allow(const char *to, const char *me, cJSON *b, const char *who, int on) {
    char name[64], want[64] = "", chans[300];
    snprintf(name, sizeof name, "%s", j_str(b, "name"));
    if (!who) { sayf(to, "Syntax: BOT %s <bot> <account|!group|everyone>", on ? "ALLOW" : "DENY"); return; }
    cJSON *list = cJSON_GetObjectItemCaseSensitive(b, "allow"), *a;
    if (!strcasecmp(who, "everyone") || !strcmp(who, "*")) snprintf(want, sizeof want, "*");
    else if (who[0] == '!') { const char *g = gs_enabled() ? gs_display_name(who) : NULL; if (g) snprintf(want, sizeof want, "%s", g); }
    else { const char *acc = accounts_owner_of_nick(ns_accounts(), who); if (acc) snprintf(want, sizeof want, "%s", acc); }
    const char *shown = !strcmp(want, "*") ? "everyone" : want;
    if (!want[0]) { sayf(to, who[0] == '!' ? "%s is not a registered group" : "%s is not a registered nick", who); return; }
    int have = 0;
    cJSON_ArrayForEach(a, list) if (cJSON_IsString(a) && strcasecmp(a->valuestring, want) == 0) { have = 1; break; }
    if (on) {
        if (have) { sayf(to, "%s may use %s already", shown, name); return; }
        if (!cJSON_IsArray(list)) { j_set(b, "allow", cJSON_CreateArray()); list = cJSON_GetObjectItemCaseSensitive(b, "allow"); }
        if (cJSON_GetArraySize(list) >= BS_MAX_ALLOW) { sayf(to, "%s has %d entries already -- put them in a group (GroupServ) and ALLOW that", name, BS_MAX_ALLOW); return; }
        cJSON_AddItemToArray(list, cJSON_CreateString(want));
        accounts_changed(&g_bots, b);
        sayf(to, "%s may now ASSIGN %s to %s channels", shown, name, want[0] == '*' || want[0] == '!' ? "their" : "its");
        if (want[0] != '*' && want[0] != '!') ns_each_login(want, tell_allowed, name);
    } else {
        if (!have) { sayf(to, "%s isn't on the list of %s -- INFO %s shows it", shown, name, name); return; }
        cJSON_Delete(cJSON_DetachItemViaPointer(list, a));
        accounts_changed(&g_bots, b);
        int n = cs_bot_chans(name, chans, sizeof chans);
        sayf(to, "%s can't ASSIGN %s any more", shown, name);
        if (n) sayf(to, "It stays where it is (UNASSIGN #channel takes it out): %s", chans);
    }
    log_info("botserv", "%s %s %s for bot %s", me, on ? "allowed" : "denied", shown, name);
}

static void cmd_bot(const char *to, const char *me, const char *sub, const char *nick, const char *w3, const char *w4, const char *text) {
    if (!sub || !nick || !is_one_of(sub, "ADD CHANGE DEL ALLOW DENY")) {
        say(to, "Syntax: BOT ADD|CHANGE|DEL|ALLOW|DENY <bot> ... -- HELP BOT explains each, BOTLIST shows the bots");
        return;
    }
    if (!strcasecmp(sub, "ADD")) { bot_add(to, me, nick, w3, w4, svc_skip_words(text, 5)); return; }
    cJSON *b = bot_rec(nick);
    if (!b) { sayf(to, "There is no bot called %s -- BOTLIST shows them", nick); return; }
    if (!strcasecmp(sub, "CHANGE")) bot_change(to, me, b, w3, svc_skip_words(text, 4));
    else if (!strcasecmp(sub, "DEL")) bot_del(to, me, b);
    else bot_allow(to, me, b, w3, !strcasecmp(sub, "ALLOW"));
}

/* --- everyone ------------------------------------------------------------------------------------------------------------ */

static void cmd_botlist(const char *to, const char *me, int staff) {
    int n = 0;
    for (cJSON *b = g_bots.data->child; b; b = b->next) {
        if (!may_use(b, me, staff)) continue;
        cJSON *list = cJSON_GetObjectItemCaseSensitive(b, "allow");
        char used[100] = "";
        if (staff) snprintf(used, sizeof used, " (%d channels%s)", cs_bot_chans(j_str(b, "name"), NULL, 0), list && list->child ? "" : ", staff only");
        sayf(to, "  \002%s\002 %s@%s -- %s%s", j_str(b, "name"), j_str(b, "user"), j_str(b, "host"), j_str(b, "realname"), used);
        n++;
    }
    if (n) sayf(to, "/msg %s ASSIGN #channel <bot> puts one in your channel", B.nick);
    else sayf(to, staff ? "There are no bots yet -- BOT ADD makes one" : me[0] ? "There is no bot you can use -- ask network staff for one" : "There is no bot for everyone -- log in to see the ones you may use");
}

static void info_bot(const char *to, const char *me, int staff, cJSON *b) {
    char buf[400] = "";
    const char *name = j_str(b, "name");
    long at = j_num(b, "created_at", 0);
    time_t t = (time_t)at;
    char when[40] = "?";
    struct tm tm;
    if (at && gmtime_r(&t, &tm)) strftime(when, sizeof when, "%Y-%m-%d", &tm);
    sayf(to, "Bot %s!%s@%s -- %s", name, j_str(b, "user"), j_str(b, "host"), j_str(b, "realname"));
    if (down_slot(name) >= 0) say(to, "  It is off the network right now: someone has its nick. It comes back by itself.");
    sayf(to, "  Created %s; you %s use it", when, may_use(b, me, staff) ? "may" : "may not");
    if (!staff) return;
    cJSON *a;
    cJSON_ArrayForEach(a, cJSON_GetObjectItemCaseSensitive(b, "allow")) if (cJSON_IsString(a)) {
        size_t l = strlen(buf);
        snprintf(buf + l, sizeof buf - l, "%s%s", l ? " " : "", strcmp(a->valuestring, "*") ? a->valuestring : "everyone");
    }
    sayf(to, "  Made by %s, allowed to: %s", j_str(b, "by"), buf[0] ? buf : "staff only");
    int n = cs_bot_chans(name, buf, sizeof buf);
    sayf(to, "  In %d channel%s%s%s", n, n == 1 ? "" : "s", n ? ": " : "", buf);
}

static void kicker_text(cJSON *c, int k, char *out, size_t outsz) {
    char n[60] = "";
    if (KICKERS[k].b.def) snprintf(n, sizeof n, " %ld %ld", j_num(c, "a", KICKERS[k].a.def), j_num(c, "b", KICKERS[k].b.def));
    else if (KICKERS[k].a.def) snprintf(n, sizeof n, " %ld", j_num(c, "a", KICKERS[k].a.def));
    long ttb = j_num(c, "ttb", 0);
    if (ttb) snprintf(out, outsz, "%s%s (ban at kick %ld)", KICKERS[k].name, n, ttb);
    else snprintf(out, outsz, "%s%s", KICKERS[k].name, n);
}

static void info_chan(const char *to, cJSON *rec) {
    const char *chan = j_str(rec, "name"), *bot = j_str(rec, "bot");
    char buf[500] = "";
    if (bot[0]) sayf(to, "The bot of %s is %s%s", chan, bot, down_slot(bot) >= 0 ? " (off the network right now: someone has its nick -- ChanServ stands in)" : "");
    else sayf(to, "%s has no bot -- ASSIGN %s <bot> gives it one (BOTLIST shows yours)", chan, chan);
    for (size_t i = 0; i < N_FLAGS; i++) {
        size_t l = strlen(buf);
        snprintf(buf + l, sizeof buf - l, "%s%s %s", l ? ", " : "", FLAGS[i].name, flag(rec, FLAGS[i].key) ? "ON" : "OFF");
    }
    sayf(to, "  Options: %s", buf);
    long exp = j_num(settings(rec), "banexpire", 0);
    if (exp) sayf(to, "  Its bans are lifted after %ld minute%s", (exp + 59) / 60, exp > 60 ? "s" : "");
    buf[0] = '\0';
    cJSON *kick = cJSON_GetObjectItemCaseSensitive(settings(rec), "kick");
    for (int k = 0; k < K_N; k++) {
        cJSON *c = cJSON_GetObjectItemCaseSensitive(kick, KICKERS[k].key);
        if (!c) continue;
        char one[80];
        kicker_text(c, k, one, sizeof one);
        size_t l = strlen(buf);
        snprintf(buf + l, sizeof buf - l, "%s%s", l ? ", " : "", one);
    }
    sayf(to, "  Kicks for: %s", buf[0] ? buf : "nothing");
    int words = cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(settings(rec), "badwords"));
    if (words) sayf(to, "  Bad words: %d (BADWORDS %s LIST)", words, chan);
}

static void cmd_assign(const char *to, const char *me, int staff, const char *chan, const char *nick) {
    if (!chan || !nick) { say(to, "Syntax: ASSIGN #channel <bot> -- BOTLIST shows the bots you may use"); return; }
    cJSON *rec = channel_for(to, me, staff, chan, 'q'), *b = bot_rec(nick);
    if (!rec) return;
    if (!b || !may_use(b, me, staff)) { sayf(to, "There is no bot called %s that you may use -- BOTLIST shows yours", nick); return; }
    if (flag(rec, "nobot") && !staff) { sayf(to, "Network staff decided that %s has no bot", chan); return; }
    const char *name = j_str(b, "name");
    if (strcasecmp(j_str(rec, "bot"), name) == 0) { sayf(to, "%s is the bot of %s already", name, chan); return; }
    cs_bot_assign(rec, name);
    sayf(to, "%s is now the bot of %s. People on the access list can type !help there; SET, KICK and BADWORDS set it up (INFO %s shows it all)", name, chan, chan);
    log_info("botserv", "%s assigned %s to %s", me, name, chan);
}

void bs_registered(cJSON *rec, const char *founder) {
    if (!g_introduced || !B.default_bot[0] || j_str(rec, "bot")[0]) return;
    cJSON *b = bot_rec(B.default_bot);
    if (!b) { log_warn("botserv", "[botserv] default_bot %s doesn't exist (BOT ADD makes it): %s has no bot", B.default_bot, j_str(rec, "name")); return; }
    cs_bot_assign(rec, j_str(b, "name"));
    sayf(founder, "%s looks after %s for you: type !help there. /msg %s HELP says what a bot does, UNASSIGN %s takes it out",
         j_str(b, "name"), j_str(rec, "name"), B.nick, j_str(rec, "name"));
}

static void cmd_unassign(const char *to, const char *me, int staff, const char *chan) {
    if (!chan) { say(to, "Syntax: UNASSIGN #channel"); return; }
    cJSON *rec = channel_for(to, me, staff, chan, 'q');
    if (!rec) return;
    char bot[64];
    snprintf(bot, sizeof bot, "%s", j_str(rec, "bot"));
    if (!bot[0]) { sayf(to, "%s has no bot", chan); return; }
    cs_bot_assign(rec, "");
    sayf(to, "%s left %s. The settings are kept for the next one", bot, chan);
    log_info("botserv", "%s unassigned %s from %s", me, bot, chan);
}

static void cmd_say(const char *to, const char *me, const char *chan, const char *text, int act) {
    if (!chan || !text[0]) { sayf(to, "Syntax: %s #channel <text>", act ? "ACT" : "SAY"); return; }
    if (strchr(text, '\001')) { say(to, "A bot can't send CTCP requests"); return; }
    cJSON *rec = channel_for(to, me, 0, chan, 'o'); /* staff included: these are the channel's words */
    if (!rec) return;
    char prefix[400], m[500];
    if (!j_str(rec, "bot")[0]) { sayf(to, "%s has no bot -- ASSIGN one first", chan); return; }
    if (!bs_prefix(j_str(rec, "bot"), prefix, sizeof prefix)) { sayf(to, "%s is off the network right now (someone has its nick) -- try again in a minute", j_str(rec, "bot")); return; }
    snprintf(m, sizeof m, act ? "\001ACTION %s\001" : "%s", text);
    line_as(prefix, "PRIVMSG", j_str(rec, "name"), m);
    log_info("botserv", "%s (%s) %s %s: %s", to, me, act ? "ACT" : "SAY", chan, text); /* the channel only sees the bot: the log says who */
}

static void cmd_set(const char *to, const char *me, int staff, const char *chan, const char *opt, const char *val) {
    static const char *USAGE = "Syntax: SET #channel FANTASY|GREET|DONTKICKOPS|DONTKICKVOICES ON|OFF, or SET #channel BANEXPIRE <time|OFF>";
    if (!chan || !opt || !val) { say(to, USAGE); return; }
    size_t f = 0;
    while (f < N_FLAGS && strcasecmp(FLAGS[f].name, opt) != 0) f++;
    int expire = !strcasecmp(opt, "BANEXPIRE"), on = !strcasecmp(val, "ON"), off = !strcasecmp(val, "OFF");
    if ((f == N_FLAGS && !expire) || (!expire && !on && !off)) { say(to, USAGE); return; }
    if (!expire && !strcmp(FLAGS[f].key, "nobot") && !staff) { say(to, "Permission denied -- NOBOT is for staff ([nickserv] admins, or [[opers]] with host)"); return; }
    cJSON *rec = channel_for(to, me, staff, chan, 'q');
    if (!rec) return;
    if (expire) {
        if (*val == '+') val++; /* how every other command writes a time */
        long s = off ? 0 : irc_parse_duration(val);
        if (s < 0 || s > 365 * 86400L || (s && s < 60)) { say(to, "BANEXPIRE is a time from 1m to 365d, like 30m, 12h or 7d, or OFF"); return; }
        j_set(child_obj(rec, "bs"), "banexpire", s ? cJSON_CreateNumber((double)s) : NULL);
        if (s) sayf(to, "Bans the bot sets on %s are lifted after %s", chan, val); else sayf(to, "Bans the bot sets on %s stay until someone lifts them", chan);
    } else {
        j_set(child_obj(rec, "bs"), FLAGS[f].key, cJSON_CreateBool(on));
        if (!strcmp(FLAGS[f].key, "nobot") && on && j_str(rec, "bot")[0]) cs_bot_assign(rec, "");
        sayf(to, "%s for %s is %s: a bot %s", FLAGS[f].name, chan, on ? "ON" : "OFF", on ? FLAGS[f].on : FLAGS[f].off);
    }
    cs_changed();
    log_info("botserv", "%s set %s %s on %s", me, opt, val, chan);
}

/* "3" within [min, max] into *out; an absent word leaves the default. 0 = not a number in that range. */
static int number(const char *w, int min, int max, long *out) {
    if (!w) return 1;
    char *end;
    long v = strtol(w, &end, 10);
    if (*end || v < min || v > max) return 0;
    *out = v;
    return 1;
}

/* KICK #channel <what> ON [times-to-ban] [a] [b] | OFF */
static void cmd_kick(const char *to, const char *me, int staff, const char *chan, const char *text) {
    char buf[200];
    snprintf(buf, sizeof buf, "%s", svc_skip_words(text, 2));
    char *save = NULL, *what = strtok_r(buf, " ", &save), *v = what ? strtok_r(NULL, " ", &save) : NULL;
    int k = 0, on = v && !strcasecmp(v, "ON");
    while (what && k < K_N && strcasecmp(KICKERS[k].name, what) != 0) k++;
    if (!chan || !v || k == K_N || (!on && strcasecmp(v, "OFF"))) {
        say(to, "Syntax: KICK #channel BADWORDS|BOLDS|CAPS|COLORS|FLOOD|ITALICS|REPEAT|REVERSES|UNDERLINES|AMSGS ON [kicks before a ban]|OFF -- "
                "what the bot kicks for (HELP KICK). To kick a person: !kick <nick> in the channel, or /msg ChanServ KICK");
        return;
    }
    cJSON *rec = channel_for(to, me, staff, chan, 'q');
    if (!rec) return;
    cJSON *kick = child_obj(child_obj(rec, "bs"), "kick");
    if (on) {
        long ttb = 0, a = KICKERS[k].a.def, b = KICKERS[k].b.def;
        const char *w1 = strtok_r(NULL, " ", &save), *w2 = w1 ? strtok_r(NULL, " ", &save) : NULL, *w3 = w2 ? strtok_r(NULL, " ", &save) : NULL;
        if (!number(w1, 0, 100, &ttb) || !number(w2, KICKERS[k].a.min, KICKERS[k].a.max, &a) || !number(w3, KICKERS[k].b.min, KICKERS[k].b.max, &b) ||
            (w2 && !KICKERS[k].a.def) || (w3 && !KICKERS[k].b.def)) {
            sayf(to, "Syntax: KICK #channel %s ON [kicks before a ban, 0-100]%s", KICKERS[k].name, KICKERS[k].params);
            return;
        }
        cJSON *c = cJSON_CreateObject();
        cJSON_AddNumberToObject(c, "ttb", (double)ttb);
        if (KICKERS[k].a.def) cJSON_AddNumberToObject(c, "a", (double)a);
        if (KICKERS[k].b.def) cJSON_AddNumberToObject(c, "b", (double)b);
        j_set(kick, KICKERS[k].key, c);
        char one[80];
        kicker_text(c, k, one, sizeof one);
        sayf(to, "The bot of %s now kicks for %s%s", chan, one, ttb ? "" : ", and never bans for it");
        if (k == K_BADWORDS && !cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(settings(rec), "badwords")))
            sayf(to, "There are no bad words yet: BADWORDS %s ADD <word>", chan);
        if (!j_str(rec, "bot")[0]) sayf(to, "%s has no bot yet -- ASSIGN one", chan);
    } else {
        j_set(kick, KICKERS[k].key, NULL);
        sayf(to, "The bot of %s no longer kicks for %s", chan, KICKERS[k].name);
    }
    cs_changed();
    log_info("botserv", "%s set kicker %s %s on %s", me, KICKERS[k].name, on ? "on" : "off", chan);
}

/* BADWORDS #channel ADD <word> [SINGLE|START|END|ANY] | DEL <word|number> | LIST | CLEAR */
static void cmd_badwords(const char *to, const char *me, int staff, const char *chan, const char *sub, const char *text) {
    if (!chan || !sub || !is_one_of(sub, "ADD DEL LIST CLEAR")) { say(to, "Syntax: BADWORDS #channel ADD <word> [SINGLE|START|END|ANY], DEL <word|number>, LIST or CLEAR"); return; }
    int list_only = !strcasecmp(sub, "LIST");
    cJSON *rec = channel_for(to, me, staff, chan, list_only ? 'v' : 'q');
    if (!rec) return;
    cJSON *words = cJSON_GetObjectItemCaseSensitive(settings(rec), "badwords"), *w;
    if (list_only) {
        int n = 0;
        cJSON_ArrayForEach(w, words) sayf(to, "  %d. %s (%s)", ++n, j_str(w, "w"), j_str(w, "t"));
        if (n) sayf(to, "SINGLE: only as a word of its own; START, END: at the start or end of a word; ANY: anywhere"); else sayf(to, "%s has no bad words", chan);
        return;
    }
    if (!strcasecmp(sub, "CLEAR")) {
        j_set(child_obj(rec, "bs"), "badwords", NULL);
        cs_changed();
        sayf(to, "The bad words of %s are gone", chan);
        return;
    }
    char raw[400], word[400];
    snprintf(raw, sizeof raw, "%s", svc_skip_words(text, 3));
    for (size_t l = strlen(raw); l && raw[l - 1] == ' '; l--) raw[l - 1] = '\0';
    const char *type = "ANY";
    char *sp = strrchr(raw, ' ');
    static const char *const TYPES[] = {"SINGLE", "START", "END", "ANY"};
    for (size_t i = 0; sp && !strcasecmp(sub, "ADD") && i < 4; i++) if (!strcasecmp(sp + 1, TYPES[i])) { type = TYPES[i]; *sp = '\0'; break; }
    irc_strip_formatting(word, sizeof word, raw); /* as the text it is looked for in: plain and lowercase */
    irc_casefold(raw, sizeof raw, word);
    if (!raw[0] || strlen(raw) > BS_WORD_MAX) { sayf(to, "Syntax: BADWORDS #channel %s -- at most %d characters", !strcasecmp(sub, "ADD") ? "ADD <word> [SINGLE|START|END|ANY]" : "DEL <word|number>", BS_WORD_MAX); return; }
    cJSON *have = NULL;
    char *end;
    long want = strtol(raw, &end, 10);
    int n = 0;
    cJSON_ArrayForEach(w, words) { n++; if (strcmp(j_str(w, "w"), raw) == 0) have = w; }
    if (!strcasecmp(sub, "DEL")) {
        if (!have && !*end && want >= 1 && want <= n) have = cJSON_GetArrayItem(words, (int)want - 1);
        if (!have) { sayf(to, "That isn't on the list -- BADWORDS %s LIST numbers them", chan); return; }
        sayf(to, "%s is no longer a bad word on %s", j_str(have, "w"), chan);
        cJSON_Delete(cJSON_DetachItemViaPointer(words, have));
        cs_changed();
        return;
    }
    if (n >= BS_MAX_BADWORDS && !have) { sayf(to, "%s has %d bad words already, the most it can have", chan, BS_MAX_BADWORDS); return; }
    if (have) j_set(have, "t", cJSON_CreateString(type));
    else {
        if (!cJSON_IsArray(words)) { j_set(child_obj(rec, "bs"), "badwords", cJSON_CreateArray()); words = cJSON_GetObjectItemCaseSensitive(settings(rec), "badwords"); }
        w = cJSON_CreateObject();
        cJSON_AddStringToObject(w, "w", raw);
        cJSON_AddStringToObject(w, "t", type);
        cJSON_AddItemToArray(words, w);
    }
    cs_changed();
    sayf(to, "%s is a bad word on %s (%s)%s", raw, chan, type,
         cJSON_GetObjectItemCaseSensitive(cJSON_GetObjectItemCaseSensitive(settings(rec), "kick"), "badwords") ? "" : " -- KICK #channel BADWORDS ON makes the bot kick for them");
}

/* --- HELP ----------------------------------------------------------------------------------------------------------- */

static const svc_help_t BS_HELP[] = {
    {"BOTLIST", "bots you may put in your channel",
     "Syntax: BOTLIST\n"
     "The bots you may use: those for everyone, and those staff allowed your account or one of your groups.\n"
     "Ask network staff if you would like one of your own.\n"
     "Example: /msg BotServ BOTLIST", 0},
    {"ASSIGN", "put a bot in your channel",
     "Syntax: ASSIGN #channel <bot>\n"
     "The bot joins and stays, also when everyone leaves or the network restarts. It takes ChanServ's place there:\n"
     "ops, kicks, topics and the ChanServ ENTRYMSG come from the bot, and people on the access list can type\n"
     "commands in the channel (HELP FANTASY). The channel must be registered with ChanServ; needs level q (or\n"
     "being the founder). Another bot in the channel makes room.\n"
     "Example: /msg BotServ ASSIGN #mychan CoolBot", 0},
    {"UNASSIGN", "take the bot out",
     "Syntax: UNASSIGN #channel\n"
     "The bot leaves; ChanServ comes back if you had it in the channel (ChanServ JOIN). Settings, kickers and bad\n"
     "words are kept for the next bot. Needs level q.\n"
     "Example: /msg BotServ UNASSIGN #mychan", 0},
    {"FANTASY|COMMANDS", "commands you type in the channel: !op bob",
     "In a channel with a bot, people on its ChanServ access list (level v and up) can type commands there:\n"
     "  !op !deop !voice !devoice !halfop !dehalfop !admin !deadmin !owner !deowner   [nick]\n"
     "  !kick <nick> [reason]        !ban <nick|mask> [+time] [reason]    !unban [nick]\n"
     "  !mute <nick|mask> [+time] [reason]    !unmute [nick]\n"
     "  !topic <text>   !topicappend <text>   !topicprepend <text>   !topicswap <old>:<new>\n"
     "  !invite <nick>   !mode [modes]   !sync   !akick add|del|list ...   !access add|del|list ...\n"
     "  !status [nick]   !seen <nick>   !info   !help\n"
     "They do what the ChanServ command of that name does and need the same level (/msg ChanServ HELP LEVELS);\n"
     "without a nick they are about you. Everyone else is ignored. SET #channel FANTASY OFF turns them off.\n"
     "Examples: !op bob\n"
     "          !kick troll that's enough", 0},
    {"SAY", "make the bot say something",
     "Syntax: SAY #channel <text>\n"
     "The bot says it in the channel. Needs level o. The channel doesn't see who told it to; the services log does.\n"
     "Example: /msg BotServ SAY #mychan The quiz starts in five minutes", 0},
    {"ACT", "make the bot do a /me",
     "Syntax: ACT #channel <text>\n"
     "As SAY, but as an action.\n"
     "Example: /msg BotServ ACT #mychan hands out cookies", 0},
    {"INFO", "a bot, or a channel's bot and settings",
     "Syntax: INFO <bot>\n"
     "        INFO #channel\n"
     "Who a bot is and whether you may use it; or the bot, options and kickers of a channel you are on the access\n"
     "list of (level v and up).\n"
     "Examples: /msg BotServ INFO CoolBot\n"
     "          /msg BotServ INFO #mychan", 0},
    {"SET|SET FANTASY|SET GREET|SET DONTKICKOPS|SET DONTKICKVOICES|SET BANEXPIRE", "fantasy commands, greets, who is never kicked",
     "Syntax: SET #channel <option> ON|OFF\n"
     "        SET #channel BANEXPIRE <time|OFF>\n"
     "  FANTASY         commands typed in the channel, !op bob (on unless you turn it off)\n"
     "  GREET           show people's greet when they join: those on the access list who set one with NickServ\n"
     "                  SET GREET (off unless you turn it on)\n"
     "  DONTKICKOPS     the kickers leave halfops and above alone (on unless you turn it off)\n"
     "  DONTKICKVOICES  the kickers leave voiced users alone (off unless you turn it on)\n"
     "  BANEXPIRE       how long the bans of the bot last (its kickers, !ban): 30m, 12h, 7d; OFF = until lifted\n"
     "Needs level q.\n"
     "Examples: /msg BotServ SET #mychan GREET ON\n"
     "          /msg BotServ SET #mychan BANEXPIRE 1d", 0},
    {"KICK|KICK BADWORDS|KICK BOLDS|KICK CAPS|KICK COLORS|KICK FLOOD|KICK ITALICS|KICK REPEAT|KICK REVERSES|KICK UNDERLINES|KICK AMSGS|KICKERS",
     "what the bot kicks for: caps, floods, bad words ...",
     "Syntax: KICK #channel <what> ON [kicks before a ban] [numbers]\n"
     "        KICK #channel <what> OFF\n"
     "  BADWORDS   a word on the channel's list (HELP BADWORDS)\n"
     "  CAPS       [letters] [percent]: at least 10 capitals that are 70% of the letters, unless you say otherwise\n"
     "  FLOOD      [lines] [seconds]: 6 lines in 10 seconds\n"
     "  REPEAT     [times]: the same line repeated 3 times\n"
     "  AMSGS      the same line in several channels at once (those that have AMSGS on)\n"
     "  BOLDS COLORS ITALICS REVERSES UNDERLINES   that formatting\n"
     "With a number after ON, that many kicks for the same thing within half an hour end in a ban (0 = never). The\n"
     "founder and owners (q) are never kicked; see SET for ops and voices. Needs level q.\n"
     "Note: to kick a person, type !kick <nick> in the channel or use ChanServ KICK.\n"
     "Examples: /msg BotServ KICK #mychan CAPS ON 3\n"
     "          /msg BotServ KICK #mychan FLOOD ON 2 8 5\n"
     "          /msg BotServ KICK #mychan CAPS OFF", 0},
    {"BADWORDS|BADWORDS ADD|BADWORDS DEL|BADWORDS LIST|BADWORDS CLEAR", "words the bot kicks for",
     "Syntax: BADWORDS #channel ADD <word> [SINGLE|START|END|ANY]\n"
     "        BADWORDS #channel DEL <word|number>\n"
     "        BADWORDS #channel LIST\n"
     "        BADWORDS #channel CLEAR\n"
     "SINGLE matches it only as a word of its own, START and END at the start or end of a word, ANY anywhere (what\n"
     "you get without one). Capitals and colors make no difference; at most 100. KICK #channel BADWORDS ON turns\n"
     "the kicker on. LIST needs level v, the rest level q.\n"
     "Examples: /msg BotServ BADWORDS #mychan ADD darn SINGLE\n"
     "          /msg BotServ BADWORDS #mychan DEL 2", 0},
    {"HELP", "this list, or HELP <command>",
     "Syntax: HELP [command]\n"
     "Example: /msg BotServ HELP ASSIGN", 0},
    {"BOT ADD", "(staff) make a bot",
     "Syntax: BOT ADD <nick> <ident> <host> [real name]\n"
     "Makes a bot and puts it on the network. The nick can't be a registered one, in use, or end in Serv; the host\n"
     "can be any, bots/CoolBot for example. Only staff can use it until you ALLOW someone.\n"
     "Example: /msg BotServ BOT ADD CoolBot cool bots/CoolBot A cool bot", 1},
    {"BOT ALLOW", "(staff) who may put it in their channels",
     "Syntax: BOT ALLOW <bot> <account|!group|everyone>\n"
     "Lets that registered user, that GroupServ group, or everyone ASSIGN the bot to channels they own.\n"
     "Examples: /msg BotServ BOT ALLOW CoolBot alice\n"
     "          /msg BotServ BOT ALLOW HelpBot everyone", 1},
    {"BOT DENY", "(staff) undo a BOT ALLOW",
     "Syntax: BOT DENY <bot> <account|!group|everyone>\n"
     "They can't ASSIGN it any more. It stays in the channels it is in; UNASSIGN #channel takes it out.\n"
     "Example: /msg BotServ BOT DENY CoolBot alice", 1},
    {"BOT CHANGE", "(staff) change its nick, ident, host or real name",
     "Syntax: BOT CHANGE <bot> NICK|USER|HOST|REALNAME <new value>\n"
     "It keeps its channels and who may use it.\n"
     "Examples: /msg BotServ BOT CHANGE CoolBot NICK CoolerBot\n"
     "          /msg BotServ BOT CHANGE CoolBot HOST bots/cool", 1},
    {"BOT DEL", "(staff) remove a bot",
     "Syntax: BOT DEL <bot>\n"
     "It leaves its channels (INFO <bot> lists them) and the network.\n"
     "Example: /msg BotServ BOT DEL CoolBot", 1},
    {"SET NOBOT", "(staff) no bot for a channel",
     "Syntax: SET #channel NOBOT ON|OFF\n"
     "ON takes the channel's bot out, and its owner can't ASSIGN one; staff still can.\n"
     "Example: /msg BotServ SET #mychan NOBOT ON", 1},
};

/* --- dispatch ------------------------------------------------------------------------------------------------------- */

int bs_privmsg(const char *target, const char *from_nick, const char *text) {
    if (!g_introduced) return 0;
    char prefix[400];
    int own = strcasecmp(target, B.nick) == 0;
    if (own) irc_prefix_for(prefix, sizeof prefix, B.nick, B.user, B.host);
    else if (!bs_prefix(target, prefix, sizeof prefix)) return 0;
    if (text[0] == '\001') {
        if (strncasecmp(text + 1, "VERSION", 7) == 0)
            line_as(prefix, "NOTICE", from_nick, "\001VERSION BotServ v" SERVICES_VERSION " -- SekurIRCd services, https://github.com/gcanosa/SekurIRCd\001");
        return 1;
    }
    if (!own) {
        char m[200];
        snprintf(m, sizeof m, "I'm a channel bot: type !help in a channel I'm in. /msg %s HELP is about having one like me.", B.nick);
        line_as(prefix, "NOTICE", from_nick, m);
        return 1;
    }
    char buf[420];
    snprintf(buf, sizeof buf, "%s", text);
    char *save = NULL, *cmd = strtok_r(buf, " ", &save), *w[4] = {0};
    for (int i = 0; cmd && i < 4 && (i == 0 || w[i - 1]); i++) w[i] = strtok_r(NULL, " ", &save);
    char me[64] = "";
    const char *logged = ns_account_of(from_nick);
    if (logged) snprintf(me, sizeof me, "%s", logged);
    int staff = me[0] && ns_is_vhost_staff(me);
    if (!cmd || strcasecmp(cmd, "HELP") == 0) {
        svc_help(B.nick, "  A bot sits in your registered channel, answers !commands and keeps order. BOTLIST shows the ones you\n"
                         "  may use, ASSIGN puts one in. Needs you logged in to NickServ. Staff are [nickserv] admins and\n"
                         "  [[opers]] with the host privilege.",
                 BS_HELP, sizeof BS_HELP / sizeof *BS_HELP, cmd ? svc_skip_words(text, 1) : "", staff, say, from_nick);
        return 1;
    }
    if (!strcasecmp(cmd, "BOTLIST") || (!strcasecmp(cmd, "BOT") && w[0] && !strcasecmp(w[0], "LIST"))) { cmd_botlist(from_nick, me, staff); return 1; }
    if (!is_one_of(cmd, "ASSIGN UNASSIGN SAY ACT INFO SET KICK BADWORDS BOT")) {
        sayf(from_nick, "Unknown command %s -- /msg %s HELP lists them", cmd, B.nick);
        return 1;
    }
    if (!me[0]) { say(from_nick, "You must be logged in to NickServ for that -- /msg NickServ IDENTIFY <password>"); return 1; }

    if (!strcasecmp(cmd, "BOT")) {
        if (!staff) say(from_nick, "Permission denied -- that is for staff ([nickserv] admins, or [[opers]] with host)");
        else cmd_bot(from_nick, me, w[0], w[1], w[2], w[3], text);
    } else if (!strcasecmp(cmd, "ASSIGN")) cmd_assign(from_nick, me, staff, w[0], w[1]);
    else if (!strcasecmp(cmd, "UNASSIGN")) cmd_unassign(from_nick, me, staff, w[0]);
    else if (!strcasecmp(cmd, "SAY") || !strcasecmp(cmd, "ACT")) cmd_say(from_nick, me, w[0], svc_skip_words(text, 2), !strcasecmp(cmd, "ACT"));
    else if (!strcasecmp(cmd, "SET")) cmd_set(from_nick, me, staff, w[0], w[1], w[2]);
    else if (!strcasecmp(cmd, "KICK")) cmd_kick(from_nick, me, staff, w[0], text);
    else if (!strcasecmp(cmd, "BADWORDS")) cmd_badwords(from_nick, me, staff, w[0], w[1], text);
    else if (!w[0]) say(from_nick, "Syntax: INFO <bot>, or INFO #channel"); /* INFO */
    else if (w[0][0] == '#') { cJSON *rec = channel_for(from_nick, me, staff, w[0], 'v'); if (rec) info_chan(from_nick, rec); }
    else if (bot_rec(w[0])) info_bot(from_nick, me, staff, bot_rec(w[0]));
    else sayf(from_nick, "There is no bot called %s -- BOTLIST shows them", w[0]);
    return 1;
}

void bs_tick(void) {
    if (!g_loaded) return;
    static time_t swept;
    time_t now = time(NULL);
    for (int i = 0; i < g_ndown; i++) {
        if (!g_down[i].retry || g_down[i].retry > now) continue;
        cJSON *b = bot_rec(g_down[i].cf);
        if (!b) g_down[i] = g_down[--g_ndown];
        else if (g_down[i].asked) bot_up(b);
        else { introduce(b); g_down[i].asked = 1; g_down[i].retry = now + 2; } /* ChanServ stays until the hub had time to refuse it */
        break; /* the list may have changed: the next one a second later */
    }
    if (HASH_COUNT(g_seen) >= SEEN_MAX) seen_clear(now + 1);
    if (now - swept >= 60) { swept = now; seen_clear(now - BS_FORGET); }
    accounts_flush(&g_bots);
}

void bs_shutdown(void) {
    seen_clear(time(NULL) + 1);
    if (g_loaded) accounts_free(&g_bots);
    g_loaded = 0;
}
