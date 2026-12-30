#include "config.h"
#include "crypto.h"
#include "history.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include "client.h" /* SPAM_TRACK */
#include "log.h"
#include "proto.h"
#include "version.h"
#include "tomlx.h"

#include <ctype.h>
#include <glob.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

static const char *DEFAULT_RESERVED_NICKS[] = {
    "nickserv", "chanserv", "operserv", "memoserv", "hostserv", "botserv", "groupserv",
};
#define N_DEFAULT_RESERVED_NICKS 7

static const char *VALID_LEVELS[] = {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"};
static int is_valid_level(const char *s) {
    for (size_t i = 0; i < sizeof VALID_LEVELS / sizeof VALID_LEVELS[0]; i++)
        if (strcmp(s, VALID_LEVELS[i]) == 0) return 1;
    return 0;
}

/* self-togglable user modes (client.USER_MODE_SELF) */
#define USER_MODE_SELF "iwdTsBgZpIRD"
/* what /OPER may add: the self modes plus the oper-only H q W F (never x, r, z, S) */
#define OPER_MODE_OK USER_MODE_SELF "HqWF"

/* "+swW" -> "swW" in place: drops '+' and 'o' (always given); 0, or -1 with errbuf set on a letter /OPER can't grant. */
static int norm_oper_modes(char *m, const char *field, char *errbuf, size_t errbufsz) {
    char *w = m;
    for (const char *c = m; *c; c++) {
        if (*c == '+' || *c == 'o') continue;
        if (!strchr(OPER_MODE_OK, *c) || strchr(m, *c) < c) {
            snprintf(errbuf, errbufsz, "%s: '%c' is not a mode /OPER can set (allowed: %s)", field, *c, OPER_MODE_OK);
            return -1;
        }
        *w++ = *c;
    }
    *w = '\0';
    return 0;
}
/* argument-free channel modes a deployment may set as a default
 * (channel.CHAN_MODES - MODE_ARG - {"r"}) */
#define CHAN_FLAG_MODES "niptsmz"

/* --- TOML helpers (tomlc17 via tomlx.h) ------------------------------------- */

static toml_node_t *cfg_get_section(toml_node_t *raw, const char *name,
                                      char *errbuf, size_t errbufsz, int *err) {
    *err = 0;
    toml_node_t *sec = tx_table(raw, name);
    if (!sec && tx_get(raw, name)) {
        snprintf(errbuf, errbufsz, "[%s] must be a table", name);
        *err = -1;
    }
    return sec;
}

static int cfg_get_bool(toml_node_t *tab, const char *key, int def, int *out,
                         char *errbuf, size_t errbufsz, const char *fieldname) {
    if (!tab || !tx_get(tab, key)) { *out = def; return 0; }
    toml_node_t *d = tx_bool(tab, key);
    if (!d) {
        snprintf(errbuf, errbufsz, "%s must be a boolean (true/false)", fieldname);
        return -1;
    }
    *out = d->u.boolean;
    return 0;
}

static int cfg_get_int(toml_node_t *tab, const char *key, int def, int *out,
                        char *errbuf, size_t errbufsz, const char *fieldname) {
    if (!tab || !tx_get(tab, key)) { *out = def; return 0; }
    toml_node_t *d = tx_int(tab, key);
    if (!d) {
        snprintf(errbuf, errbufsz, "%s is not a valid int", fieldname);
        return -1;
    }
    if (d->u.int64 < INT_MIN || d->u.int64 > INT_MAX) { /* (int) would silently wrap, e.g. port = 4294973963 -> 6667 */
        snprintf(errbuf, errbufsz, "%s is out of range", fieldname);
        return -1;
    }
    *out = (int)d->u.int64;
    return 0;
}

static int cfg_get_long(toml_node_t *tab, const char *key, long def, long *out,
                         char *errbuf, size_t errbufsz, const char *fieldname) {
    if (!tab || !tx_get(tab, key)) { *out = def; return 0; }
    toml_node_t *d = tx_int(tab, key);
    if (!d) {
        snprintf(errbuf, errbufsz, "%s is not a valid int", fieldname);
        return -1;
    }
    *out = (long)d->u.int64;
    return 0;
}

static int cfg_get_double(toml_node_t *tab, const char *key, double def, double *out,
                           char *errbuf, size_t errbufsz, const char *fieldname) {
    if (!tab || !tx_get(tab, key)) { *out = def; return 0; }
    toml_node_t *d = tx_get(tab, key);
    if (d->type == TOML_FP64) { *out = d->u.fp64; return 0; }
    if (d->type == TOML_INT64) { *out = (double)d->u.int64; return 0; } /* a bare int literal is a valid float too */
    snprintf(errbuf, errbufsz, "%s is not a valid float", fieldname);
    return -1;
}

static int cfg_get_str(toml_node_t *tab, const char *key, const char *def,
                        char *out, size_t outsz,
                        char *errbuf, size_t errbufsz, const char *fieldname) {
    if (!tab || !tx_get(tab, key)) { snprintf(out, outsz, "%s", def); return 0; }
    toml_node_t *d = tx_string(tab, key);
    if (!d) {
        snprintf(errbuf, errbufsz, "%s is not a valid string", fieldname);
        return -1;
    }
    snprintf(out, outsz, "%s", d->u.s);
    return 0;
}

/* A duration string ("30s", "10m", "1h", "1d", bare seconds) or "" / "0" for
 * zero, stored as seconds. */
static int cfg_get_duration(toml_node_t *tab, const char *key, long def, long *out,
                             char *errbuf, size_t errbufsz, const char *fieldname) {
    if (!tab || !tx_get(tab, key)) { *out = def; return 0; }
    char buf[32];
    if (cfg_get_str(tab, key, "", buf, sizeof buf, errbuf, errbufsz, fieldname)) return -1;
    if (buf[0] == '\0') { *out = 0; return 0; }
    long v = irc_parse_duration(buf);
    if (v < 0) {
        snprintf(errbuf, errbufsz, "%s \"%s\" is not a valid duration (e.g. \"30s\", \"10m\", \"1h\", \"1d\")", fieldname, buf);
        return -1;
    }
    *out = v;
    return 0;
}

static int cfg_get_str_array(toml_node_t *tab, const char *key,
                              char out[][CFG_STR], int max, int *n,
                              char *errbuf, size_t errbufsz, const char *fieldname) {
    *n = 0;
    if (!tab || !tx_get(tab, key)) return 0;
    toml_node_t *arr = tx_array(tab, key);
    if (!arr) {
        snprintf(errbuf, errbufsz, "%s must be an array of strings", fieldname);
        return -1;
    }
    int cnt = tx_len(arr);
    if (cnt > max) { /* truncating silently would e.g. leave the 65th exempt IP scanned/banned */
        snprintf(errbuf, errbufsz, "%s has too many entries (max %d)", fieldname, max);
        return -1;
    }
    for (int i = 0; i < cnt; i++) {
        toml_node_t *d = tx_at(arr, i, TOML_STRING);
        if (!d) {
            snprintf(errbuf, errbufsz, "%s must be an array of strings", fieldname);
            return -1;
        }
        if (i < max) {
            snprintf(out[i], CFG_STR, "%s", d->u.s);
            (*n)++;
        }
    }
    return 0;
}

/* An array of TCP ports (1-65535), at most CFG_MAX_EXTRA_PORTS; duplicates inside it are an error, not a silent no-op. */
static int cfg_get_port_array(toml_node_t *tab, const char *key, int *out, int *n,
                               char *errbuf, size_t errbufsz, const char *fieldname) {
    *n = 0;
    if (!tab || !tx_get(tab, key)) return 0;
    toml_node_t *arr = tx_array(tab, key);
    if (!arr) { snprintf(errbuf, errbufsz, "%s must be an array of port numbers, e.g. [6668, 6669]", fieldname); return -1; }
    int cnt = tx_len(arr);
    if (cnt > CFG_MAX_EXTRA_PORTS) { snprintf(errbuf, errbufsz, "%s has too many entries (max %d)", fieldname, CFG_MAX_EXTRA_PORTS); return -1; }
    for (int i = 0; i < cnt; i++) {
        toml_node_t *d = tx_at(arr, i, TOML_INT64);
        if (!d || d->u.int64 < 1 || d->u.int64 > 65535) { snprintf(errbuf, errbufsz, "%s: entry %d is not a port (1-65535)", fieldname, i + 1); return -1; }
        for (int j = 0; j < i; j++)
            if (out[j] == (int)d->u.int64) { snprintf(errbuf, errbufsz, "%s lists port %d twice", fieldname, out[j]); return -1; }
        out[i] = (int)d->u.int64;
        (*n)++;
    }
    return 0;
}

/* --- path helpers ------------------------------------------------------------ */

/* [[operators]] privileges / [[links.peers]] oper_deny names. "accounts" is accepted so old configs load, but it never did anything. */
static const struct { const char *name; unsigned bit; } OPER_PRIV_NAMES[] = {
    {"kill", OPER_PRIV_KILL}, {"kline", OPER_PRIV_KLINE}, {"sa", OPER_PRIV_SA}, {"host", OPER_PRIV_HOST},
    {"wallops", OPER_PRIV_WALLOPS}, {"rehash", OPER_PRIV_REHASH}, {"die", OPER_PRIV_DIE}, {"link", OPER_PRIV_LINK},
    {"override", OPER_PRIV_OVERRIDE}, {"auspex", OPER_PRIV_AUSPEX}, {"immune", OPER_PRIV_IMMUNE},
    {"accounts", 0}, {"all", OPER_PRIV_ALL},
};
#define N_OPER_PRIV_NAMES (sizeof OPER_PRIV_NAMES / sizeof OPER_PRIV_NAMES[0])

unsigned oper_priv_from_csv(const char *csv) {
    unsigned bits = 0;
    char buf[200], *save = NULL;
    snprintf(buf, sizeof buf, "%s", csv ? csv : "");
    for (char *t = strtok_r(buf, ",", &save); t; t = strtok_r(NULL, ",", &save))
        for (size_t k = 0; k < N_OPER_PRIV_NAMES; k++)
            if (strcasecmp(t, OPER_PRIV_NAMES[k].name) == 0) bits |= OPER_PRIV_NAMES[k].bit;
    return bits;
}

void oper_priv_to_csv(unsigned bits, char *out, size_t outsz) {
    out[0] = '\0';
    for (size_t k = 0; k < N_OPER_PRIV_NAMES; k++) {
        unsigned b = OPER_PRIV_NAMES[k].bit;
        if (!b || b == OPER_PRIV_ALL || !(bits & b)) continue;
        size_t n = strlen(out);
        snprintf(out + n, outsz - n, "%s%s", n ? "," : "", OPER_PRIV_NAMES[k].name);
    }
    if (!out[0]) snprintf(out, outsz, "-");
}

/* An IP mask from the config (a [[classes]] host, a webirc/proxy/allowed_ips/exempt entry) written as a plain IPv6 address ("::1", "2001:0DB8::5") is rewritten the way the server spells client
 * addresses ("0::1", "2001:db8::5"), and a glob that starts with ':' gets the same leading "0": a client is matched by that text, so
 * "::1" would otherwise never match. CIDR ranges are parsed, so any spelling works there and they are left alone. */
/* In an IPv6 glob, a group written with leading zeros ("00c8", "0000") never matched: clients are spelled "c8", "0". Strip them from
 * every group that is plain hex (a group with a '*' or '?' in it is the user's own pattern and stays). 1 if anything changed. */
static int glob_unpad_groups(char *h) {
    if (!strchr(h, ':')) return 0;
    int changed = 0;
    for (char *g = h;;) {
        size_t len = strcspn(g, ":"), z = 0;
        if (len > 1 && len <= 4 && strspn(g, "0123456789abcdefABCDEF") == len)
            while (z + 1 < len && g[z] == '0') z++;
        if (z) { memmove(g, g + z, strlen(g + z) + 1); len -= z; changed = 1; }
        if (g[len] != ':') return changed;
        g += len + 1;
    }
}

static void ip_mask_normalize(char *h, const char *what) {
    if (!h[0] || strchr(h, '/')) return;
    char out[CFG_MASK], was[CFG_MASK];
    snprintf(was, sizeof was, "%s", h);
    if (!strpbrk(h, "*?") && irc_ip_normalize(h, out, sizeof out) == 0) { snprintf(h, CFG_MASK, "%s", out); return; }
    if (glob_unpad_groups(h))
        log_warn("config", "%s: \"%s\" is read as \"%s\" -- the server writes IPv6 addresses without leading zeros (c8, not 00c8), so the "
                 "padded form would never match; write it that way, or use a CIDR range (\"2001:db8::/32\")", what, was, h);
    if (h[0] == ':' && strlen(h) + 2 <= CFG_MASK) memmove(h + 1, h, strlen(h) + 1), h[0] = '0';
}

void config_ip_mask_normalize(char *h, const char *what) { ip_mask_normalize(h, what); }

#define NORM_MASKS(arr, n, what) do { for (int k_ = 0; k_ < (n); k_++) ip_mask_normalize((arr)[k_], what); } while (0)

static int is_absolute_path(const char *p) { return p[0] == '/'; }

static void config_dir(const config_t *cfg, char *out, size_t outsz) {
    if (cfg->path[0] == '\0') {
        if (!getcwd(out, outsz)) snprintf(out, outsz, ".");
        return;
    }
    const char *slash = strrchr(cfg->path, '/');
    if (!slash) { snprintf(out, outsz, "."); return; }
    size_t len = (size_t)(slash - cfg->path);
    if (len == 0) len = 1; /* "/" */
    if (len >= outsz) len = outsz - 1;
    memcpy(out, cfg->path, len);
    out[len] = '\0';
}

static void resolve_against_config_dir(const config_t *cfg, const char *rel, char *out, size_t outsz) {
    if (rel[0] == '\0' || is_absolute_path(rel)) { snprintf(out, outsz, "%s", rel); return; }
    char dir[CFG_PATH];
    config_dir(cfg, dir, sizeof dir);
    snprintf(out, outsz, "%s/%s", dir, rel);
}

/* The live MOTD/rules/spam-filter files are the admin's, never git's: the repo ships "ircd.template.motd" etc. and a
 * missing live file is created from the template next to it ("x.ext" <- "x.template.ext") the first time it is
 * looked up -- at startup and on every REHASH. An existing file is never touched. */
static void seed_from_template(const char *path) {
    if (!path[0] || access(path, F_OK) == 0) return;
    char tpl[CFG_PATH + 16];
    const char *base = strrchr(path, '/'), *dot = strrchr(base ? base + 1 : path, '.');
    if (dot) snprintf(tpl, sizeof tpl, "%.*s.template%s", (int)(dot - path), path, dot);
    else snprintf(tpl, sizeof tpl, "%s.template", path);
    FILE *in = fopen(tpl, "rb");
    if (!in) return;
    FILE *outf = fopen(path, "wb");
    if (outf) {
        char buf[4096];
        size_t n;
        while ((n = fread(buf, 1, sizeof buf, in)) > 0) fwrite(buf, 1, n, outf);
        fclose(outf);
        log_info("config", "%s was missing: created it from %s", path, tpl);
    }
    fclose(in);
}

void config_motd_path(const config_t *cfg, char *out, size_t outsz) {
    resolve_against_config_dir(cfg, cfg->messages.motd, out, outsz);
    seed_from_template(out);
}

/* Short MOTD: "ircd.motd" -> "ircd.smotd" next to it. Optional, so never seeded from a template. */
void config_smotd_path(const config_t *cfg, char *out, size_t outsz) {
    char motd[CFG_PATH];
    resolve_against_config_dir(cfg, cfg->messages.motd, motd, sizeof motd);
    const char *base = strrchr(motd, '/'), *dot = strrchr(base ? base + 1 : motd, '.');
    if (dot && !strcmp(dot, ".motd")) snprintf(out, outsz, "%.*s.smotd", (int)(dot - motd), motd);
    else snprintf(out, outsz, "%s.smotd", motd);
}

void config_bot_motd_path(const config_t *cfg, char *out, size_t outsz) {
    resolve_against_config_dir(cfg, "bot.motd", out, outsz); /* ponytail: optional, fixed name next to the config; a key if anyone needs another */
}

void config_oper_motd_path(const config_t *cfg, char *out, size_t outsz) {
    resolve_against_config_dir(cfg, cfg->messages.oper_motd, out, outsz);
    seed_from_template(out);
}

void config_rules_path(const config_t *cfg, char *out, size_t outsz) {
    resolve_against_config_dir(cfg, cfg->messages.rules, out, outsz);
    seed_from_template(out);
}

void config_log_cfg(const config_t *cfg, struct log_config *out) {
    memset(out, 0, sizeof *out);
    out->enabled = cfg->logging.enabled;
    out->debug = cfg->logging.debug;
    out->level = log_level_from_name(cfg->logging.level);
    out->max_bytes = cfg->logging.max_bytes;
    out->backup_count = cfg->logging.backup_count;
    snprintf(out->directory, sizeof out->directory, "%s", cfg->logging.directory);
    snprintf(out->file, sizeof out->file, "%s", cfg->logging.file);
    snprintf(out->audit_file, sizeof out->audit_file, "%s", cfg->logging.audit_file);
    out->syslog = cfg->logging.syslog;
}

int config_classes_path(const config_t *cfg, char *out, size_t outsz) {
    if (cfg->path[0] == '\0') return 0;
    resolve_against_config_dir(cfg, "classes.json", out, outsz);
    return 1;
}

int config_klines_path(const config_t *cfg, char *out, size_t outsz) {
    if (cfg->security.klines_file[0] == '\0') return 0;
    resolve_against_config_dir(cfg, cfg->security.klines_file, out, outsz);
    return 1;
}

int config_spamfilters_path(const config_t *cfg, char *out, size_t outsz) {
    if (cfg->spam.filters_file[0] == '\0') return 0;
    resolve_against_config_dir(cfg, cfg->spam.filters_file, out, outsz);
    seed_from_template(out);
    return 1;
}

int config_protection_path(const config_t *cfg, char *out, size_t outsz) {
    if (cfg->security.protection_file[0] == '\0' || cfg->path[0] == '\0') return 0;
    resolve_against_config_dir(cfg, cfg->security.protection_file, out, outsz);
    return 1;
}

static const struct { const char *name; int type; } SCAN_PROTOS[] = {
    {"http", SCAN_HTTP}, {"httppost", SCAN_HTTPPOST}, {"socks4", SCAN_SOCKS4}, {"socks5", SCAN_SOCKS5},
};

int config_scan_proto_parse(const char *name) {
    for (size_t i = 0; i < sizeof SCAN_PROTOS / sizeof SCAN_PROTOS[0]; i++)
        if (strcasecmp(name, SCAN_PROTOS[i].name) == 0) return SCAN_PROTOS[i].type;
    return 0;
}

const char *config_scan_proto_name(int type) {
    for (size_t i = 0; i < sizeof SCAN_PROTOS / sizeof SCAN_PROTOS[0]; i++)
        if (SCAN_PROTOS[i].type == type) return SCAN_PROTOS[i].name;
    return "?";
}

void config_alwayson_path(const config_t *cfg, char *out, size_t outsz) {
    resolve_against_config_dir(cfg, "alwayson.json", out, outsz); /* ponytail: fixed name next to the config, a key if anyone needs another */
}

int config_history_path(const config_t *cfg, char *out, size_t outsz) {
    resolve_against_config_dir(cfg, cfg->messages.history_file, out, outsz);
    return 1;
}

void config_tls_cert_path(const config_t *cfg, char *out, size_t outsz) {
    resolve_against_config_dir(cfg, cfg->tls.cert_file, out, outsz);
}

void config_tls_key_path(const config_t *cfg, char *out, size_t outsz) {
    resolve_against_config_dir(cfg, cfg->tls.key_file, out, outsz);
}

int config_format_cloak(const char *fmt, const char *token, const char *network,
                         const char *suffix, char *out, size_t outsz) {
    size_t o = 0;
    for (const char *p = fmt; *p; p++) {
        if (*p == '{') {
            if (strncmp(p, "{token}", 7) == 0) {
                size_t l = strlen(token);
                if (o + l >= outsz) return -1;
                memcpy(out + o, token, l); o += l; p += 6;
            } else if (strncmp(p, "{network}", 9) == 0) {
                size_t l = strlen(network);
                if (o + l >= outsz) return -1;
                memcpy(out + o, network, l); o += l; p += 8;
            } else if (strncmp(p, "{suffix}", 8) == 0) {
                size_t l = strlen(suffix);
                if (o + l >= outsz) return -1;
                memcpy(out + o, suffix, l); o += l; p += 7;
            } else if (p[1] == '{') {
                if (o + 1 >= outsz) return -1;
                out[o++] = '{'; p += 1;
            } else {
                return -1; /* unknown placeholder */
            }
        } else if (*p == '}') {
            if (p[1] == '}') {
                if (o + 1 >= outsz) return -1;
                out[o++] = '}'; p += 1;
            } else {
                return -1; /* unbalanced brace */
            }
        } else {
            if (o + 1 >= outsz) return -1;
            out[o++] = *p;
        }
    }
    out[o] = '\0';
    return 0;
}

/* --- defaults ----------------------------------------------------------------- */

void config_free(config_t *cfg) {
    free(cfg->operators);
    free(cfg->vhosts);
    free(cfg->webirc);
    free(cfg->classes);
    free(cfg->links.peers);
    cfg->operators = NULL; cfg->vhosts = NULL; cfg->webirc = NULL; cfg->classes = NULL; cfg->links.peers = NULL;
}

/* Array `arr` of `elem`-byte entries grown to hold entry `i` (the new one zeroed), or NULL on out-of-memory with `arr` intact. */
static void *cfg_grow(void *arr, int i, size_t elem) {
    char *n = realloc(arr, elem * (size_t)(i + 1));
    if (n) memset(n + elem * (size_t)i, 0, elem);
    return n;
}

#define CFG_NEXT(arr, i, errbuf, errbufsz) do { \
        void *g_ = cfg_grow((arr), (i), sizeof *(arr)); \
        if (!g_) { snprintf((errbuf), (errbufsz), "out of memory"); return -1; } \
        (arr) = g_; \
    } while (0)

void config_defaults(config_t *out) {
    memset(out, 0, sizeof *out);

    snprintf(out->server.name, CFG_STR, "sekuri");
    snprintf(out->server.network, CFG_STR, "SekuriIRC Network");
    snprintf(out->server.version, CFG_STR, "%s", sekurircd_version);
    snprintf(out->server.bind, CFG_STR, "0.0.0.0");
    snprintf(out->server.bind6, CFG_STR, "::");
    out->server.ipv6_limit_prefix = 64;
    out->server.port = 6667;

    out->security.max_line_length = 512;
    out->security.max_params = 15;
    out->security.max_nick_length = 30;
    out->security.flood_max_msgs = 20;
    out->security.flood_window = 1.0;
    out->security.ping_interval = 120.0;
    out->security.ping_timeout = 300.0;
    out->security.host_masking = 0;
    snprintf(out->security.host_masking_format, CFG_STR, "{token}.users.{network}");
    out->security.host_masking_token_bytes = 4;
    out->security.oper_host_masking = 0;
    out->security.accept_services_opers = 1;
    snprintf(out->security.oper_host_format, CFG_STR, "netadmin.{network}");
    snprintf(out->security.oper_modes, sizeof out->security.oper_modes, "sw");
    for (int i = 0; i < N_DEFAULT_RESERVED_NICKS; i++)
        snprintf(out->security.reserved_nicks[i], CFG_STR, "%s", DEFAULT_RESERVED_NICKS[i]);
    out->security.n_reserved_nicks = N_DEFAULT_RESERVED_NICKS;
    out->security.ident_enabled = 0;
    out->security.ident_timeout = 3.0;
    out->security.rdns_enabled = 1;
    out->security.rdns_timeout = 3.0;
    out->security.connect_flood_max = 5;
    out->security.connect_flood_window = 10.0;
    out->security.new_users_startup_grace = 300;
    snprintf(out->security.connect_flood_kline_duration, sizeof out->security.connect_flood_kline_duration, "10m");

    snprintf(out->security.protection_file, CFG_PATH, "protection.toml");

    snprintf(out->protection.bl_action, sizeof out->protection.bl_action, "zline");
    snprintf(out->protection.bl_ban_duration, sizeof out->protection.bl_ban_duration, "1d");
    out->protection.bl_timeout = 5.0;
    snprintf(out->protection.scan_action, sizeof out->protection.scan_action, "zline");
    snprintf(out->protection.scan_ban_duration, sizeof out->protection.scan_ban_duration, "1d");
    snprintf(out->protection.scan_reason, CFG_STR, "Open %%t proxy found on your host (port %%p) -- secure it and reconnect");
    out->protection.scan_timeout = 10.0;
    out->protection.scan_max_read = 4096;
    out->protection.scan_max_concurrent = 256;
    out->protection.target_port = 6667;

    snprintf(out->messages.motd, CFG_PATH, "ircd.motd");
    snprintf(out->messages.oper_motd, CFG_PATH, "oper.motd");
    snprintf(out->messages.rules, CFG_PATH, "ircd.rules");
    out->messages.max_message_length = 400;
    out->messages.history_size = 50;
    out->messages.history_dm = 1;
    out->messages.history_events = 1;
    out->messages.utf8_only = 1;

    out->logging.enabled = 1;
    snprintf(out->logging.directory, CFG_PATH, "logs");
    out->logging.debug = 0;
    snprintf(out->logging.level, sizeof out->logging.level, "INFO");
    snprintf(out->logging.file, CFG_STR, "sekurircd.log");
    out->logging.max_bytes = 5 * 1024 * 1024;
    out->logging.backup_count = 5;

    /* [limits]: the values that used to be compile-time constants, so a config without the section behaves as before */
    out->limits.channels_per_user = 200;
    out->limits.max_list_size = 100;
    out->limits.topic_length = 307;
    out->limits.kick_length = 300;
    out->limits.away_length = 399;
    out->limits.channel_length = 50;
    out->limits.monitor_entries = 100;
    out->limits.silence_entries = 15;
    out->limits.whowas_entries = 200;
    out->limits.modes_per_command = 6;
    out->limits.registration_timeout = 60;

    snprintf(out->tls.cert_file, CFG_PATH, "%s", "");
    out->tls.port = 6697;

    snprintf(out->accounts.store_file, CFG_PATH, "accounts.json");
    out->accounts.max_accounts = 10000;

    snprintf(out->links.mode, sizeof out->links.mode, "hub");
    out->links.accept_global_classes = 1;
    snprintf(out->links.bind, CFG_STR, "0.0.0.0");
    snprintf(out->links.bind6, CFG_STR, "::");
    out->links.port = 7000;
    out->links.ping_interval = 60.0;
    out->links.ping_timeout = 180.0;
    out->links.max_line_length = 8192;
    out->links.reconnect_delay = 5.0;
    out->links.reconnect_delay_max = 300.0;

    snprintf(out->dnsbl.action, sizeof out->dnsbl.action, "kline");
    snprintf(out->dnsbl.kline_duration, sizeof out->dnsbl.kline_duration, "1d");
    out->dnsbl.timeout = 5.0;

    out->spam.exempt_opers = 1;
    out->spam.exempt_identified = 1;
    out->spam.new_user_period = 30;
    out->spam.max_targets = 5;
    out->spam.target_window = 30;
    out->spam.max_repeat = 4;
    snprintf(out->spam.limit_action, sizeof out->spam.limit_action, "block");
    out->spam.zline_duration = 3600;
    out->spam.filters_enabled = 1;
    snprintf(out->spam.filters_file, CFG_PATH, "spamfilters.conf");

    snprintf(out->debug_channel.name, CFG_STR, "#server-debug");
    snprintf(out->debug_channel.min_level, sizeof out->debug_channel.min_level, "WARNING");
    out->debug_channel.stats_interval = 0;
    snprintf(out->debug_channel.chanserv_pidfile, CFG_PATH, "%s", "");
}

/* [spam]. Defaults are the values already in `out`, so this can run twice --
 * once over sekurircd.toml, once over the Protection bundle file -- with the
 * second pass only overriding the keys that file actually sets. */
static int parse_spam(toml_node_t *sp, config_t *out, char *errbuf, size_t errbufsz) {
    cfg_spam_t *o = &out->spam;
    /* cfg_get_str snprintf's the default into `out`; passing `out` itself as
     * the default would be an overlapping copy, so hand it a snapshot. */
    char dflt[sizeof o->limit_action], dflt2[sizeof o->filters_file];
    snprintf(dflt, sizeof dflt, "%s", o->limit_action);
    snprintf(dflt2, sizeof dflt2, "%s", o->filters_file);
    if (cfg_get_bool(sp, "enabled", o->enabled, &o->enabled, errbuf, errbufsz, "spam.enabled")) return -1;
    if (cfg_get_bool(sp, "exempt_opers", o->exempt_opers, &o->exempt_opers, errbuf, errbufsz, "spam.exempt_opers")) return -1;
    if (cfg_get_bool(sp, "exempt_identified", o->exempt_identified, &o->exempt_identified, errbuf, errbufsz, "spam.exempt_identified")) return -1;
    if (cfg_get_duration(sp, "trust_age", o->trust_age, &o->trust_age, errbuf, errbufsz, "spam.trust_age")) return -1;
    if (cfg_get_duration(sp, "new_user_period", o->new_user_period, &o->new_user_period, errbuf, errbufsz, "spam.new_user_period")) return -1;
    if (cfg_get_int(sp, "max_targets", o->max_targets, &o->max_targets, errbuf, errbufsz, "spam.max_targets")) return -1;
    if (cfg_get_duration(sp, "target_window", o->target_window, &o->target_window, errbuf, errbufsz, "spam.target_window")) return -1;
    if (cfg_get_int(sp, "max_repeat", o->max_repeat, &o->max_repeat, errbuf, errbufsz, "spam.max_repeat")) return -1;
    if (cfg_get_str(sp, "limit_action", dflt, o->limit_action, sizeof o->limit_action, errbuf, errbufsz, "spam.limit_action")) return -1;
    if (cfg_get_duration(sp, "zline_duration", o->zline_duration, &o->zline_duration, errbuf, errbufsz, "spam.zline_duration")) return -1;
    if (cfg_get_bool(sp, "filters_enabled", o->filters_enabled, &o->filters_enabled, errbuf, errbufsz, "spam.filters_enabled")) return -1;
    if (cfg_get_str(sp, "filters_file", dflt2, o->filters_file, CFG_PATH, errbuf, errbufsz, "spam.filters_file")) return -1;
    if (o->max_targets < 0 || o->max_targets >= SPAM_TRACK) {
        snprintf(errbuf, errbufsz, "spam.max_targets must be 0 (off) to %d", SPAM_TRACK - 1);
        return -1;
    }
    if (o->max_repeat < 0 || o->max_repeat > SPAM_TRACK) {
        snprintf(errbuf, errbufsz, "spam.max_repeat must be 0 (off) to %d", SPAM_TRACK);
        return -1;
    }
    if (o->target_window < 1 && (o->max_targets || o->max_repeat)) {
        snprintf(errbuf, errbufsz, "spam.target_window must be at least 1s while max_targets/max_repeat are on");
        return -1;
    }
    if (strcmp(o->limit_action, "block") && strcmp(o->limit_action, "warn") &&
        strcmp(o->limit_action, "kill") && strcmp(o->limit_action, "zline") &&
        strcmp(o->limit_action, "hide") && strcmp(o->limit_action, "shun")) {
        snprintf(errbuf, errbufsz, "spam.limit_action must be \"block\", \"warn\", \"kill\", \"zline\", \"hide\" or \"shun\"");
        return -1;
    }

    return 0;
}

/* --- build from parsed TOML ---------------------------------------------------- */

/* command_limits = ["WHO 5/10", ...] in [flood] (protection.toml) or [security]: at most 5 WHO per 10 seconds. Absent key = leave as is. */
static int parse_cmd_limits(toml_node_t *tab, const char *section, cfg_security_t *sec, char *errbuf, size_t errbufsz) {
    if (!tab || !tx_get(tab, "command_limits")) return 0;
    char v[CFG_MAX_CMD_LIMITS][CFG_STR], fn[48];
    int n = 0;
    snprintf(fn, sizeof fn, "%s.command_limits", section);
    if (cfg_get_str_array(tab, "command_limits", v, CFG_MAX_CMD_LIMITS, &n, errbuf, errbufsz, fn)) return -1;
    sec->n_cmd_limits = 0;
    for (int i = 0; i < n; i++) {
        char name[16], junk;
        int max;
        double win;
        if (sscanf(v[i], "%15s %d/%lf %c", name, &max, &win, &junk) != 3 || max < 1 || win <= 0) {
            snprintf(errbuf, errbufsz, "%s.command_limits entries look like \"WHO 5/10\" (at most 5 per 10 seconds): \"%s\"", section, v[i]);
            return -1;
        }
        for (char *c = name; *c; c++) *c = (char)toupper((unsigned char)*c);
        for (int j = 0; j < sec->n_cmd_limits; j++)
            if (strcmp(sec->cmd_limits[j].name, name) == 0) { snprintf(errbuf, errbufsz, "%s.command_limits names %s twice", section, name); return -1; }
        snprintf(sec->cmd_limits[sec->n_cmd_limits].name, sizeof sec->cmd_limits[0].name, "%s", name);
        sec->cmd_limits[sec->n_cmd_limits].max = max;
        sec->cmd_limits[sec->n_cmd_limits].window = win;
        sec->n_cmd_limits++;
    }
    return 0;
}

/* A TLS certificate fingerprint as the config may spell it (any case, ':' between bytes) -> 64 lowercase hex. 0 ok. */
static int norm_certfp(const char *in, char out[65]) {
    size_t n = 0;
    for (const char *c = in; *c; c++) {
        if (*c == ':') continue;
        if (!isxdigit((unsigned char)*c) || n >= 64) return -1;
        out[n++] = (char)tolower((unsigned char)*c);
    }
    out[n] = '\0';
    return n == 64 ? 0 : -1;
}

static int build_config(toml_node_t *raw, const char *path, config_t *out,
                         char *errbuf, size_t errbufsz) {
    config_defaults(out);
    snprintf(out->path, CFG_PATH, "%s", path ? path : "");

    int err;
    toml_node_t *srv = cfg_get_section(raw, "server", errbuf, errbufsz, &err);
    if (err) return -1;
    toml_node_t *sec = cfg_get_section(raw, "security", errbuf, errbufsz, &err);
    if (err) return -1;
    toml_node_t *msg = cfg_get_section(raw, "messages", errbuf, errbufsz, &err);
    if (err) return -1;
    toml_node_t *log = cfg_get_section(raw, "logging", errbuf, errbufsz, &err);
    if (err) return -1;

    if (cfg_get_str(srv, "name", "sekuri", out->server.name, CFG_STR, errbuf, errbufsz, "server.name")) return -1;
    if (cfg_get_str(srv, "network", "SekuriIRC Network", out->server.network, CFG_STR, errbuf, errbufsz, "server.network")) return -1;
    if (cfg_get_str(srv, "icon", "", out->server.icon, CFG_STR, errbuf, errbufsz, "server.icon")) return -1;
    if (strpbrk(out->server.icon, " \t")) { snprintf(errbuf, errbufsz, "server.icon must be a URL without spaces"); return -1; }
    if (cfg_get_str(srv, "version", sekurircd_version, out->server.version, CFG_STR, errbuf, errbufsz, "server.version")) return -1;
    if (cfg_get_str(srv, "sid", "", out->server.sid, sizeof out->server.sid, errbuf, errbufsz, "server.sid")) return -1;
    if (out->server.sid[0]) {
        const char *s = out->server.sid;
        if (strlen(s) != 3 || !isdigit((unsigned char)s[0]) || !(isdigit((unsigned char)s[1]) || (s[1] >= 'A' && s[1] <= 'Z')) ||
            !(isdigit((unsigned char)s[2]) || (s[2] >= 'A' && s[2] <= 'Z'))) {
            snprintf(errbuf, errbufsz, "server.sid must be 3 characters: a digit, then two of 0-9 A-Z (e.g. \"4AB\")");
            return -1;
        }
    }
    if (cfg_get_str(srv, "bind", "0.0.0.0", out->server.bind, CFG_STR, errbuf, errbufsz, "server.bind")) return -1;
    if (cfg_get_bool(srv, "ipv6", 0, &out->server.ipv6, errbuf, errbufsz, "server.ipv6")) return -1;
    if (cfg_get_str(srv, "bind6", "::", out->server.bind6, CFG_STR, errbuf, errbufsz, "server.bind6")) return -1;
    if (cfg_get_int(srv, "ipv6_limit_prefix", 64, &out->server.ipv6_limit_prefix, errbuf, errbufsz, "server.ipv6_limit_prefix")) return -1;
    if (out->server.ipv6_limit_prefix < 16 || out->server.ipv6_limit_prefix > 128) {
        snprintf(errbuf, errbufsz, "server.ipv6_limit_prefix must be 16-128 (64 = one subscriber's block, 128 = one address)");
        return -1;
    }
    {
        unsigned char a6[16];
        if (inet_pton(AF_INET6, out->server.bind6, a6) != 1) {
            snprintf(errbuf, errbufsz, "server.bind6 must be an IPv6 address (\"::\" = every interface)");
            return -1;
        }
    }
    if (cfg_get_str_array(srv, "proxy_protocol_hosts", out->server.proxy_hosts, CFG_MAX_HOSTS_PER_WEBIRC, &out->server.n_proxy_hosts, errbuf, errbufsz, "server.proxy_protocol_hosts")) return -1;
    NORM_MASKS(out->server.proxy_hosts, out->server.n_proxy_hosts, "[server] proxy_protocol_hosts");
    if (cfg_get_int(srv, "port", 6667, &out->server.port, errbuf, errbufsz, "server.port")) return -1;
    if (out->server.port < 1 || out->server.port > 65535) {
        snprintf(errbuf, errbufsz, "server.port must be in 1-65535");
        return -1;
    }
    if (cfg_get_port_array(srv, "extra_ports", out->server.extra_ports, &out->server.n_extra_ports, errbuf, errbufsz, "server.extra_ports")) return -1;

    /* security.reserved_nicks: default differs from "absent -> []" (every
     * other array here), so it needs its own presence check like Python's
     * sec.get(..., DEFAULT_RESERVED_NICKS). */
    if (sec && tx_get(sec, "reserved_nicks")) {
        if (cfg_get_str_array(sec, "reserved_nicks", out->security.reserved_nicks,
                               CFG_MAX_RESERVED_NICKS, &out->security.n_reserved_nicks,
                               errbuf, errbufsz, "security.reserved_nicks")) return -1;
        for (int i = 0; i < out->security.n_reserved_nicks; i++)
            if (out->security.reserved_nicks[i][0] == '\0') {
                snprintf(errbuf, errbufsz, "security.reserved_nicks must be an array of non-empty nickname strings");
                return -1;
            }
    } /* else: config_defaults already seeded the standard services names */

    if (cfg_get_int(sec, "max_line_length", 512, &out->security.max_line_length, errbuf, errbufsz, "security.max_line_length")) return -1;
    if (cfg_get_int(sec, "max_params", 15, &out->security.max_params, errbuf, errbufsz, "security.max_params")) return -1;
    if (cfg_get_int(sec, "max_nick_length", 30, &out->security.max_nick_length, errbuf, errbufsz, "security.max_nick_length")) return -1;
    if (cfg_get_int(sec, "flood_max_msgs", 20, &out->security.flood_max_msgs, errbuf, errbufsz, "security.flood_max_msgs")) return -1;
    if (cfg_get_double(sec, "flood_window", 1.0, &out->security.flood_window, errbuf, errbufsz, "security.flood_window")) return -1;
    if (cfg_get_double(sec, "ping_interval", 120.0, &out->security.ping_interval, errbuf, errbufsz, "security.ping_interval")) return -1;
    if (cfg_get_double(sec, "ping_timeout", 300.0, &out->security.ping_timeout, errbuf, errbufsz, "security.ping_timeout")) return -1;
    if (cfg_get_bool(sec, "host_masking", 0, &out->security.host_masking, errbuf, errbufsz, "security.host_masking")) return -1;
    if (cfg_get_str(sec, "host_masking_format", "{token}.users.{network}", out->security.host_masking_format, CFG_STR, errbuf, errbufsz, "security.host_masking_format")) return -1;
    if (cfg_get_int(sec, "host_masking_token_bytes", 4, &out->security.host_masking_token_bytes, errbuf, errbufsz, "security.host_masking_token_bytes")) return -1;
    if (cfg_get_bool(sec, "host_masking_ip_ranges", 0, &out->security.host_masking_ip_ranges, errbuf, errbufsz, "security.host_masking_ip_ranges")) return -1;
    if (cfg_get_int(sec, "host_masking_keep_labels", 0, &out->security.host_masking_keep_labels, errbuf, errbufsz, "security.host_masking_keep_labels")) return -1;
    if (cfg_get_str(sec, "host_masking_secret", "", out->security.host_masking_secret, CFG_STR, errbuf, errbufsz, "security.host_masking_secret")) return -1;
    if (cfg_get_bool(sec, "accept_services_opers", 1, &out->security.accept_services_opers, errbuf, errbufsz, "security.accept_services_opers")) return -1;
    if (cfg_get_bool(sec, "oper_host_masking", 0, &out->security.oper_host_masking, errbuf, errbufsz, "security.oper_host_masking")) return -1;
    if (cfg_get_str(sec, "oper_host_format", "netadmin.{network}", out->security.oper_host_format, CFG_STR, errbuf, errbufsz, "security.oper_host_format")) return -1;
    if (cfg_get_str(sec, "klines_file", "", out->security.klines_file, CFG_PATH, errbuf, errbufsz, "security.klines_file")) return -1;
    if (cfg_get_str(sec, "protection_file", "protection.toml", out->security.protection_file, CFG_PATH, errbuf, errbufsz, "security.protection_file")) return -1;
    if (cfg_get_str(sec, "default_user_modes", "", out->security.default_user_modes, sizeof out->security.default_user_modes, errbuf, errbufsz, "security.default_user_modes")) return -1;
    if (cfg_get_str(sec, "oper_modes", "+osw", out->security.oper_modes, sizeof out->security.oper_modes, errbuf, errbufsz, "security.oper_modes")) return -1;
    if (norm_oper_modes(out->security.oper_modes, "security.oper_modes", errbuf, errbufsz)) return -1;
    if (cfg_get_str(sec, "oper_auto_join", "", out->security.oper_auto_join, CFG_STR, errbuf, errbufsz, "security.oper_auto_join")) return -1;
    if (cfg_get_str(sec, "die_password", "", out->security.die_password, CFG_STR, errbuf, errbufsz, "security.die_password")) return -1;
    if (cfg_get_str(sec, "die_password_hash", "", out->security.die_password_hash, CFG_STR, errbuf, errbufsz, "security.die_password_hash")) return -1;
    if (cfg_get_str(sec, "restart_password", "", out->security.restart_password, CFG_STR, errbuf, errbufsz, "security.restart_password")) return -1;
    if (cfg_get_str(sec, "restart_password_hash", "", out->security.restart_password_hash, CFG_STR, errbuf, errbufsz, "security.restart_password_hash")) return -1;
    if (cfg_get_int(sec, "max_connections", 0, &out->security.max_connections, errbuf, errbufsz, "security.max_connections")) return -1;
    if (cfg_get_int(sec, "max_connections_per_ip", 0, &out->security.max_connections_per_ip, errbuf, errbufsz, "security.max_connections_per_ip")) return -1;
    if (cfg_get_bool(sec, "ident_enabled", 0, &out->security.ident_enabled, errbuf, errbufsz, "security.ident_enabled")) return -1;
    if (cfg_get_double(sec, "ident_timeout", 3.0, &out->security.ident_timeout, errbuf, errbufsz, "security.ident_timeout")) return -1;
    if (cfg_get_bool(sec, "rdns_enabled", 1, &out->security.rdns_enabled, errbuf, errbufsz, "security.rdns_enabled")) return -1;
    if (cfg_get_double(sec, "rdns_timeout", 3.0, &out->security.rdns_timeout, errbuf, errbufsz, "security.rdns_timeout")) return -1;
    if (cfg_get_int(sec, "connect_flood_max", 5, &out->security.connect_flood_max, errbuf, errbufsz, "security.connect_flood_max")) return -1;
    if (cfg_get_double(sec, "connect_flood_window", 10.0, &out->security.connect_flood_window, errbuf, errbufsz, "security.connect_flood_window")) return -1;
    if (cfg_get_str(sec, "connect_flood_kline_duration", "10m", out->security.connect_flood_kline_duration, sizeof out->security.connect_flood_kline_duration, errbuf, errbufsz, "security.connect_flood_kline_duration")) return -1;

    /* Range-check BEFORE the probe below: that memsets token0[] using this
     * value, so validating afterwards meant a large (or negative, which
     * becomes a huge size_t) setting smashed the stack during config load --
     * reachable from /REHASH and SIGHUP, not just startup. The upper bound
     * matches crypto_random_hex's own 64-byte cap. */
    if (out->security.host_masking_token_bytes < 1 || out->security.host_masking_token_bytes > 32) {
        snprintf(errbuf, errbufsz, "security.host_masking_token_bytes must be in 1-32");
        return -1;
    }
    if (out->security.host_masking_keep_labels < 0 || out->security.host_masking_keep_labels > 10) {
        snprintf(errbuf, errbufsz, "security.host_masking_keep_labels must be in 0-10");
        return -1;
    }
    {
        char probe[CFG_STR];
        char token0[64]; memset(token0, '0', (size_t)out->security.host_masking_token_bytes * 2);
        token0[(size_t)out->security.host_masking_token_bytes * 2] = '\0';
        if (config_format_cloak(out->security.host_masking_format, token0, "example", "example.com", probe, sizeof probe)) {
            snprintf(errbuf, errbufsz, "security.host_masking_format: invalid template");
            return -1;
        }
    }
    {
        char probe[CFG_STR];
        if (config_format_cloak(out->security.oper_host_format, "x", "example", "", probe, sizeof probe)) {
            snprintf(errbuf, errbufsz, "security.oper_host_format: invalid template");
            return -1;
        }
    }
    for (const char *c = out->security.default_user_modes; *c; c++) {
        if (!strchr(USER_MODE_SELF, *c)) {
            snprintf(errbuf, errbufsz, "security.default_user_modes: '%c' is not a valid default user mode (allowed: " USER_MODE_SELF ")", *c);
            return -1;
        }
    }
    if (out->security.oper_auto_join[0] && !irc_valid_channel(out->security.oper_auto_join, 50)) {
        snprintf(errbuf, errbufsz, "security.oper_auto_join: '%s' is not a valid channel name", out->security.oper_auto_join);
        return -1;
    }
    if (out->debug_channel.stats_interval < 0) { snprintf(errbuf, errbufsz, "debug_channel.stats_interval must be >= 0"); return -1; }
    if (out->security.max_line_length > 8192) { snprintf(errbuf, errbufsz, "security.max_line_length must be <= 8192"); return -1; }
    if (out->security.max_line_length < 1) { snprintf(errbuf, errbufsz, "security.max_line_length must be >= 1"); return -1; }
    /* max_params bounds IRC_MAX_PARAMS (proto.h). 0 or negative used to slip
     * through and leave msg->params[0] unwritten for the handlers registered
     * with min_params 0 that still index it -- an uninitialized stack read. */
    if (out->security.max_params < 1 || out->security.max_params > IRC_MAX_PARAMS) {
        snprintf(errbuf, errbufsz, "security.max_params must be in 1-%d", IRC_MAX_PARAMS);
        return -1;
    }
    /* Upper bound is NICKLEN - 1 (client.h): anything longer is silently
     * truncated into client_t.nick, and the advertised NICKLEN ISUPPORT
     * token would be a promise the server can't keep. */
    if (out->security.max_nick_length < 1 || out->security.max_nick_length > 63) {
        snprintf(errbuf, errbufsz, "security.max_nick_length must be in 1-63");
        return -1;
    }
    if (out->security.flood_max_msgs < 1) { snprintf(errbuf, errbufsz, "security.flood_max_msgs must be >= 1"); return -1; }
    if (out->security.flood_window <= 0) { snprintf(errbuf, errbufsz, "security.flood_window must be > 0"); return -1; }
    if (out->security.ping_interval <= 0) { snprintf(errbuf, errbufsz, "security.ping_interval must be > 0"); return -1; }
    if (out->security.ping_timeout <= out->security.ping_interval) {
        snprintf(errbuf, errbufsz, "security.ping_timeout must be greater than security.ping_interval");
        return -1;
    }
    if (parse_cmd_limits(sec, "security", &out->security, errbuf, errbufsz)) return -1;
    if (out->security.max_connections < 0) { snprintf(errbuf, errbufsz, "security.max_connections must be >= 0 (0 = unlimited)"); return -1; }
    if (out->security.max_connections_per_ip < 0) { snprintf(errbuf, errbufsz, "security.max_connections_per_ip must be >= 0 (0 = unlimited)"); return -1; }
    if (out->security.ident_timeout <= 0) { snprintf(errbuf, errbufsz, "security.ident_timeout must be > 0"); return -1; }
    if (out->security.rdns_timeout <= 0) { snprintf(errbuf, errbufsz, "security.rdns_timeout must be > 0"); return -1; }
    if (out->security.die_password[0] && out->security.die_password_hash[0]) {
        snprintf(errbuf, errbufsz, "security.die_password and security.die_password_hash are mutually exclusive");
        return -1;
    }
    if (out->security.restart_password[0] && out->security.restart_password_hash[0]) {
        snprintf(errbuf, errbufsz, "security.restart_password and security.restart_password_hash are mutually exclusive");
        return -1;
    }

    if (cfg_get_str(msg, "motd", "ircd.motd", out->messages.motd, CFG_PATH, errbuf, errbufsz, "messages.motd")) return -1;
    if (cfg_get_str(msg, "oper_motd", "oper.motd", out->messages.oper_motd, CFG_PATH, errbuf, errbufsz, "messages.oper_motd")) return -1;
    if (cfg_get_str(msg, "rules", "ircd.rules", out->messages.rules, CFG_PATH, errbuf, errbufsz, "messages.rules")) return -1;
    if (cfg_get_int(msg, "max_message_length", 400, &out->messages.max_message_length, errbuf, errbufsz, "messages.max_message_length")) return -1;
    if (cfg_get_str_array(msg, "censor_words", out->messages.censor_words, 32, &out->messages.n_censor_words, errbuf, errbufsz, "messages.censor_words")) return -1;
    if (cfg_get_int(msg, "history_size", 50, &out->messages.history_size, errbuf, errbufsz, "messages.history_size")) return -1;
    if (cfg_get_str(msg, "history_file", "", out->messages.history_file, CFG_PATH, errbuf, errbufsz, "messages.history_file")) return -1;
    if (cfg_get_bool(msg, "history_dm", 1, &out->messages.history_dm, errbuf, errbufsz, "messages.history_dm")) return -1;
    if (cfg_get_bool(msg, "history_events", 1, &out->messages.history_events, errbuf, errbufsz, "messages.history_events")) return -1;
    if (cfg_get_bool(msg, "utf8_only", 1, &out->messages.utf8_only, errbuf, errbufsz, "messages.utf8_only")) return -1;
    if (cfg_get_str(msg, "client_tag_deny", "", out->messages.client_tag_deny, CFG_STR, errbuf, errbufsz, "messages.client_tag_deny")) return -1;
    if (out->messages.history_size < 0 || out->messages.history_size > HIST_MAX_SIZE) {
        snprintf(errbuf, errbufsz, "messages.history_size must be in 0-%d", HIST_MAX_SIZE);
        return -1;
    }
    /* Upper bound is the send_msg/cmd_squery text buffer (420) less its NUL.
     * A negative value made the "%.*s" truncation a no-op. */
    if (out->messages.max_message_length < 1 || out->messages.max_message_length > 419) {
        snprintf(errbuf, errbufsz, "messages.max_message_length must be in 1-419");
        return -1;
    }

    {
        char level[16];
        if (cfg_get_str(log, "level", "INFO", level, sizeof level, errbuf, errbufsz, "logging.level")) return -1;
        for (char *c = level; *c; c++) *c = (char)toupper((unsigned char)*c);
        if (!is_valid_level(level)) {
            snprintf(errbuf, errbufsz, "logging.level must be one of CRITICAL, DEBUG, ERROR, INFO, WARNING");
            return -1;
        }
        snprintf(out->logging.level, sizeof out->logging.level, "%s", level);
    }
    if (cfg_get_bool(log, "enabled", 1, &out->logging.enabled, errbuf, errbufsz, "logging.enabled")) return -1;
    if (cfg_get_str(log, "directory", "logs", out->logging.directory, CFG_PATH, errbuf, errbufsz, "logging.directory")) return -1;
    if (cfg_get_bool(log, "debug", 0, &out->logging.debug, errbuf, errbufsz, "logging.debug")) return -1;
    if (cfg_get_str(log, "file", "sekurircd.log", out->logging.file, CFG_STR, errbuf, errbufsz, "logging.file")) return -1;
    if (cfg_get_long(log, "max_bytes", 5 * 1024 * 1024, &out->logging.max_bytes, errbuf, errbufsz, "logging.max_bytes")) return -1;
    if (cfg_get_int(log, "backup_count", 5, &out->logging.backup_count, errbuf, errbufsz, "logging.backup_count")) return -1;
    if (out->logging.max_bytes < 1) { snprintf(errbuf, errbufsz, "logging.max_bytes must be >= 1"); return -1; }
    if (out->logging.backup_count < 0) { snprintf(errbuf, errbufsz, "logging.backup_count must be >= 0"); return -1; }
    if (cfg_get_str(log, "audit_file", "", out->logging.audit_file, CFG_STR, errbuf, errbufsz, "logging.audit_file")) return -1;
    if (strchr(out->logging.audit_file, '/') && out->logging.audit_file[0] != '/') { snprintf(errbuf, errbufsz, "logging.audit_file is a file name inside logging.directory (or an absolute path)"); return -1; }
    if (cfg_get_bool(log, "syslog", 0, &out->logging.syslog, errbuf, errbufsz, "logging.syslog")) return -1;

    /* [[operators]] */
    if (tx_get(raw, "operators")) {
        toml_node_t *arr = tx_array(raw, "operators");
        if (!arr) { snprintf(errbuf, errbufsz, "[[operators]] must be an array of tables"); return -1; }
        int cnt = tx_len(arr);
        for (int i = 0; i < cnt; i++) {
            toml_node_t *o = tx_at(arr, i, TOML_TABLE);
            if (!o) { snprintf(errbuf, errbufsz, "operators[%d] must be a table", i); return -1; }
            if (i >= CFG_MAX_OPERATORS) { snprintf(errbuf, errbufsz, "too many [[operators]] entries (max %d)", CFG_MAX_OPERATORS); return -1; }
            CFG_NEXT(out->operators, i, errbuf, errbufsz);
            cfg_operator_t *op = &out->operators[i];
            char fn[64];
            snprintf(fn, sizeof fn, "operators[%d].name", i);
            if (cfg_get_str(o, "name", "", op->name, CFG_STR, errbuf, errbufsz, fn)) return -1;
            snprintf(fn, sizeof fn, "operators[%d].password", i);
            if (cfg_get_str(o, "password", "", op->password, CFG_STR, errbuf, errbufsz, fn)) return -1;
            snprintf(fn, sizeof fn, "operators[%d].password_hash", i);
            if (cfg_get_str(o, "password_hash", "", op->password_hash, CFG_STR, errbuf, errbufsz, fn)) return -1;
            if (!op->name[0]) { snprintf(errbuf, errbufsz, "operators[%d] requires name", i); return -1; }
            {
                char fp[CFG_MAX_OPER_CERTFPS][CFG_STR];
                int nfp = 0;
                snprintf(fn, sizeof fn, "operators[%d].certfp", i);
                if (cfg_get_str_array(o, "certfp", fp, CFG_MAX_OPER_CERTFPS, &nfp, errbuf, errbufsz, fn)) return -1;
                for (int j = 0; j < nfp; j++) {
                    if (norm_certfp(fp[j], op->certfp[j]) != 0) {
                        snprintf(errbuf, errbufsz, "operators[%d].certfp: \"%s\" is not a SHA-256 fingerprint (64 hex characters; colons are fine)", i, fp[j]);
                        return -1;
                    }
                }
                op->n_certfp = nfp;
            }
            if (op->password[0] && op->password_hash[0]) {
                snprintf(errbuf, errbufsz, "operators[%d] takes password or password_hash, not both", i);
                return -1;
            }
            if (!op->password[0] && !op->password_hash[0] && op->n_certfp == 0) { /* certfp alone is a login: the certificate is the credential */
                snprintf(errbuf, errbufsz, "operators[%d] requires exactly one of password or password_hash (or a certfp)", i);
                return -1;
            }
            snprintf(fn, sizeof fn, "operators[%d].hosts", i);
            if (cfg_get_str_array(o, "hosts", op->hosts, CFG_MAX_HOSTS_PER_OPER, &op->n_hosts, errbuf, errbufsz, fn)) return -1;
            if (op->n_hosts == 0) {
                snprintf(errbuf, errbufsz, "operators[%d] requires at least one hosts mask (use \"*@*\" to allow from anywhere)", i);
                return -1;
            }
            {
                char pv[16][CFG_STR];
                int npv = 0;
                snprintf(fn, sizeof fn, "operators[%d].privileges", i);
                if (cfg_get_str_array(o, "privileges", pv, 16, &npv, errbuf, errbufsz, fn)) return -1;
                op->privs = 0;
                for (int j = 0; j < npv; j++) {
                    int found = 0;
                    for (size_t k = 0; k < N_OPER_PRIV_NAMES; k++)
                        if (strcasecmp(pv[j], OPER_PRIV_NAMES[k].name) == 0) { op->privs |= OPER_PRIV_NAMES[k].bit; found = 1; }
                    if (found && strcasecmp(pv[j], "accounts") == 0)
                        log_warn("config", "operators[%d].privileges: \"accounts\" is ignored -- NickServ admin commands are for [nickserv] admins in services.toml", i);
                    if (!found) {
                        snprintf(errbuf, errbufsz, "operators[%d].privileges: unknown privilege '%s' (kill, kline, sa, host, wallops, rehash, die, link, override, auspex, immune, all)", i, pv[j]);
                        return -1;
                    }
                }
                /* privileges = [] is an explicit "none of the restricted commands" -- distinct from the key being absent (everything). */
                if (tx_get(o, "privileges") && npv == 0) op->privs = 0x100u; /* only the unrestricted commands */
            }
            snprintf(fn, sizeof fn, "operators[%d].modes", i);
            if (cfg_get_str(o, "modes", "", op->modes, sizeof op->modes, errbuf, errbufsz, fn)) return -1;
            if (norm_oper_modes(op->modes, fn, errbuf, errbufsz)) return -1;
            if (tx_get(o, "modes") && !op->modes[0]) snprintf(op->modes, sizeof op->modes, "+"); /* modes = "+o": just o, not the default */
            for (int j = 0; j < op->n_hosts; j++) {
                if (!op->hosts[j][0] || strpbrk(op->hosts[j], " \t\r\n")) {
                    snprintf(errbuf, errbufsz, "operators[%d].hosts[%d] must be a non-empty mask with no whitespace", i, j);
                    return -1;
                }
            }
            out->n_operators++;
        }
    }

    {
        int e;
        toml_node_t *adm = cfg_get_section(raw, "admin", errbuf, errbufsz, &e);
        if (e) return -1;
        if (cfg_get_str(adm, "location1", "", out->admin.location1, CFG_STR, errbuf, errbufsz, "admin.location1")) return -1;
        if (cfg_get_str(adm, "location2", "", out->admin.location2, CFG_STR, errbuf, errbufsz, "admin.location2")) return -1;
        if (cfg_get_str(adm, "email", "", out->admin.email, CFG_STR, errbuf, errbufsz, "admin.email")) return -1;
    }

    /* [[vhosts]] */
    if (tx_get(raw, "vhosts")) {
        toml_node_t *arr = tx_array(raw, "vhosts");
        if (!arr) { snprintf(errbuf, errbufsz, "[[vhosts]] must be an array of tables"); return -1; }
        int cnt = tx_len(arr);
        for (int i = 0; i < cnt; i++) {
            toml_node_t *v = tx_at(arr, i, TOML_TABLE);
            if (!v) { snprintf(errbuf, errbufsz, "vhosts[%d] must be a table", i); return -1; }
            if (i >= CFG_MAX_VHOSTS) { snprintf(errbuf, errbufsz, "too many [[vhosts]] entries (max %d)", CFG_MAX_VHOSTS); return -1; }
            CFG_NEXT(out->vhosts, i, errbuf, errbufsz);
            cfg_vhost_t *vh = &out->vhosts[i];
            char fn[64];
            snprintf(fn, sizeof fn, "vhosts[%d].host", i);
            if (cfg_get_str(v, "host", "", vh->host, CFG_STR, errbuf, errbufsz, fn)) return -1;
            if (!vh->host[0] || strpbrk(vh->host, " \t\r\n")) {
                snprintf(errbuf, errbufsz, "vhosts[%d].host must be a non-empty hostname with no whitespace", i);
                return -1;
            }
            snprintf(fn, sizeof fn, "vhosts[%d].allowed_hosts", i);
            if (cfg_get_str_array(v, "allowed_hosts", vh->allowed_hosts, CFG_MAX_HOSTS_PER_VHOST, &vh->n_allowed_hosts, errbuf, errbufsz, fn)) return -1;
            for (int j = 0; j < vh->n_allowed_hosts; j++) {
                if (!vh->allowed_hosts[j][0] || strpbrk(vh->allowed_hosts[j], " \t\r\n")) {
                    snprintf(errbuf, errbufsz, "vhosts[%d].allowed_hosts[%d] must be a non-empty mask with no whitespace", i, j);
                    return -1;
                }
            }
            snprintf(fn, sizeof fn, "vhosts[%d].accounts", i);
            if (cfg_get_str_array(v, "accounts", vh->accounts, CFG_MAX_ACCOUNTS_PER_VHOST, &vh->n_accounts, errbuf, errbufsz, fn)) return -1;
            for (int j = 0; j < vh->n_accounts; j++) {
                if (!irc_valid_user(vh->accounts[j], 30)) {
                    snprintf(errbuf, errbufsz, "vhosts[%d].accounts[%d] must be an account name (letters, digits and the usual nick characters)", i, j);
                    return -1;
                }
            }
            snprintf(fn, sizeof fn, "vhosts[%d].password", i);
            if (cfg_get_str(v, "password", "", vh->password, CFG_STR, errbuf, errbufsz, fn)) return -1;
            if (strpbrk(vh->password, " \t\r\n")) { /* it is typed as a command parameter */
                snprintf(errbuf, errbufsz, "vhosts[%d].password must not contain whitespace", i);
                return -1;
            }
            snprintf(fn, sizeof fn, "vhosts[%d].password_hash", i);
            if (cfg_get_str(v, "password_hash", "", vh->password_hash, CFG_STR, errbuf, errbufsz, fn)) return -1;
            if (vh->password[0] && vh->password_hash[0]) {
                snprintf(errbuf, errbufsz, "vhosts[%d] takes password or password_hash, not both", i);
                return -1;
            }
            if (vh->password_hash[0] && strncmp(vh->password_hash, "scrypt$", 7) != 0) {
                snprintf(errbuf, errbufsz, "vhosts[%d].password_hash must be a string from `sekurircd --hash-password` (scrypt$...)", i);
                return -1;
            }
            out->n_vhosts++;
        }
    }

    /* [[classes]] */
    if (tx_get(raw, "classes")) {
        toml_node_t *arr = tx_array(raw, "classes");
        if (!arr) { snprintf(errbuf, errbufsz, "[[classes]] must be an array of tables"); return -1; }
        int cnt = tx_len(arr);
        for (int i = 0; i < cnt; i++) {
            toml_node_t *t = tx_at(arr, i, TOML_TABLE);
            if (!t) { snprintf(errbuf, errbufsz, "classes[%d] must be a table", i); return -1; }
            if (i >= CFG_MAX_CLASSES) { snprintf(errbuf, errbufsz, "too many [[classes]] entries (max %d)", CFG_MAX_CLASSES); return -1; }
            CFG_NEXT(out->classes, i, errbuf, errbufsz);
            cfg_class_t *cc = &out->classes[i];
            char fn[64];
            snprintf(fn, sizeof fn, "classes[%d].name", i);
            if (cfg_get_str(t, "name", "", cc->name, CFG_STR, errbuf, errbufsz, fn)) return -1;
            snprintf(fn, sizeof fn, "classes[%d].hosts", i);
            if (cfg_get_str_array(t, "hosts", cc->hosts, CFG_MAX_HOSTS_PER_WEBIRC, &cc->n_hosts, errbuf, errbufsz, fn)) return -1;
            snprintf(fn, sizeof fn, "classes[%d].max_clients", i);
            if (cfg_get_int(t, "max_clients", 0, &cc->max_clients, errbuf, errbufsz, fn)) return -1;
            snprintf(fn, sizeof fn, "classes[%d].max_per_ip", i);
            if (cfg_get_int(t, "max_per_ip", 0, &cc->max_per_ip, errbuf, errbufsz, fn)) return -1;
            snprintf(fn, sizeof fn, "classes[%d].sendq_max", i);
            if (cfg_get_int(t, "sendq_max", 0, &cc->sendq_max, errbuf, errbufsz, fn)) return -1;
            snprintf(fn, sizeof fn, "classes[%d].flood_max_msgs", i);
            if (cfg_get_int(t, "flood_max_msgs", 0, &cc->flood_max_msgs, errbuf, errbufsz, fn)) return -1;
            snprintf(fn, sizeof fn, "classes[%d].flood_window", i);
            if (cfg_get_double(t, "flood_window", 0, &cc->flood_window, errbuf, errbufsz, fn)) return -1;
            {
                char scope[16];
                snprintf(fn, sizeof fn, "classes[%d].scope", i);
                if (cfg_get_str(t, "scope", "local", scope, sizeof scope, errbuf, errbufsz, fn)) return -1;
                if (strcasecmp(scope, "local") != 0 && strcasecmp(scope, "global") != 0) {
                    snprintf(errbuf, errbufsz, "classes[%d].scope must be \"local\" or \"global\"", i);
                    return -1;
                }
                cc->global = strcasecmp(scope, "global") == 0;
            }
            if (!cc->name[0] || cc->n_hosts < 1) {
                snprintf(errbuf, errbufsz, "classes[%d] needs a name and at least one hosts glob", i);
                return -1;
            }
            NORM_MASKS(cc->hosts, cc->n_hosts, "[[classes]] hosts");
            if (cc->max_clients < 0 || cc->max_per_ip < 0 || cc->flood_max_msgs < 0 || cc->flood_window < 0 ||
                cc->sendq_max < 0 || (cc->sendq_max > 0 && (cc->sendq_max < 4096 || cc->sendq_max > (16 << 20)))) {
                snprintf(errbuf, errbufsz, "classes[%d]: limits must be >= 0 (sendq_max 4096-16777216)", i);
                return -1;
            }
            out->n_classes++;
        }
    }

    /* [[webirc]] */
    if (tx_get(raw, "webirc")) {
        toml_node_t *arr = tx_array(raw, "webirc");
        if (!arr) { snprintf(errbuf, errbufsz, "[[webirc]] must be an array of tables"); return -1; }
        int cnt = tx_len(arr);
        for (int i = 0; i < cnt; i++) {
            toml_node_t *w = tx_at(arr, i, TOML_TABLE);
            if (!w) { snprintf(errbuf, errbufsz, "webirc[%d] must be a table", i); return -1; }
            if (i >= CFG_MAX_WEBIRC) { snprintf(errbuf, errbufsz, "too many [[webirc]] entries (max %d)", CFG_MAX_WEBIRC); return -1; }
            CFG_NEXT(out->webirc, i, errbuf, errbufsz);
            cfg_webirc_t *wi = &out->webirc[i];
            char fn[64];
            snprintf(fn, sizeof fn, "webirc[%d].name", i);
            if (cfg_get_str(w, "name", "", wi->name, CFG_STR, errbuf, errbufsz, fn)) return -1;
            snprintf(fn, sizeof fn, "webirc[%d].password", i);
            if (cfg_get_str(w, "password", "", wi->password, CFG_STR, errbuf, errbufsz, fn)) return -1;
            snprintf(fn, sizeof fn, "webirc[%d].hosts", i);
            if (cfg_get_str_array(w, "hosts", wi->hosts, CFG_MAX_HOSTS_PER_WEBIRC, &wi->n_hosts, errbuf, errbufsz, fn)) return -1;
            NORM_MASKS(wi->hosts, wi->n_hosts, "[[webirc]] hosts");
            if (!wi->password[0] || strpbrk(wi->password, " \t\r\n")) {
                snprintf(errbuf, errbufsz, "webirc[%d].password must be non-empty with no whitespace", i);
                return -1;
            }
            if (wi->n_hosts < 1) { /* a gateway with no source restriction would let anyone who learns the password spoof IPs */
                snprintf(errbuf, errbufsz, "webirc[%d].hosts is required (the gateway's IP globs)", i);
                return -1;
            }
            out->n_webirc++;
        }
    }

    /* [channels] */
    {
        int e;
        toml_node_t *chan = cfg_get_section(raw, "channels", errbuf, errbufsz, &e);
        if (e) return -1;
        if (cfg_get_bool(chan, "restrict_creation", 0, &out->channels.restrict_creation, errbuf, errbufsz, "channels.restrict_creation")) return -1;
        if (cfg_get_str_array(chan, "allowed_channels", out->channels.allowed_channels, CFG_MAX_ALLOWED_CHANNELS, &out->channels.n_allowed_channels, errbuf, errbufsz, "channels.allowed_channels")) return -1;
        if (cfg_get_str(chan, "default_modes", "nt", out->channels.default_modes, sizeof out->channels.default_modes, errbuf, errbufsz, "channels.default_modes")) return -1;
        for (const char *c = out->channels.default_modes; *c; c++) {
            if (!strchr(CHAN_FLAG_MODES, *c)) {
                snprintf(errbuf, errbufsz, "channels.default_modes: '%c' is not a valid argument-free channel mode (allowed: imnpstz)", *c);
                return -1;
            }
        }
        if (cfg_get_str_array(chan, "auto_join", out->channels.auto_join, CFG_MAX_AUTO_JOIN, &out->channels.n_auto_join, errbuf, errbufsz, "channels.auto_join")) return -1;
        for (int i = 0; i < out->channels.n_auto_join; i++) {
            if (!irc_valid_channel(out->channels.auto_join[i], 50)) {
                snprintf(errbuf, errbufsz, "channels.auto_join: '%s' is not a valid channel name", out->channels.auto_join[i]);
                return -1;
            }
        }
    }

    /* [limits] */
    {
        int e;
        toml_node_t *lim = cfg_get_section(raw, "limits", errbuf, errbufsz, &e);
        if (e) return -1;
        cfg_limits_t *l = &out->limits;
        static const struct { const char *key; int lo, hi; size_t off; } LIM[] = {
            {"channels_per_user", 1, 500, offsetof(cfg_limits_t, channels_per_user)},
            {"max_list_size", 1, 500, offsetof(cfg_limits_t, max_list_size)},
            {"topic_length", 1, 307, offsetof(cfg_limits_t, topic_length)},
            {"kick_length", 1, 300, offsetof(cfg_limits_t, kick_length)},
            {"away_length", 1, 399, offsetof(cfg_limits_t, away_length)},
            {"channel_length", 10, 50, offsetof(cfg_limits_t, channel_length)},
            {"monitor_entries", 1, 500, offsetof(cfg_limits_t, monitor_entries)},
            {"silence_entries", 1, 100, offsetof(cfg_limits_t, silence_entries)},
            {"whowas_entries", 0, CFG_WHOWAS_MAX, offsetof(cfg_limits_t, whowas_entries)},
            {"modes_per_command", 1, 12, offsetof(cfg_limits_t, modes_per_command)},
            {"registration_timeout", 5, 600, offsetof(cfg_limits_t, registration_timeout)},
        };
        for (size_t k = 0; k < sizeof LIM / sizeof LIM[0]; k++) {
            int *f = (int *)((char *)l + LIM[k].off);
            char fn[48];
            snprintf(fn, sizeof fn, "limits.%s", LIM[k].key);
            if (cfg_get_int(lim, LIM[k].key, *f, f, errbuf, errbufsz, fn)) return -1;
            if (*f < LIM[k].lo || *f > LIM[k].hi) {
                snprintf(errbuf, errbufsz, "limits.%s must be in %d-%d", LIM[k].key, LIM[k].lo, LIM[k].hi);
                return -1;
            }
        }
    }

    /* [privacy] */
    {
        int e;
        toml_node_t *pv = cfg_get_section(raw, "privacy", errbuf, errbufsz, &e);
        if (e) return -1;
        cfg_privacy_t *p = &out->privacy;
        if (cfg_get_bool(pv, "hide_links", 0, &p->hide_links, errbuf, errbufsz, "privacy.hide_links")) return -1;
        if (cfg_get_str(pv, "hide_server_name", "", p->hide_server_name, CFG_STR, errbuf, errbufsz, "privacy.hide_server_name")) return -1;
        if (p->hide_server_name[0] && (strpbrk(p->hide_server_name, " \t:") || !strchr(p->hide_server_name, '.'))) {
            snprintf(errbuf, errbufsz, "privacy.hide_server_name must look like a server name: a dot, no spaces (e.g. \"*.example.net\")");
            return -1;
        }
        if (cfg_get_bool(pv, "hide_idle", 0, &p->hide_idle, errbuf, errbufsz, "privacy.hide_idle")) return -1;
        if (cfg_get_bool(pv, "hide_part_quit_reasons", 0, &p->hide_part_quit_reasons, errbuf, errbufsz, "privacy.hide_part_quit_reasons")) return -1;
        if (cfg_get_bool(pv, "names_members_only", 0, &p->names_members_only, errbuf, errbufsz, "privacy.names_members_only")) return -1;
    }

    /* [metadata] */
    {
        int e;
        toml_node_t *md = cfg_get_section(raw, "metadata", errbuf, errbufsz, &e);
        if (e) return -1;
        if (cfg_get_bool(md, "enabled", 0, &out->metadata.enabled, errbuf, errbufsz, "metadata.enabled")) return -1;
        cfg_metadata_t *m = &out->metadata;
        if (!md || !tx_get(md, "allowed_extensions")) { /* pictures only: not svg or pdf, which can carry scripts */
            static const char *const DEF[] = {"png", "jpg", "jpeg", "gif", "webp"};
            for (size_t i = 0; i < sizeof DEF / sizeof DEF[0]; i++) snprintf(m->allowed_extensions[m->n_allowed_extensions++], CFG_STR, "%s", DEF[i]);
        } else if (cfg_get_str_array(md, "allowed_extensions", m->allowed_extensions, CFG_MAX_AVATAR_EXTS, &m->n_allowed_extensions, errbuf, errbufsz, "metadata.allowed_extensions")) return -1;
        for (int i = 0; i < m->n_allowed_extensions; i++) {
            char *x = m->allowed_extensions[i];
            if (x[0] == '.') memmove(x, x + 1, strlen(x)); /* ".png" is fine too */
            size_t n = strspn(x, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789");
            if (!n || x[n] || n > 10) {
                snprintf(errbuf, errbufsz, "metadata.allowed_extensions: entry %d is not a file extension (letters and digits, at most 10, e.g. \"png\")", i + 1);
                return -1;
            }
        }
    }

    /* [dnsbl] */
    {
        int e;
        toml_node_t *dns = cfg_get_section(raw, "dnsbl", errbuf, errbufsz, &e);
        if (e) return -1;
        if (cfg_get_str_array(dns, "zones", out->dnsbl.zones, CFG_MAX_DNSBL_ZONES, &out->dnsbl.n_zones, errbuf, errbufsz, "dnsbl.zones")) return -1;
        for (int i = 0; i < out->dnsbl.n_zones; i++)
            if (!out->dnsbl.zones[i][0]) { snprintf(errbuf, errbufsz, "dnsbl.zones must be an array of non-empty zone-hostname strings"); return -1; }
        if (cfg_get_bool(dns, "enabled", 0, &out->dnsbl.enabled, errbuf, errbufsz, "dnsbl.enabled")) return -1;
        if (cfg_get_double(dns, "timeout", 5.0, &out->dnsbl.timeout, errbuf, errbufsz, "dnsbl.timeout")) return -1;
        if (cfg_get_str(dns, "action", "kline", out->dnsbl.action, sizeof out->dnsbl.action, errbuf, errbufsz, "dnsbl.action")) return -1;
        if (cfg_get_str(dns, "kline_duration", "1d", out->dnsbl.kline_duration, sizeof out->dnsbl.kline_duration, errbuf, errbufsz, "dnsbl.kline_duration")) return -1;
        if (cfg_get_str(dns, "lookup_url", "", out->dnsbl.lookup_url, CFG_PATH, errbuf, errbufsz, "dnsbl.lookup_url")) return -1;
        if (out->dnsbl.enabled && out->dnsbl.n_zones == 0) {
            snprintf(errbuf, errbufsz, "dnsbl.enabled is true but dnsbl.zones is empty -- add at least one zone");
            return -1;
        }
        if (out->dnsbl.timeout <= 0) { snprintf(errbuf, errbufsz, "dnsbl.timeout must be > 0"); return -1; }
        if (strcmp(out->dnsbl.action, "kline") != 0 && strcmp(out->dnsbl.action, "reject") != 0) {
            snprintf(errbuf, errbufsz, "dnsbl.action must be \"kline\" or \"reject\"");
            return -1;
        }
        if (out->dnsbl.kline_duration[0] && irc_parse_duration(out->dnsbl.kline_duration) < 0) {
            snprintf(errbuf, errbufsz, "dnsbl.kline_duration \"%s\" is not a valid duration (e.g. \"1d\", \"12h\", \"30m\", or a number of seconds)", out->dnsbl.kline_duration);
            return -1;
        }
    }

    /* [spam] */
    {
        int e;
        toml_node_t *sp = cfg_get_section(raw, "spam", errbuf, errbufsz, &e);
        if (e) return -1;
        if (parse_spam(sp, out, errbuf, errbufsz)) return -1;
    }

    /* [websocket] */
    {
        int e;
        toml_node_t *w = cfg_get_section(raw, "websocket", errbuf, errbufsz, &e);
        if (e) return -1;
        if (cfg_get_bool(w, "enabled", 0, &out->websocket.enabled, errbuf, errbufsz, "websocket.enabled")) return -1;
        if (cfg_get_int(w, "port", 8080, &out->websocket.port, errbuf, errbufsz, "websocket.port")) return -1;
        if (cfg_get_bool(w, "tls", 0, &out->websocket.tls, errbuf, errbufsz, "websocket.tls")) return -1;
        if (cfg_get_bool(w, "request_client_cert", 0, &out->websocket.request_client_cert, errbuf, errbufsz, "websocket.request_client_cert")) return -1;
        if (cfg_get_str_array(w, "trusted_proxies", out->websocket.trusted_proxies, CFG_MAX_HOSTS_PER_WEBIRC, &out->websocket.n_trusted_proxies, errbuf, errbufsz, "websocket.trusted_proxies")) return -1;
        NORM_MASKS(out->websocket.trusted_proxies, out->websocket.n_trusted_proxies, "[websocket] trusted_proxies");
        if (cfg_get_str_array(w, "allowed_origins", out->websocket.allowed_origins, CFG_MAX_HOSTS_PER_WEBIRC, &out->websocket.n_allowed_origins, errbuf, errbufsz, "websocket.allowed_origins")) return -1;
        if (out->websocket.enabled && (out->websocket.port < 1 || out->websocket.port > 65535)) {
            snprintf(errbuf, errbufsz, "websocket.port must be in 1-65535");
            return -1;
        }
    }

    /* [tls] */
    {
        int e;
        toml_node_t *t = cfg_get_section(raw, "tls", errbuf, errbufsz, &e);
        if (e) return -1;
        if (cfg_get_bool(t, "enabled", 0, &out->tls.enabled, errbuf, errbufsz, "tls.enabled")) return -1;
        if (cfg_get_int(t, "port", 6697, &out->tls.port, errbuf, errbufsz, "tls.port")) return -1;
        if (cfg_get_str(t, "cert_file", "", out->tls.cert_file, CFG_PATH, errbuf, errbufsz, "tls.cert_file")) return -1;
        if (cfg_get_str(t, "key_file", "", out->tls.key_file, CFG_PATH, errbuf, errbufsz, "tls.key_file")) return -1;
        if (cfg_get_bool(t, "request_client_cert", 1, &out->tls.request_client_cert, errbuf, errbufsz, "tls.request_client_cert")) return -1;
        /* IRCv3 STS (Strict Transport Security): tells a plaintext client to
         * switch to the TLS port and remember to for this many seconds. 0 (the
         * default) means don't advertise it -- most deployments either only
         * offer plaintext, or want an explicit opt-in before telling clients
         * to pin a redirect. */
        if (cfg_get_int(t, "sts_duration", 0, &out->tls.sts_duration, errbuf, errbufsz, "tls.sts_duration")) return -1;
        if (out->tls.sts_duration < 0) { snprintf(errbuf, errbufsz, "tls.sts_duration must be >= 0"); return -1; }
        if (out->tls.port < 1 || out->tls.port > 65535) { snprintf(errbuf, errbufsz, "tls.port must be in 1-65535"); return -1; }
        if (cfg_get_port_array(t, "extra_ports", out->tls.extra_ports, &out->tls.n_extra_ports, errbuf, errbufsz, "tls.extra_ports")) return -1;
        if (out->tls.enabled && !(out->tls.cert_file[0] && out->tls.key_file[0])) {
            snprintf(errbuf, errbufsz, "tls.enabled is true but tls.cert_file/tls.key_file are not both set");
            return -1;
        }
    }
    /* Checked here, not in the [websocket] block above: that block runs before [tls] is parsed. */
    if (out->websocket.enabled && out->websocket.tls && !out->tls.enabled) {
        snprintf(errbuf, errbufsz, "websocket.tls needs [tls] enabled (it reuses that certificate)");
        return -1;
    }

    /* [links] */
    {
        int e;
        toml_node_t *lk = cfg_get_section(raw, "links", errbuf, errbufsz, &e);
        if (e) return -1;
        if (cfg_get_bool(lk, "enabled", 0, &out->links.enabled, errbuf, errbufsz, "links.enabled")) return -1;
        if (cfg_get_str(lk, "mode", "hub", out->links.mode, sizeof out->links.mode, errbuf, errbufsz, "links.mode")) return -1;
        if (cfg_get_bool(lk, "autoconnect", 1, &out->links.autoconnect, errbuf, errbufsz, "links.autoconnect")) return -1;
        if (cfg_get_bool(lk, "accept_global_classes", 1, &out->links.accept_global_classes, errbuf, errbufsz, "links.accept_global_classes")) return -1;
        if (cfg_get_str(lk, "bind", "0.0.0.0", out->links.bind, CFG_STR, errbuf, errbufsz, "links.bind")) return -1;
        if (cfg_get_str(lk, "bind6", "::", out->links.bind6, CFG_STR, errbuf, errbufsz, "links.bind6")) return -1;
        if (cfg_get_int(lk, "port", 7000, &out->links.port, errbuf, errbufsz, "links.port")) return -1;
        if (cfg_get_bool(lk, "tls", 0, &out->links.tls, errbuf, errbufsz, "links.tls")) return -1;
        if (cfg_get_bool(lk, "tls_insecure_skip_verify", 0, &out->links.tls_insecure_skip_verify, errbuf, errbufsz, "links.tls_insecure_skip_verify")) return -1;
        if (cfg_get_double(lk, "ping_interval", 60.0, &out->links.ping_interval, errbuf, errbufsz, "links.ping_interval")) return -1;
        if (cfg_get_double(lk, "ping_timeout", 180.0, &out->links.ping_timeout, errbuf, errbufsz, "links.ping_timeout")) return -1;
        if (cfg_get_int(lk, "max_line_length", 8192, &out->links.max_line_length, errbuf, errbufsz, "links.max_line_length")) return -1;
        if (cfg_get_double(lk, "reconnect_delay", 5.0, &out->links.reconnect_delay, errbuf, errbufsz, "links.reconnect_delay")) return -1;
        if (cfg_get_double(lk, "reconnect_delay_max", 300.0, &out->links.reconnect_delay_max, errbuf, errbufsz, "links.reconnect_delay_max")) return -1;

        if (lk && tx_get(lk, "peers")) {
            toml_node_t *arr = tx_array(lk, "peers");
            if (!arr) { snprintf(errbuf, errbufsz, "[[links.peers]] must be an array of tables"); return -1; }
            int cnt = tx_len(arr);
            for (int i = 0; i < cnt; i++) {
                toml_node_t *pe = tx_at(arr, i, TOML_TABLE);
                if (!pe) { snprintf(errbuf, errbufsz, "links.peers[%d] must be a table", i); return -1; }
                if (i >= CFG_MAX_LINK_PEERS) { snprintf(errbuf, errbufsz, "too many [[links.peers]] entries (max %d)", CFG_MAX_LINK_PEERS); return -1; }
                CFG_NEXT(out->links.peers, i, errbuf, errbufsz);
                cfg_link_peer_t *p = &out->links.peers[i];
                char fn[64];
                snprintf(fn, sizeof fn, "links.peers[%d].name", i);
                if (cfg_get_str(pe, "name", "", p->name, CFG_STR, errbuf, errbufsz, fn)) return -1;
                snprintf(fn, sizeof fn, "links.peers[%d].password", i);
                if (cfg_get_str(pe, "password", "", p->password, CFG_STR, errbuf, errbufsz, fn)) return -1;
                snprintf(fn, sizeof fn, "links.peers[%d].password_hash", i);
                if (cfg_get_str(pe, "password_hash", "", p->password_hash, CFG_STR, errbuf, errbufsz, fn)) return -1;
                snprintf(fn, sizeof fn, "links.peers[%d].fingerprint", i);
                char fp[CFG_STR];
                if (cfg_get_str(pe, "fingerprint", "", fp, sizeof fp, errbuf, errbufsz, fn)) return -1;
                if (fp[0] && crypto_parse_fingerprint(fp, p->fingerprint, sizeof p->fingerprint) != 0) {
                    snprintf(errbuf, errbufsz, "%s must be the certificate's SHA-256 fingerprint: 64 hex digits, ':' and a \"sha256:\" prefix allowed", fn);
                    return -1;
                }
                if (p->fingerprint[0] && !out->links.tls) {
                    snprintf(errbuf, errbufsz, "%s needs [links] tls = true (a certificate only exists on a TLS link)", fn);
                    return -1;
                }
                snprintf(fn, sizeof fn, "links.peers[%d].host", i);
                if (cfg_get_str(pe, "host", "", p->host, CFG_STR, errbuf, errbufsz, fn)) return -1;
                snprintf(fn, sizeof fn, "links.peers[%d].port", i);
                if (cfg_get_int(pe, "port", 0, &p->port, errbuf, errbufsz, fn)) return -1;
                snprintf(fn, sizeof fn, "links.peers[%d].allowed_ips", i);
                if (cfg_get_str_array(pe, "allowed_ips", p->allowed_ips, CFG_MAX_LINK_ALLOWED_IPS, &p->n_allowed_ips, errbuf, errbufsz, fn)) return -1;
                NORM_MASKS(p->allowed_ips, p->n_allowed_ips, "[[links.peers]] allowed_ips");

                {   /* which servers may appear behind this peer (see netsync.c's introduces_ok) */
                    int leaf = 0;
                    snprintf(fn, sizeof fn, "links.peers[%d].leaf", i);
                    if (cfg_get_bool(pe, "leaf", 0, &leaf, errbuf, errbufsz, fn)) return -1;
                    snprintf(fn, sizeof fn, "links.peers[%d].introduces", i);
                    if (cfg_get_str_array(pe, "introduces", p->introduces, CFG_MAX_INTRODUCES, &p->n_introduces, errbuf, errbufsz, fn)) return -1;
                    if (leaf && tx_get(pe, "introduces")) {
                        snprintf(errbuf, errbufsz, "links.peers[%d]: leaf = true already means nothing may link behind it -- drop introduces (or leaf)", i);
                        return -1;
                    }
                    for (int j = 0; j < p->n_introduces; j++)
                        if (!p->introduces[j][0] || strpbrk(p->introduces[j], " \t,:")) {
                            snprintf(errbuf, errbufsz, "links.peers[%d].introduces: \"%s\" is not a server-name glob (like \"*.eu.example.net\")", i, p->introduces[j]);
                            return -1;
                        }
                    p->introduces_set = leaf || tx_get(pe, "introduces") != NULL;
                }

                {   /* what this peer's opers may do (the hub states it; see netsync.c's OPERSCOPE) */
                    char sc[16];
                    snprintf(fn, sizeof fn, "links.peers[%d].oper_scope", i);
                    if (cfg_get_str(pe, "oper_scope", "global", sc, sizeof sc, errbuf, errbufsz, fn)) return -1;
                    if (strcasecmp(sc, "global") != 0 && strcasecmp(sc, "local") != 0) {
                        snprintf(errbuf, errbufsz, "%s must be \"global\" or \"local\"", fn);
                        return -1;
                    }
                    p->oper_local = strcasecmp(sc, "local") == 0;
                    char dv[16][CFG_STR];
                    int ndv = 0;
                    snprintf(fn, sizeof fn, "links.peers[%d].oper_deny", i);
                    if (cfg_get_str_array(pe, "oper_deny", dv, 16, &ndv, errbuf, errbufsz, fn)) return -1;
                    for (int j = 0; j < ndv; j++) {
                        int found = 0;
                        for (size_t k = 0; k < N_OPER_PRIV_NAMES; k++)
                            if (OPER_PRIV_NAMES[k].bit && strcasecmp(dv[j], OPER_PRIV_NAMES[k].name) == 0) { p->oper_deny |= OPER_PRIV_NAMES[k].bit; found = 1; }
                        if (!found) {
                            snprintf(errbuf, errbufsz, "%s: unknown privilege '%s' (kill, kline, sa, host, wallops, rehash, die, link, override, auspex, immune, all)", fn, dv[j]);
                            return -1;
                        }
                    }
                }
                if (!p->name[0] || strpbrk(p->name, " \t\r\n")) {
                    snprintf(errbuf, errbufsz, "links.peers[%d].name must be non-empty with no whitespace", i);
                    return -1;
                }
                if (p->password[0] && strpbrk(p->password, " \t\r\n")) {
                    snprintf(errbuf, errbufsz, "links.peers[%d].password must not contain whitespace", i);
                    return -1;
                }
                if (p->host[0]) {
                    if (p->password_hash[0] || (!p->password[0] && !p->fingerprint[0])) {
                        snprintf(errbuf, errbufsz, "links.peers[%d] has host set (leaf-role) and must use a plain password (it sends it), "
                                                   "not password_hash -- or only a fingerprint", i);
                        return -1;
                    }
                    if (p->n_allowed_ips) {
                        snprintf(errbuf, errbufsz, "links.peers[%d] has host set (leaf-role) -- allowed_ips only applies to a hub-role peer it accepts from", i);
                        return -1;
                    }
                    if (p->oper_local || p->oper_deny) {
                        snprintf(errbuf, errbufsz, "links.peers[%d] has host set (leaf-role) -- oper_scope and oper_deny go on the hub's block for that leaf, the one without host", i);
                        return -1;
                    }
                } else if (p->password[0] && p->password_hash[0]) {
                    snprintf(errbuf, errbufsz, "links.peers[%d] takes password or password_hash, not both", i);
                    return -1;
                } else if (!p->password[0] && !p->password_hash[0] && !p->fingerprint[0]) {
                    snprintf(errbuf, errbufsz, "links.peers[%d] requires password, password_hash or fingerprint", i);
                    return -1;
                }
                out->links.n_peers++;
            }
        }

        if (out->links.enabled) {
            if (strcmp(out->links.mode, "hub") != 0 && strcmp(out->links.mode, "leaf") != 0 && strcmp(out->links.mode, "both") != 0) {
                snprintf(errbuf, errbufsz, "links.mode must be \"hub\", \"leaf\" or \"both\""); return -1;
            }
            if (out->links.port < 1 || out->links.port > 65535) { snprintf(errbuf, errbufsz, "links.port must be in 1-65535"); return -1; }
            if (out->links.ping_interval <= 0) { snprintf(errbuf, errbufsz, "links.ping_interval must be > 0"); return -1; }
            if (out->links.ping_timeout <= out->links.ping_interval) { snprintf(errbuf, errbufsz, "links.ping_timeout must be greater than links.ping_interval"); return -1; }
            if (out->links.max_line_length < 1) { snprintf(errbuf, errbufsz, "links.max_line_length must be >= 1"); return -1; }
            /* link.c's rbuf/sbuf are fixed LINK_BUF-byte arrays (link.h), not
             * malloc'd to fit this value -- a larger configured limit would
             * silently never take effect (every line still cut off at 8192),
             * so reject it loudly instead. */
            if (out->links.max_line_length > 8192) {
                snprintf(errbuf, errbufsz, "links.max_line_length must be <= 8192 (link.h's LINK_BUF)");
                return -1;
            }
            if (out->links.tls && strcmp(out->links.mode, "leaf") != 0 && !out->tls.enabled) {
                snprintf(errbuf, errbufsz, "links.tls requires [tls] enabled (a hub-mode link reuses the client-facing TLS certificate)");
                return -1;
            }
            if (strcmp(out->links.mode, "hub") == 0) {
                int have_hub_peer = 0;
                for (int i = 0; i < out->links.n_peers; i++) {
                    if (out->links.peers[i].host[0]) {
                        snprintf(errbuf, errbufsz, "links.mode is \"hub\" but peer '%s' sets host -- a hub never dials out", out->links.peers[i].name);
                        return -1;
                    }
                    have_hub_peer = 1;
                }
                if (!have_hub_peer) {
                    snprintf(errbuf, errbufsz, "links.mode is \"hub\" but no [[links.peers]] entry accepts an incoming leaf");
                    return -1;
                }
            } else if (strcmp(out->links.mode, "both") == 0) {
                int accepts = 0;
                for (int i = 0; i < out->links.n_peers; i++) {
                    const cfg_link_peer_t *p = &out->links.peers[i];
                    if (p->host[0] && (p->port < 1 || p->port > 65535)) { snprintf(errbuf, errbufsz, "links.peers[%d].port must be in 1-65535", i); return -1; }
                    if (!p->host[0]) accepts++;
                }
                if (out->links.n_peers < 1) { snprintf(errbuf, errbufsz, "links.mode is \"both\" but no [[links.peers]] are configured"); return -1; }
                (void)accepts;
            } else {
                if (out->links.n_peers != 1) {
                    snprintf(errbuf, errbufsz, "links.mode is \"leaf\" but requires exactly one [[links.peers]] entry (its uplink)");
                    return -1;
                }
                cfg_link_peer_t *up = &out->links.peers[0];
                if (!up->host[0]) { snprintf(errbuf, errbufsz, "links.peers[0].host is required in leaf mode"); return -1; }
                if (up->port < 1 || up->port > 65535) { snprintf(errbuf, errbufsz, "links.peers[0].port must be in 1-65535"); return -1; }
            }
        }
    }

    /* [accounts] */
    {
        int e;
        toml_node_t *acc = cfg_get_section(raw, "accounts", errbuf, errbufsz, &e);
        if (e) return -1;
        if (cfg_get_bool(acc, "enabled", 0, &out->accounts.enabled, errbuf, errbufsz, "accounts.enabled")) return -1;
        if (cfg_get_str(acc, "store_file", "accounts.json", out->accounts.store_file, CFG_PATH, errbuf, errbufsz, "accounts.store_file")) return -1;
        if (cfg_get_int(acc, "max_accounts", 10000, &out->accounts.max_accounts, errbuf, errbufsz, "accounts.max_accounts")) return -1;
        if (cfg_get_str(acc, "email_command", "", out->accounts.email_command, CFG_PATH, errbuf, errbufsz, "accounts.email_command")) return -1;
        if (cfg_get_bool(acc, "enforce_nicks", 0, &out->accounts.enforce_nicks, errbuf, errbufsz, "accounts.enforce_nicks")) return -1;
        if (cfg_get_int(acc, "enforce_grace", 30, &out->accounts.enforce_grace, errbuf, errbufsz, "accounts.enforce_grace")) return -1;
        if (out->accounts.enforce_grace < 5 || out->accounts.enforce_grace > 600) {
            snprintf(errbuf, errbufsz, "accounts.enforce_grace must be in 5-600");
            return -1;
        }
        if (out->accounts.max_accounts < 0) {
            snprintf(errbuf, errbufsz, "accounts.max_accounts must be >= 0 (0 = unlimited)");
            return -1;
        }
    }

    /* [debug_channel] */
    {
        int e;
        toml_node_t *dbg = cfg_get_section(raw, "debug_channel", errbuf, errbufsz, &e);
        if (e) return -1;
        if (cfg_get_bool(dbg, "enabled", 0, &out->debug_channel.enabled, errbuf, errbufsz, "debug_channel.enabled")) return -1;
        if (cfg_get_str(dbg, "name", "#server-debug", out->debug_channel.name, CFG_STR, errbuf, errbufsz, "debug_channel.name")) return -1;
        char lvl[16];
        if (cfg_get_str(dbg, "min_level", "WARNING", lvl, sizeof lvl, errbuf, errbufsz, "debug_channel.min_level")) return -1;
        for (char *c = lvl; *c; c++) *c = (char)toupper((unsigned char)*c);
        if (!is_valid_level(lvl)) {
            snprintf(errbuf, errbufsz, "debug_channel.min_level must be one of CRITICAL, DEBUG, ERROR, INFO, WARNING");
            return -1;
        }
        snprintf(out->debug_channel.min_level, sizeof out->debug_channel.min_level, "%s", lvl);
        if (out->debug_channel.enabled && !irc_valid_channel(out->debug_channel.name, 50)) {
            snprintf(errbuf, errbufsz, "debug_channel.name: '%s' is not a valid channel name", out->debug_channel.name);
            return -1;
        }
        if (cfg_get_int(dbg, "stats_interval", 0, &out->debug_channel.stats_interval, errbuf, errbufsz, "debug_channel.stats_interval")) return -1;
        if (cfg_get_str(dbg, "chanserv_pidfile", "", out->debug_channel.chanserv_pidfile, CFG_PATH, errbuf, errbufsz, "debug_channel.chanserv_pidfile")) return -1;
    }

    return 0;
}

/* --- Protection bundle ----------------------------------------------------------
 *
 * config/protection.toml groups every abuse-protection knob in one file. Its
 * [connection] / [flood] / [spam] sections overlay the matching
 * [security] / [spam] keys of sekurircd.toml (only the keys it sets), and
 * [blacklist] / [scanner] / [exempt] are read into cfg.protection. Absent file
 * = nothing overlaid, and a legacy [dnsbl] section keeps working. */

static int check_ban_action(const char *field, const char *v, char *errbuf, size_t errbufsz) {
    if (strcmp(v, "zline") && strcmp(v, "kline") && strcmp(v, "reject")) {
        snprintf(errbuf, errbufsz, "%s must be \"zline\", \"kline\" or \"reject\"", field);
        return -1;
    }
    return 0;
}

static int check_duration(const char *field, const char *v, char *errbuf, size_t errbufsz) {
    if (v[0] && irc_parse_duration(v) < 0) {
        snprintf(errbuf, errbufsz, "%s \"%s\" is not a valid duration (e.g. \"1d\", \"12h\", \"30m\", or a number of seconds)", field, v);
        return -1;
    }
    return 0;
}

static int parse_bl_zones(toml_node_t *bl, cfg_protection_t *p, char *errbuf, size_t errbufsz) {
    if (!bl || !tx_get(bl, "zone")) return 0;
    toml_node_t *arr = tx_array(bl, "zone");
    if (!arr) { snprintf(errbuf, errbufsz, "[[blacklist.zone]] must be an array of tables"); return -1; }
    int cnt = tx_len(arr);
    if (cnt > CFG_MAX_BLACKLISTS) { snprintf(errbuf, errbufsz, "at most %d [[blacklist.zone]] entries are supported", CFG_MAX_BLACKLISTS); return -1; }
    for (int i = 0; i < cnt; i++) {
        toml_node_t *t = tx_at(arr, i, TOML_TABLE);
        cfg_blacklist_t *z = &p->blacklists[p->n_blacklists];
        char type[16], replies[CFG_MAX_BL_REPLIES][CFG_STR];
        int nrep = 0;
        if (cfg_get_str(t, "name", "", z->zone, CFG_STR, errbuf, errbufsz, "blacklist.zone.name")) return -1;
        if (!z->zone[0]) { snprintf(errbuf, errbufsz, "every [[blacklist.zone]] needs a non-empty name"); return -1; }
        if (cfg_get_str(t, "type", "reply", type, sizeof type, errbuf, errbufsz, "blacklist.zone.type")) return -1;
        if (strcmp(type, "reply") && strcmp(type, "bitmask")) {
            snprintf(errbuf, errbufsz, "blacklist.zone.type must be \"reply\" or \"bitmask\" (zone %s)", z->zone);
            return -1;
        }
        z->bitmask = strcmp(type, "bitmask") == 0;
        if (cfg_get_bool(t, "ban_unknown", 1, &z->ban_unknown, errbuf, errbufsz, "blacklist.zone.ban_unknown")) return -1;
        if (cfg_get_str(t, "reason", "Proxy/Drone detected (%t)", z->reason, CFG_STR, errbuf, errbufsz, "blacklist.zone.reason")) return -1;
        if (cfg_get_str_array(t, "replies", replies, CFG_MAX_BL_REPLIES, &nrep, errbuf, errbufsz, "blacklist.zone.replies")) return -1;
        for (int r = 0; r < nrep; r++) {
            char *colon = strchr(replies[r], ':');
            int code = colon ? atoi(replies[r]) : 0;
            if (!colon || code < 0 || code > 255) {
                snprintf(errbuf, errbufsz, "blacklist.zone.replies entries look like \"<0-255>:<text>\" (zone %s: \"%s\")", z->zone, replies[r]);
                return -1;
            }
            z->replies[z->n_replies].code = code;
            snprintf(z->replies[z->n_replies].text, CFG_STR, "%s", colon + 1);
            z->n_replies++;
        }
        p->n_blacklists++;
    }
    return 0;
}

static int parse_scanner(toml_node_t *sc, cfg_protection_t *p, char *errbuf, size_t errbufsz) {
    char dflt_a[sizeof p->scan_action], dflt_d[sizeof p->scan_ban_duration], dflt_r[CFG_STR];
    snprintf(dflt_a, sizeof dflt_a, "%s", p->scan_action);
    snprintf(dflt_d, sizeof dflt_d, "%s", p->scan_ban_duration);
    snprintf(dflt_r, sizeof dflt_r, "%s", p->scan_reason);
    if (cfg_get_bool(sc, "enabled", 0, &p->scan_enabled, errbuf, errbufsz, "scanner.enabled")) return -1;
    if (cfg_get_str(sc, "action", dflt_a, p->scan_action, sizeof p->scan_action, errbuf, errbufsz, "scanner.action")) return -1;
    if (cfg_get_str(sc, "ban_duration", dflt_d, p->scan_ban_duration, sizeof p->scan_ban_duration, errbuf, errbufsz, "scanner.ban_duration")) return -1;
    if (cfg_get_str(sc, "reason", dflt_r, p->scan_reason, CFG_STR, errbuf, errbufsz, "scanner.reason")) return -1;
    if (cfg_get_double(sc, "timeout", p->scan_timeout, &p->scan_timeout, errbuf, errbufsz, "scanner.timeout")) return -1;
    if (cfg_get_int(sc, "max_read", p->scan_max_read, &p->scan_max_read, errbuf, errbufsz, "scanner.max_read")) return -1;
    if (cfg_get_int(sc, "max_concurrent", p->scan_max_concurrent, &p->scan_max_concurrent, errbuf, errbufsz, "scanner.max_concurrent")) return -1;
    if (cfg_get_str(sc, "bind", "", p->scan_bind, sizeof p->scan_bind, errbuf, errbufsz, "scanner.bind")) return -1;
    if (cfg_get_duration(sc, "negcache", 0, &p->scan_negcache, errbuf, errbufsz, "scanner.negcache")) return -1;
    if (cfg_get_bool(sc, "log_all_scans", 0, &p->scan_log_all, errbuf, errbufsz, "scanner.log_all_scans")) return -1;

    char protos[CFG_MAX_SCAN_PROTOCOLS][CFG_STR];
    int np = 0;
    if (cfg_get_str_array(sc, "protocols", protos, CFG_MAX_SCAN_PROTOCOLS, &np, errbuf, errbufsz, "scanner.protocols")) return -1;
    for (int i = 0; i < np; i++) {
        char *colon = strchr(protos[i], ':');
        int port = colon ? atoi(colon + 1) : 0;
        if (colon) *colon = '\0';
        int type = config_scan_proto_parse(protos[i]);
        if (!colon || !type || port < 1 || port > 65535) {
            snprintf(errbuf, errbufsz, "scanner.protocols entries look like \"socks5:1080\" -- type is http, httppost, socks4 or socks5, port 1-65535");
            return -1;
        }
        p->protocols[p->n_protocols].type = type;
        p->protocols[p->n_protocols].port = port;
        p->n_protocols++;
    }

    toml_node_t *tg = sc ? tx_table(sc, "target") : NULL;
    if (cfg_get_str(tg, "ip", "", p->target_ip, sizeof p->target_ip, errbuf, errbufsz, "scanner.target.ip")) return -1;
    if (cfg_get_int(tg, "port", p->target_port, &p->target_port, errbuf, errbufsz, "scanner.target.port")) return -1;
    if (cfg_get_str_array(tg, "strings", p->target_strings, CFG_MAX_TARGET_STRINGS, &p->n_target_strings, errbuf, errbufsz, "scanner.target.strings")) return -1;
    if (p->n_target_strings == 0) {
        /* What this ircd itself sends first (net.c's connect banner), plus the
         * two refusals a relayed scan connection can hit instead. */
        static const char *DEF[] = {"*** Looking up your hostname", "ERROR :Closing Link", "ERROR :Too many connections"};
        for (int i = 0; i < 3; i++) snprintf(p->target_strings[i], CFG_STR, "%s", DEF[i]);
        p->n_target_strings = 3;
    }
    for (int i = 0; i < p->n_target_strings; i++)
        if (!p->target_strings[i][0] || strlen(p->target_strings[i]) > 200) {
            snprintf(errbuf, errbufsz, "scanner.target.strings entries must be 1-200 characters");
            return -1;
        }

    if (p->scan_timeout <= 0) { snprintf(errbuf, errbufsz, "scanner.timeout must be > 0"); return -1; }
    if (p->scan_max_read < 64 || p->scan_max_read > 65536) { snprintf(errbuf, errbufsz, "scanner.max_read must be 64-65536"); return -1; }
    if (p->scan_max_concurrent > 4096) { snprintf(errbuf, errbufsz, "scanner.max_concurrent must be <= 4096"); return -1; }
    if (p->scan_max_concurrent < 1) { snprintf(errbuf, errbufsz, "scanner.max_concurrent must be >= 1"); return -1; }
    if (p->target_port < 1 || p->target_port > 65535) { snprintf(errbuf, errbufsz, "scanner.target.port must be in 1-65535"); return -1; }
    if (check_ban_action("scanner.action", p->scan_action, errbuf, errbufsz)) return -1;
    if (check_duration("scanner.ban_duration", p->scan_ban_duration, errbuf, errbufsz)) return -1;
    struct in_addr ia;
    if (p->scan_bind[0] && inet_pton(AF_INET, p->scan_bind, &ia) != 1) { snprintf(errbuf, errbufsz, "scanner.bind must be an IPv4 address"); return -1; }
    if (p->scan_enabled) {
        if (p->n_protocols == 0) { snprintf(errbuf, errbufsz, "scanner.enabled is true but scanner.protocols is empty"); return -1; }
        if (inet_pton(AF_INET, p->target_ip, &ia) != 1) {
            snprintf(errbuf, errbufsz, "scanner.enabled is true but scanner.target.ip is not set to an IPv4 address -- it must be this server's PUBLIC address, reachable from the internet");
            return -1;
        }
    }
    return 0;
}

/* Overlays a parsed protection file onto `out`. */
static int apply_protection(toml_node_t *raw, config_t *out, char *errbuf, size_t errbufsz) {
    cfg_security_t *sec = &out->security;
    cfg_protection_t *p = &out->protection;
    int e;

    toml_node_t *ex = cfg_get_section(raw, "exempt", errbuf, errbufsz, &e);
    if (e) return -1;
    if (cfg_get_str_array(ex, "ips", p->exempt, CFG_MAX_EXEMPTS, &p->n_exempt, errbuf, errbufsz, "exempt.ips")) return -1;
    NORM_MASKS(p->exempt, p->n_exempt, "[protection] exempt");

    toml_node_t *cn = cfg_get_section(raw, "connection", errbuf, errbufsz, &e);
    if (e) return -1;
    char dur[sizeof sec->connect_flood_kline_duration];
    snprintf(dur, sizeof dur, "%s", sec->connect_flood_kline_duration);
    if (cfg_get_int(cn, "max_connections", sec->max_connections, &sec->max_connections, errbuf, errbufsz, "connection.max_connections")) return -1;
    if (cfg_get_int(cn, "max_connections_per_ip", sec->max_connections_per_ip, &sec->max_connections_per_ip, errbuf, errbufsz, "connection.max_connections_per_ip")) return -1;
    if (cfg_get_int(cn, "connect_flood_max", sec->connect_flood_max, &sec->connect_flood_max, errbuf, errbufsz, "connection.connect_flood_max")) return -1;
    if (cfg_get_double(cn, "connect_flood_window", sec->connect_flood_window, &sec->connect_flood_window, errbuf, errbufsz, "connection.connect_flood_window")) return -1;
    if (cfg_get_str(cn, "connect_flood_ban_duration", dur, sec->connect_flood_kline_duration, sizeof sec->connect_flood_kline_duration, errbuf, errbufsz, "connection.connect_flood_ban_duration")) return -1;
    if (cfg_get_int(cn, "new_users_per_minute", sec->new_users_per_minute, &sec->new_users_per_minute, errbuf, errbufsz, "connection.new_users_per_minute")) return -1;
    if (cfg_get_duration(cn, "new_users_startup_grace", sec->new_users_startup_grace, &sec->new_users_startup_grace, errbuf, errbufsz, "connection.new_users_startup_grace")) return -1;
    if (sec->new_users_per_minute < 0) { snprintf(errbuf, errbufsz, "connection.new_users_per_minute must be >= 0 (0 = off)"); return -1; }
    if (sec->max_connections < 0) { snprintf(errbuf, errbufsz, "connection.max_connections must be >= 0 (0 = unlimited)"); return -1; }
    if (sec->max_connections_per_ip < 0) { snprintf(errbuf, errbufsz, "connection.max_connections_per_ip must be >= 0 (0 = unlimited)"); return -1; }
    if (check_duration("connection.connect_flood_ban_duration", sec->connect_flood_kline_duration, errbuf, errbufsz)) return -1;

    toml_node_t *fl = cfg_get_section(raw, "flood", errbuf, errbufsz, &e);
    if (e) return -1;
    if (cfg_get_int(fl, "max_msgs", sec->flood_max_msgs, &sec->flood_max_msgs, errbuf, errbufsz, "flood.max_msgs")) return -1;
    if (cfg_get_double(fl, "window", sec->flood_window, &sec->flood_window, errbuf, errbufsz, "flood.window")) return -1;
    if (sec->flood_max_msgs < 1) { snprintf(errbuf, errbufsz, "flood.max_msgs must be >= 1"); return -1; }
    if (sec->flood_window <= 0) { snprintf(errbuf, errbufsz, "flood.window must be > 0"); return -1; }
    if (parse_cmd_limits(fl, "flood", sec, errbuf, errbufsz)) return -1;

    toml_node_t *sp = cfg_get_section(raw, "spam", errbuf, errbufsz, &e);
    if (e) return -1;
    if (sp && parse_spam(sp, out, errbuf, errbufsz)) return -1;

    toml_node_t *bl = cfg_get_section(raw, "blacklist", errbuf, errbufsz, &e);
    if (e) return -1;
    if (bl) {
        p->bl_configured = 1;
        char dflt_a[sizeof p->bl_action], dflt_d[sizeof p->bl_ban_duration];
        snprintf(dflt_a, sizeof dflt_a, "%s", p->bl_action);
        snprintf(dflt_d, sizeof dflt_d, "%s", p->bl_ban_duration);
        if (cfg_get_bool(bl, "enabled", 1, &p->bl_enabled, errbuf, errbufsz, "blacklist.enabled")) return -1;
        if (cfg_get_double(bl, "timeout", p->bl_timeout, &p->bl_timeout, errbuf, errbufsz, "blacklist.timeout")) return -1;
        if (cfg_get_str(bl, "action", dflt_a, p->bl_action, sizeof p->bl_action, errbuf, errbufsz, "blacklist.action")) return -1;
        if (cfg_get_str(bl, "ban_duration", dflt_d, p->bl_ban_duration, sizeof p->bl_ban_duration, errbuf, errbufsz, "blacklist.ban_duration")) return -1;
        if (parse_bl_zones(bl, p, errbuf, errbufsz)) return -1;
        if (p->bl_timeout <= 0) { snprintf(errbuf, errbufsz, "blacklist.timeout must be > 0"); return -1; }
        if (check_ban_action("blacklist.action", p->bl_action, errbuf, errbufsz)) return -1;
        if (check_duration("blacklist.ban_duration", p->bl_ban_duration, errbuf, errbufsz)) return -1;
        if (p->bl_enabled && p->n_blacklists == 0) {
            snprintf(errbuf, errbufsz, "blacklist.enabled is true but there is no [[blacklist.zone]] -- add at least one");
            return -1;
        }
    }
    toml_node_t *sc = cfg_get_section(raw, "scanner", errbuf, errbufsz, &e);
    if (e) return -1;
    if (sc && parse_scanner(sc, p, errbuf, errbufsz)) return -1;
    return 0;
}

/* Legacy [dnsbl] -> one blacklist entry per zone, when the bundle configures none. */
static void protection_legacy_dnsbl(config_t *out) {
    cfg_protection_t *p = &out->protection;
    if (p->bl_configured || p->n_blacklists > 0 || !out->dnsbl.enabled) return;
    p->bl_enabled = 1;
    p->bl_legacy = 1;
    p->bl_timeout = out->dnsbl.timeout;
    /* [dnsbl] "kline" has always meant a Z-line (IP-only pre-registration ban). */
    snprintf(p->bl_action, sizeof p->bl_action, "%s", strcmp(out->dnsbl.action, "kline") == 0 ? "zline" : "reject");
    snprintf(p->bl_ban_duration, sizeof p->bl_ban_duration, "%s", out->dnsbl.kline_duration);
    for (int i = 0; i < out->dnsbl.n_zones && i < CFG_MAX_BLACKLISTS; i++) {
        cfg_blacklist_t *z = &p->blacklists[p->n_blacklists++];
        snprintf(z->zone, CFG_STR, "%s", out->dnsbl.zones[i]);
        z->ban_unknown = 1;
        if (out->dnsbl.lookup_url[0]) {
            /* {ip} -> %i, and any literal '%' doubled would need escaping; a URL rarely has one. */
            char url[CFG_PATH]; size_t o = 0;
            for (const char *c = out->dnsbl.lookup_url; *c && o + 3 < sizeof url; c++) {
                if (strncmp(c, "{ip}", 4) == 0) { url[o++] = '%'; url[o++] = 'i'; c += 3; }
                else if (*c == '%') { url[o++] = '%'; url[o++] = '%'; if (o + 3 >= sizeof url) break; } /* literal %: protection_expand would treat %i/%t as placeholders */
                else url[o++] = *c;
            }
            url[o] = '\0';
            snprintf(z->reason, CFG_STR, "Proxy/Drone detected (%%t). Check %s for details.", url);
        } else {
            snprintf(z->reason, CFG_STR, "Proxy/Drone detected (%%t)");
        }
    }
}

static int load_protection_file(config_t *out, char *errbuf, size_t errbufsz) {
    char path[CFG_PATH];
    if (config_protection_path(out, path, sizeof path)) {
        FILE *fp = fopen(path, "rb");
        if (fp) { /* a missing file is fine: enabling the bundle is "copy the template" */
            toml_result_t res = toml_parse_file(fp);
            fclose(fp);
            if (!res.ok) {
                snprintf(errbuf, errbufsz, "invalid TOML in %s: %s", path, res.errmsg);
                toml_free(res);
                return -1;
            }
            out->protection.loaded = 1;
            int rc = apply_protection(&res.toptab, out, errbuf, errbufsz);
            if (rc) {
                char msg[512];
                snprintf(msg, sizeof msg, "%s: %s", path, errbuf);
                snprintf(errbuf, errbufsz, "%s", msg);
            }
            toml_free(res);
            if (rc) return -1;
        }
    }
    protection_legacy_dnsbl(out);
    return 0;
}

/* An extra port that another listener already wants would just fail to bind at start and on every rehash: refuse it here
 * with the name of the clash. (Only extras are checked against the main ports -- the main ones keep working as before.) */
static int check_listener_ports(const config_t *c, char *errbuf, size_t errbufsz) {
    struct { int port; const char *what; } o[] = {{c->server.port, "server.port"},
                                                  {c->tls.enabled ? c->tls.port : 0, "tls.port"},
                                                  {c->websocket.enabled ? c->websocket.port : 0, "websocket.port"}};
    int hub = c->links.enabled && strcmp(c->links.mode, "leaf") != 0;
    int links_clash = hub && (strcmp(c->links.bind, c->server.bind) == 0 || strcmp(c->links.bind, "0.0.0.0") == 0 ||
                              strcmp(c->server.bind, "0.0.0.0") == 0); /* links.bind is its own address: only a shared one can collide */
    for (int k = 0; k < 2; k++) { /* 0: [server] extra_ports, 1: [tls] extra_ports (ignored while TLS is off) */
        const int *ex = k ? c->tls.extra_ports : c->server.extra_ports;
        int n = k ? (c->tls.enabled ? c->tls.n_extra_ports : 0) : c->server.n_extra_ports;
        const char *field = k ? "tls.extra_ports" : "server.extra_ports";
        for (int i = 0; i < n; i++) {
            for (size_t j = 0; j < sizeof o / sizeof *o; j++)
                if (o[j].port == ex[i]) { snprintf(errbuf, errbufsz, "%s: port %d is already %s", field, ex[i], o[j].what); return -1; }
            if (links_clash && c->links.port == ex[i]) { snprintf(errbuf, errbufsz, "%s: port %d is already links.port", field, ex[i]); return -1; }
            for (int j = 0; k && j < c->server.n_extra_ports; j++)
                if (c->server.extra_ports[j] == ex[i]) { snprintf(errbuf, errbufsz, "port %d is in both server.extra_ports and tls.extra_ports", ex[i]); return -1; }
        }
    }
    return 0;
}

/* --- include = [file names or globs] ---------------------------------------------------------------------------------------
 * The main file may name other files (globs, relative to its own directory) that hold more [sections] and [[tables]]: a few
 * hundred [[operators]] or [[classes]] need not live in one file. They are appended to the main text before it is parsed, so a
 * section may appear in only one of the files, and each included file must start with a [header] (anything above one would
 * land in the last table of the file before it). An include inside an included file is ignored. */

typedef struct { char file[CFG_PATH]; int first_line, n_lines; } cfg_seg_t;

static char *slurp_file(const char *path, size_t *len) {
    FILE *fp = fopen(path, "rb");
    if (!fp) return NULL;
    fseek(fp, 0, SEEK_END);
    long n = ftell(fp);
    fseek(fp, 0, SEEK_SET);
    if (n < 0 || n > (16 << 20)) { fclose(fp); return NULL; }
    char *buf = malloc((size_t)n + 2);
    if (!buf) { fclose(fp); return NULL; }
    size_t rd = fread(buf, 1, (size_t)n, fp);
    fclose(fp);
    buf[rd] = '\0';
    *len = rd;
    return buf;
}

static int count_lines(const char *t, size_t len) {
    int n = 0;
    for (size_t i = 0; i < len; i++) if (t[i] == '\n') n++;
    return n + (len && t[len - 1] != '\n');
}

/* "invalid TOML in <file> line N: ..." when the parser's message carries a line number inside one of the segments. */
static void toml_error_text(const char *msg, const cfg_seg_t *segs, int nsegs, char *errbuf, size_t errbufsz) {
    const char *l = strstr(msg, "line ");
    int line = l ? atoi(l + 5) : 0;
    for (int i = 0; i < nsegs && line > 0; i++)
        if (line >= segs[i].first_line && line <= segs[i].first_line + segs[i].n_lines) { /* <=: the parser may name the line after a bad one */
            snprintf(errbuf, errbufsz, "invalid TOML in %s (line %d of it): %s", segs[i].file, line - segs[i].first_line + 1, msg);
            return;
        }
    snprintf(errbuf, errbufsz, "invalid TOML in %s: %s", segs[0].file, msg);
}

/* The main file at `resolved`, plus whatever its include names, parsed. On success *text is the combined text (free it after
 * toml_free(*res)); on failure errbuf says why and nothing is left allocated. */
static int parse_with_includes(const char *resolved, char **text, toml_result_t *res, char *errbuf, size_t errbufsz) {
    size_t len = 0;
    char *main_text = slurp_file(resolved, &len);
    if (!main_text) { snprintf(errbuf, errbufsz, "config file not found: %s", resolved); return -1; }
    cfg_seg_t segs[CFG_MAX_INCLUDES + 1];
    int nsegs = 1;
    snprintf(segs[0].file, sizeof segs[0].file, "%s", resolved);
    segs[0].first_line = 1;
    segs[0].n_lines = count_lines(main_text, len);

    *res = toml_parse(main_text, (int)len);
    if (!res->ok) { toml_error_text(res->errmsg, segs, nsegs, errbuf, errbufsz); toml_free(*res); free(main_text); return -1; }

    toml_node_t *inc = tx_array(&res->toptab, "include");
    if (!inc && tx_get(&res->toptab, "include")) { snprintf(errbuf, errbufsz, "include must be a list of file names or globs"); toml_free(*res); free(main_text); return -1; }
    int ninc = tx_len(inc);
    if (ninc == 0) { *text = main_text; return 0; }

    char pats[CFG_MAX_INCLUDES][CFG_PATH];
    if (ninc > CFG_MAX_INCLUDES) { snprintf(errbuf, errbufsz, "include names too many files (max %d)", CFG_MAX_INCLUDES); toml_free(*res); free(main_text); return -1; }
    for (int i = 0; i < ninc; i++) {
        toml_node_t *e = tx_at(inc, i, TOML_STRING);
        if (!e) { snprintf(errbuf, errbufsz, "include must be a list of file names or globs"); toml_free(*res); free(main_text); return -1; }
        snprintf(pats[i], sizeof pats[i], "%s", e->u.s);
    }
    toml_free(*res);

    char dir[CFG_PATH];
    snprintf(dir, sizeof dir, "%s", resolved);
    char *slash = strrchr(dir, '/');
    if (slash) *slash = '\0'; else snprintf(dir, sizeof dir, ".");

    size_t cap = len + 1, used = len;
    char *all = realloc(main_text, cap + 1);
    if (!all) { free(main_text); snprintf(errbuf, errbufsz, "out of memory"); return -1; }
    int next_line = segs[0].n_lines + 1;
    for (int i = 0; i < ninc; i++) {
        char pat[CFG_PATH * 2];
        if (pats[i][0] == '/') snprintf(pat, sizeof pat, "%s", pats[i]); else snprintf(pat, sizeof pat, "%s/%s", dir, pats[i]);
        glob_t g;
        int rc = glob(pat, 0, NULL, &g);
        if (rc != 0) {
            globfree(&g);
            if (rc == GLOB_NOMATCH && strpbrk(pats[i], "*?[")) continue; /* a glob that matches nothing is fine: an empty conf.d */
            snprintf(errbuf, errbufsz, "include \"%s\": no such file", pats[i]);
            free(all);
            return -1;
        }
        for (size_t k = 0; k < g.gl_pathc; k++) {
            if (nsegs > CFG_MAX_INCLUDES) { snprintf(errbuf, errbufsz, "include names too many files (max %d)", CFG_MAX_INCLUDES); globfree(&g); free(all); return -1; }
            size_t flen = 0;
            char *ft = slurp_file(g.gl_pathv[k], &flen);
            if (!ft) { snprintf(errbuf, errbufsz, "include: cannot read %s", g.gl_pathv[k]); globfree(&g); free(all); return -1; }
            const char *first = ft;
            for (;;) { /* the first line that is not blank or a comment */
                while (*first == ' ' || *first == '\t' || *first == '\r' || *first == '\n') first++;
                if (*first != '#') break;
                while (*first && *first != '\n') first++;
            }
            if (*first && *first != '[') {
                snprintf(errbuf, errbufsz, "%s: an included file must start with a [section] or [[table]] header (a setting above one would belong to the file before it)", g.gl_pathv[k]);
                free(ft); globfree(&g); free(all);
                return -1;
            }
            size_t need = used + flen + 3;
            if (need > cap) {
                char *bigger = realloc(all, need + 1);
                if (!bigger) { free(ft); globfree(&g); free(all); snprintf(errbuf, errbufsz, "out of memory"); return -1; }
                all = bigger;
                cap = need;
            }
            all[used++] = '\n'; /* a file that does not end in a newline must not run into the next */
            memcpy(all + used, ft, flen);
            used += flen;
            all[used++] = '\n';
            all[used] = '\0';
            snprintf(segs[nsegs].file, sizeof segs[nsegs].file, "%s", g.gl_pathv[k]);
            segs[nsegs].first_line = next_line + 1; /* the '\n' above is a line of its own */
            segs[nsegs].n_lines = count_lines(ft, flen);
            next_line = segs[nsegs].first_line + segs[nsegs].n_lines;
            nsegs++;
            free(ft);
        }
        globfree(&g);
    }
    *res = toml_parse(all, (int)used);
    if (!res->ok) { toml_error_text(res->errmsg, segs, nsegs, errbuf, errbufsz); toml_free(*res); free(all); return -1; }
    *text = all;
    return 0;
}

int config_load(const char *path, config_t *out, char *errbuf, size_t errbufsz) {
    char resolved[CFG_PATH];

    if (!path) {
        struct stat st;
        if (stat("config/sekurircd.toml", &st) == 0 && S_ISREG(st.st_mode)) {
            path = "config/sekurircd.toml";
        } else {
            config_defaults(out);
            return 0;
        }
    }

    /* Resolve to an absolute path (best-effort) so config_dir() is stable
     * regardless of the caller's cwd, mirroring Path(path).resolve(). */
    if (path[0] == '/') {
        snprintf(resolved, sizeof resolved, "%s", path);
    } else {
        char cwd[CFG_PATH];
        if (!getcwd(cwd, sizeof cwd)) snprintf(cwd, sizeof cwd, ".");
        snprintf(resolved, sizeof resolved, "%s/%s", cwd, path);
    }

    char *text = NULL;
    toml_result_t res;
    if (parse_with_includes(resolved, &text, &res, errbuf, errbufsz) != 0) return -1;

    int rc = build_config(&res.toptab, resolved, out, errbuf, errbufsz);
    toml_free(res);
    free(text);
    if (rc == 0) rc = check_listener_ports(out, errbuf, errbufsz);
    if (rc == 0) rc = load_protection_file(out, errbuf, errbufsz);
    if (rc != 0) config_free(out); /* build_config started from defaults, so whatever it allocated is ours to drop */
    return rc;
}
