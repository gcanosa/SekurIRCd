/* TOML config loading/validation. Ported from sekurircd/src/sekurircd/config.py --
 * same keys, same defaults, same validation rules and error messages, so the
 * existing config/sekurircd.template.toml (and any deployment's copy of it)
 * loads unchanged. See that file's own comments for the "why" of each knob.
 *
 * Path resolution (unchanged from Python):
 *   [messages] motd, [security] klines_file, [accounts] store_file,
 *   [tls] cert_file/key_file -> resolved against the CONFIG FILE's directory
 *   [logging] directory      -> resolved against the current working directory
 * Both also accept absolute paths, used verbatim.
 *
 * Fixed-size arrays/strings throughout (no malloc) -- a human edits this file
 * by hand, so generous compile-time caps (below) are simpler and safe.
 * ponytail: fixed caps, bump the #defines if a real deployment ever needs more.
 */
#ifndef SEKURIRCD_CONFIG_H
#define SEKURIRCD_CONFIG_H

#include <stddef.h>

#define CFG_STR   256   /* names, network names, single hostnames/nicks */
#define CFG_PATH  512   /* filesystem paths */
#define CFG_MASK  256   /* ident@host / host masks */

#define CFG_MAX_RESERVED_NICKS   64
#define CFG_MAX_OPERATORS        64
#define CFG_MAX_HOSTS_PER_OPER   16
#define CFG_MAX_VHOSTS           64
#define CFG_MAX_WEBIRC           16
#define CFG_MAX_CLASSES          16
#define CFG_MAX_HOSTS_PER_WEBIRC 16
#define CFG_MAX_EXTRA_PORTS 16 /* [server] / [tls] extra_ports: per kind (plain, TLS) */
#define CFG_MAX_HOSTS_PER_VHOST  16
#define CFG_MAX_ACCOUNTS_PER_VHOST 16
#define CFG_MAX_ALLOWED_CHANNELS 64
#define CFG_MAX_AVATAR_EXTS      16
#define CFG_MAX_AUTO_JOIN        32
#define CFG_MAX_DNSBL_ZONES      16
#define CFG_MAX_LINK_PEERS       32
#define CFG_MAX_LINK_ALLOWED_IPS 16
#define CFG_MAX_SCAN_PROTOCOLS   32
#define CFG_MAX_BLACKLISTS       16 /* == WORKER_MAX_ZONES (worker.h) */
#define CFG_MAX_BL_REPLIES       16
#define BL_CODES                 8  /* reply codes kept per zone for one address */
#define CFG_MAX_EXEMPTS          64
#define CFG_MAX_TARGET_STRINGS    8
#define CFG_MAX_CMD_LIMITS        8
#define CFG_MAX_OPER_CERTFPS      4
#define CFG_MAX_INCLUDES          32
#define CFG_MAX_INTRODUCES        16
#define CFG_WHOWAS_MAX            2000 /* hard cap on [limits] whowas_entries (the ring is a fixed array in server_t) */

typedef struct {
    char name[CFG_STR];
    char network[CFG_STR];
    char icon[CFG_STR];   /* draft/ICON: URL of the network's icon, "" = not advertised */
    char version[CFG_STR];
    char sid[4];          /* 3-character server id for linked networks (digit + 2 of [0-9A-Z]); "" = derived from the name */
    char bind[CFG_STR];
    int port;
    int extra_ports[CFG_MAX_EXTRA_PORTS]; /* more plaintext client ports next to `port` (same bind) */
    int n_extra_ports;
    int ipv6;             /* also listen on IPv6 (bind6): every listener gets an IPv6-only twin; off = IPv4 only, as before */
    char bind6[CFG_STR];  /* "::" */
    int ipv6_limit_prefix; /* per-IP limits count an IPv6 client's whole /N (64): one subscriber's block, not one address */
    char proxy_hosts[CFG_MAX_HOSTS_PER_WEBIRC][CFG_MASK]; /* IP globs of trusted PROXY-protocol load balancers */
    int n_proxy_hosts;
} cfg_server_t;

typedef struct {
    int max_line_length;
    int max_params;
    int max_nick_length;
    int flood_max_msgs;
    double flood_window;
    double ping_interval;
    double ping_timeout;
    int host_masking;
    char host_masking_format[CFG_STR];
    int host_masking_token_bytes;
    int host_masking_ip_ranges;   /* {token} of an IP-keyed cloak is "full.r24.r16" (IPv6 /64./48./32): bans can take a range */
    int host_masking_keep_labels; /* trailing real-hostname labels kept verbatim in {suffix}; 0 = never use the real host (old fully-opaque cloak) */
    char host_masking_secret[CFG_STR]; /* HMAC key for the cloak token; "" = a random one is generated at startup (see server_t.cloak_secret) */
    int oper_host_masking;
    int accept_services_opers; /* services may grant oper to a logged-in account (SVSOPER, from [[opers]] in services.toml) */
    char oper_host_format[CFG_STR];
    char klines_file[CFG_PATH];
    char protection_file[CFG_PATH]; /* Protection bundle (config/protection.toml); "" = don't load one */
    char default_user_modes[16];
    char oper_auto_join[CFG_STR];
    char oper_modes[24];  /* letters added on /OPER besides o, e.g. "swW" (no signs) */
    char die_password[CFG_STR];
    char die_password_hash[CFG_STR];
    char restart_password[CFG_STR];
    char restart_password_hash[CFG_STR];
    int max_connections;
    int max_connections_per_ip;
    int connect_flood_max;
    double connect_flood_window;
    char connect_flood_kline_duration[16];
    int new_users_per_minute;     /* [connection]: most newcomers without a login let in per minute; 0 = off */
    long new_users_startup_grace; /* seconds after startup before that limit applies */
    char reserved_nicks[CFG_MAX_RESERVED_NICKS][CFG_STR];
    int n_reserved_nicks;
    int ident_enabled;
    double ident_timeout;
    int rdns_enabled;
    double rdns_timeout;
    /* [flood] command_limits: "<COMMAND> <max>/<seconds>" -- more than `max` of that command in `window` seconds gets
     * RPL_TRYAGAIN instead of being run (opers are never limited). NICK counts only after registration. */
    struct { char name[16]; int max; double window; } cmd_limits[CFG_MAX_CMD_LIMITS];
    int n_cmd_limits;
} cfg_security_t;

typedef struct {
    int enabled;
    char store_file[CFG_PATH];
    int max_accounts;   /* 0 = unlimited; caps self-service /REGISTER growth */
    char email_command[CFG_PATH]; /* run as `cmd <address> <code> <account> <network>` to deliver a verification code; "" = no verification */
    int enforce_nicks;  /* a nick equal to a registered account must IDENTIFY within enforce_grace secs or be renamed Guest#### */
    int enforce_grace;
} cfg_accounts_t;

typedef struct {
    int enabled;
    int port;
    int extra_ports[CFG_MAX_EXTRA_PORTS]; /* more TLS client ports next to `port`; the STS policy still names `port` */
    int n_extra_ports;
    char cert_file[CFG_PATH];
    char key_file[CFG_PATH];
    int request_client_cert; /* ask (never require) a TLS client cert, on by default -- see SASL EXTERNAL */
    int sts_duration; /* seconds; 0 = don't advertise IRCv3 "sts" (STS policy expiry) */
} cfg_tls_t;

/* [websocket]: IRC over WebSocket (RFC 6455) for browser clients. */
typedef struct {
    int enabled;
    int port;
    int tls;                                            /* wss: reuse the [tls] certificate on this port */
    int request_client_cert;                            /* wss: ask for a client cert like [tls] does; off: Chrome fails a WebSocket that is asked */
    char trusted_proxies[CFG_MAX_HOSTS_PER_WEBIRC][CFG_MASK]; /* reverse proxies whose X-Forwarded-For is believed */
    int n_trusted_proxies;
    char allowed_origins[CFG_MAX_HOSTS_PER_WEBIRC][CFG_MASK]; /* Origin globs; empty = any origin */
    int n_allowed_origins;
} cfg_websocket_t;

typedef struct {
    char motd[CFG_PATH];
    char oper_motd[CFG_PATH];
    char rules[CFG_PATH];
    int max_message_length;
    int history_size; /* PRIVMSG/NOTICE lines kept per conversation for CHATHISTORY; 0 = off */
    char history_file[CFG_PATH]; /* "" = memory only; else saved here and reloaded at startup */
    int history_dm;   /* also keep private messages between logged-in accounts */
    int history_events; /* also keep JOIN/PART/QUIT/KICK/MODE/TOPIC/NICK/TAGMSG for draft/event-playback clients */
    int utf8_only;    /* UTF8ONLY: refuse client lines that aren't valid UTF-8 */
    char client_tag_deny[CFG_STR]; /* CLIENTTAGDENY value: client-only tags not relayed ("" = all relayed) */
    char censor_words[32][CFG_STR]; /* words channel mode +G stars out */
    int n_censor_words;
} cfg_messages_t;

typedef struct {
    char name[CFG_STR];
    char password[CFG_STR];
    char password_hash[CFG_STR];
    char hosts[CFG_MAX_HOSTS_PER_OPER][CFG_MASK];
    int n_hosts;
    char modes[24];      /* per-login override of security.oper_modes; "" = use that */
    char certfp[CFG_MAX_OPER_CERTFPS][65]; /* SHA-256 fingerprints (lowercase hex) of TLS client certificates that may use this login; none = no requirement */
    int n_certfp;
    unsigned privs;      /* OPER_PRIV_* bits from `privileges`; 0 = key absent = everything (back-compat) */
} cfg_operator_t;

/* Oper privilege classes -- which groups of oper-only commands a given
 * [[operators]] login may use. See config.c's OPER_PRIV_NAMES and cmd.c's
 * command_priv() for the mapping. */
#define OPER_PRIV_KILL    0x01u /* KILL, CLEARCHAN */
#define OPER_PRIV_KLINE   0x02u /* KLINE/GLINE/ZLINE + UN*, SPAMFILTER, PROTECT */
#define OPER_PRIV_SA      0x04u /* SAJOIN/SAPART/SAMODE/SANICK */
#define OPER_PRIV_HOST    0x08u /* CHGHOST/SETHOST/CHGIDENT/SETIDENT/CHGNAME/USERIP */
#define OPER_PRIV_WALLOPS 0x10u /* WALLOPS/GLOBOPS */
#define OPER_PRIV_REHASH  0x20u /* REHASH */
#define OPER_PRIV_DIE     0x40u /* DIE/RESTART */
#define OPER_PRIV_LINK    0x80u /* SQUIT/CONNECT */
/* 0x100 is config.c's "privileges = []" marker; 0x200 was "accounts" (services decide that now: [nickserv] admins) */
#define OPER_PRIV_OVERRIDE 0x400u /* act past channel rules: +i/+k/+l/+b/+m/+n/+t, kick anyone, MODE without ops, PM past +D/+R/+g/+Z */
#define OPER_PRIV_AUSPEX   0x800u /* see what is hidden: real hosts/IPs, +i users, +p channels, +H opers, idle, keys, TRACE, CLONES */
#define OPER_PRIV_IMMUNE   0x1000u /* exempt from SHUN, spam filters and channel +f/+j limits */
#define OPER_PRIV_ALL     (0xFFu | OPER_PRIV_OVERRIDE | OPER_PRIV_AUSPEX | OPER_PRIV_IMMUNE)

typedef struct {
    char location1[CFG_STR];
    char location2[CFG_STR];
    char email[CFG_STR];
} cfg_admin_t;

/* [[classes]]: per-connection-class limits, chosen by the client's source IP
 * (first matching class wins). A value of 0 means "inherit the global setting". */
typedef struct {
    char name[CFG_STR];
    char hosts[CFG_MAX_HOSTS_PER_WEBIRC][CFG_MASK]; /* IP globs */
    int n_hosts;
    int max_clients;     /* simultaneous connections in this class */
    int max_per_ip;
    int sendq_max;       /* bytes queued for a slow reader before "SendQ exceeded" */
    int flood_max_msgs;
    double flood_window;
    int global;          /* scope = "global": published to every linked server, which applies it to its own connections */
} cfg_class_t;

/* [[webirc]]: a trusted web gateway that may send WEBIRC to override a
 * client's IP/hostname. */
typedef struct {
    char name[CFG_STR];     /* for logs only */
    char password[CFG_STR];
    char hosts[CFG_MAX_HOSTS_PER_WEBIRC][CFG_MASK]; /* IP globs the gateway connects from */
    int n_hosts;
} cfg_webirc_t;

typedef struct {
    char host[CFG_STR];
    char allowed_hosts[CFG_MAX_HOSTS_PER_VHOST][CFG_MASK];
    int n_allowed_hosts;
    char accounts[CFG_MAX_ACCOUNTS_PER_VHOST][CFG_STR]; /* logged-in accounts that may use it, wherever they connect from */
    int n_accounts;
    char password[CFG_STR]; /* "" = none; else /VHOST <host> <password> (opers need none). Alone it opens the vhost to anyone who knows it */
    char password_hash[CFG_STR]; /* the same as a scrypt string (`sekurircd --hash-password`), checked on a worker; password or password_hash, not both */
} cfg_vhost_t;

typedef struct {
    char name[CFG_STR];
    char password[CFG_STR];
    char password_hash[CFG_STR];
    char fingerprint[65]; /* "" or the SHA-256 (lowercase hex) of the peer's TLS certificate: pinned, see link.c */
    char host[CFG_STR];  /* "" = hub-role (accepts); set = leaf-role (dials out) */
    int port;
    char allowed_ips[CFG_MAX_LINK_ALLOWED_IPS][CFG_MASK]; /* hub-role only: IP globs this peer may
                                                             * connect from; empty = any IP (back-compat) */
    int n_allowed_ips;
    int oper_local;          /* hub-role only, oper_scope = "local": that server's opers can't reach past their own server */
    unsigned oper_deny;      /* hub-role only, oper_deny: OPER_PRIV_* bits stripped from that server's opers */
    /* introduces / leaf (either role): the server names that may appear BEHIND this peer (the peer itself always may). Unset =
     * any (as before); leaf = true is an empty list: nothing may. See netsync.c's introduces_ok. */
    int introduces_set;
    char introduces[CFG_MAX_INTRODUCES][CFG_STR];
    int n_introduces;
} cfg_link_peer_t;

typedef struct {
    int enabled;
    char mode[8]; /* "hub" (accept) | "leaf" (dial the one peer) | "both" (accept + dial every peer with a host) */
    char bind[CFG_STR];
    char bind6[CFG_STR]; /* the link listener's IPv6 twin ([server] ipv6), "::" */
    int port;
    int tls;
    int tls_insecure_skip_verify;
    double ping_interval;
    double ping_timeout;
    int max_line_length;
    int accept_global_classes; /* apply the [[classes]] other servers publish (scope = "global" / CLASS ADD GLOBAL); off = only this server's own */
    int autoconnect;     /* dial the configured peers on startup and whenever they drop (default on); off = only on /CONNECT */
    double reconnect_delay;
    double reconnect_delay_max;
    cfg_link_peer_t *peers;   /* n_peers entries, malloc'd by config_load (config_free releases it); at most CFG_MAX_LINK_PEERS */
    int n_peers;
} cfg_links_t;

typedef struct {
    int restrict_creation;
    char allowed_channels[CFG_MAX_ALLOWED_CHANNELS][CFG_STR];
    int n_allowed_channels;
    char default_modes[16];
    char auto_join[CFG_MAX_AUTO_JOIN][CFG_STR];
    int n_auto_join;
} cfg_channels_t;

typedef struct {
    int enabled;
    char zones[CFG_MAX_DNSBL_ZONES][CFG_STR];
    int n_zones;
    double timeout;
    char action[16]; /* "kline" | "reject" */
    char kline_duration[16];
    char lookup_url[CFG_PATH];
} cfg_dnsbl_t;

typedef struct {
    int enabled;                /* master switch for everything in [spam] */
    int exempt_opers;
    int exempt_identified;      /* accounts (+r) skip every check */
    long trust_age;             /* seconds connected before the limits stop applying; 0 = never */
    long new_user_period;       /* seconds a fresh connection can't PM users; 0 = off */
    int max_targets;            /* distinct recipients per window; 0 = off */
    long target_window;         /* seconds */
    int max_repeat;             /* distinct recipients of one identical text per window; 0 = off */
    char limit_action[8];       /* block | warn | kill | zline | hide | shun */
    long zline_duration;        /* seconds; 0 = permanent */
    int filters_enabled;        /* use the regex filters file */
    char filters_file[CFG_PATH];
} cfg_spam_t;

typedef struct {
    int enabled;
    char name[CFG_STR];
    char min_level[16];
    int stats_interval;              /* seconds between periodic stats snotes; 0 = off */
    char chanserv_pidfile[CFG_PATH]; /* "" = don't report chanserv CPU/mem */
} cfg_debug_channel_t;

/* Protection bundle (config/protection.toml). Everything that guards the
 * server against abusive connections lives in that one file: the DNSBL
 * blacklists, the active open-proxy scanner, connection caps, the connect
 * flood throttle, the per-client flood guard and [spam]. The last four are
 * not stored here -- when the file is present it simply overlays the
 * matching cfg.security.* / cfg.spam.* fields, so the rest of the daemon is
 * unchanged. The blacklists and scanner are new state, held below. */
#define SCAN_HTTP     1
#define SCAN_HTTPPOST 2
#define SCAN_SOCKS4   3
#define SCAN_SOCKS5   4

typedef struct { int type; int port; } cfg_scan_proto_t;
typedef struct { int code; char text[CFG_STR]; } cfg_bl_reply_t;
typedef struct {
    char zone[CFG_STR];
    int bitmask;                /* 1: reply codes are bit values; 0: exact last-octet match */
    int ban_unknown;            /* listed with a code not in replies[]: ban anyway? */
    char reason[CFG_STR];       /* %i ip, %t zone, %r matched reply text */
    cfg_bl_reply_t replies[CFG_MAX_BL_REPLIES];
    int n_replies;              /* 0 = any listing bans */
} cfg_blacklist_t;

typedef struct {
    int loaded;                 /* a protection file was found and parsed */
    char exempt[CFG_MAX_EXEMPTS][CFG_MASK]; /* IP globs never scanned or DNSBL-checked */
    int n_exempt;

    int bl_enabled;
    int bl_configured;          /* the bundle file has a [blacklist] section: it overrides legacy [dnsbl] */
    int bl_legacy;              /* zones came from the deprecated [dnsbl] section */
    double bl_timeout;
    char bl_action[16];         /* "zline" | "kline" | "reject" */
    char bl_ban_duration[16];
    cfg_blacklist_t blacklists[CFG_MAX_BLACKLISTS];
    int n_blacklists;

    int scan_enabled;
    char scan_action[16];       /* "zline" | "kline" | "reject" */
    char scan_ban_duration[16];
    char scan_reason[CFG_STR];  /* %i ip, %t protocol, %p port */
    double scan_timeout;
    int scan_max_read;
    int scan_max_concurrent;
    char scan_bind[64];
    long scan_negcache;         /* seconds a clean IP isn't rescanned; 0 = off */
    int scan_log_all;
    char target_ip[64];
    int target_port;
    char target_strings[CFG_MAX_TARGET_STRINGS][CFG_STR];
    int n_target_strings;
    cfg_scan_proto_t protocols[CFG_MAX_SCAN_PROTOCOLS];
    int n_protocols;
} cfg_protection_t;

typedef struct {
    int enabled;
    char directory[CFG_PATH];
    int debug;
    char level[16];
    char file[CFG_STR];
    long max_bytes;
    int backup_count;
    char audit_file[CFG_STR]; /* oper actions, one line each, in `directory`; "" = off */
    int syslog;               /* also send log (and audit) lines to the system log */
} cfg_logging_t;

/* [limits]: sizes that used to be compile-time constants. The defaults are those constants. The ones ISUPPORT advertises
 * (channels_per_user, max_list_size, topic/kick/away/channel_length, monitor/silence entries, modes_per_command) are per
 * server: set them the same on every server of a network so clients see one set of rules. */
typedef struct {
    int channels_per_user;    /* CHANLIMIT */
    int max_list_size;        /* MAXLIST: bans, exceptions and invite exceptions each */
    int topic_length;         /* TOPICLEN */
    int kick_length;          /* KICKLEN */
    int away_length;          /* AWAYLEN */
    int channel_length;       /* CHANNELLEN */
    int monitor_entries;      /* MONITOR */
    int silence_entries;      /* SILENCE */
    int whowas_entries;       /* WHOWAS records kept; 0 = no WHOWAS */
    int modes_per_command;    /* MODES: parameter-taking mode changes in one MODE line */
    int registration_timeout; /* seconds a connection has to finish NICK/USER/CAP before it is dropped */
} cfg_limits_t;

/* [privacy]: what ordinary users may learn about the network. Opers (and a user about themself) still see everything. */
typedef struct {
    int hide_links;                   /* LINKS and MAP show non-opers only this server */
    char hide_server_name[CFG_STR];   /* "" = off; else the name shown instead of any server's real one (WHOIS, WHO, LINKS, MAP, netsplit QUITs) */
    int hide_idle;                    /* WHOIS idle/signon only to the user and opers */
    int hide_part_quit_reasons;       /* PART/QUIT messages dropped on the way to other users */
    int names_members_only;           /* NAMES of a channel you are not in lists nobody */
} cfg_privacy_t;

/* [metadata]: IRCv3 draft/metadata-2, i.e. user avatars (metadata.c). */
typedef struct {
    int enabled;
    char allowed_extensions[CFG_MAX_AVATAR_EXTS][CFG_STR]; /* what an avatar's address may end in, without the dot; none = anything */
    int n_allowed_extensions;
} cfg_metadata_t;

typedef struct {
    cfg_server_t server;
    cfg_security_t security;
    cfg_messages_t messages;
    cfg_logging_t logging;
    cfg_limits_t limits;
    cfg_privacy_t privacy;
    cfg_metadata_t metadata;
    /* The [[tables]] below are heap arrays sized to what the file actually lists (n_* entries, capped at CFG_MAX_*):
     * an inline array for every possible entry made config_t -- and so the server -- over a megabyte. Owned by the
     * config_t that config_load filled in; config_free releases them, and a struct copy moves ownership. */
    cfg_operator_t *operators;
    int n_operators;
    cfg_admin_t admin;
    cfg_vhost_t *vhosts;
    int n_vhosts;
    cfg_webirc_t *webirc;
    int n_webirc;
    cfg_class_t *classes;
    int n_classes;
    cfg_channels_t channels;
    cfg_dnsbl_t dnsbl;
    cfg_spam_t spam;
    cfg_tls_t tls;
    cfg_websocket_t websocket;
    cfg_links_t links;
    cfg_accounts_t accounts;
    cfg_debug_channel_t debug_channel;
    cfg_protection_t protection;
    char path[CFG_PATH]; /* "" = built-in defaults, no file loaded */
} config_t;

/* "kill,sa" <-> OPER_PRIV_* bits (the [[operators]] privilege names); "-" or "" is none, unknown names are skipped. Used for the
 * OPERSCOPE link line, which names privileges instead of sending bit values so versions can differ. */
unsigned oper_priv_from_csv(const char *csv);
void oper_priv_to_csv(unsigned bits, char *out, size_t outsz);

/* Fill `out` with built-in defaults (equivalent to Python's Config()). Overwrites whatever `out` held: free it first. */
void config_defaults(config_t *out);
/* Release the heap arrays of a config_t that config_load filled in (it frees them itself when it fails). */
void config_free(config_t *cfg);

/* Load from `path`. If `path` is NULL, falls back to "config/sekurircd.toml"
 * in the CWD if it exists, else built-in defaults (config_defaults). Returns
 * 0 on success, -1 on error with a message in `errbuf`. */
int config_load(const char *path, config_t *out, char *errbuf, size_t errbufsz);

/* Path helpers -- apply the resolution rules documented above. */
void config_motd_path(const config_t *cfg, char *out, size_t outsz);
void config_bot_motd_path(const config_t *cfg, char *out, size_t outsz);
void config_smotd_path(const config_t *cfg, char *out, size_t outsz);
void config_oper_motd_path(const config_t *cfg, char *out, size_t outsz);
void config_rules_path(const config_t *cfg, char *out, size_t outsz);
/* Returns 1 and fills `out`, or 0 (out untouched) if klines_file is empty. */
struct log_config;
void config_log_cfg(const config_t *cfg, struct log_config *out); /* [logging] as log_init takes it */
int config_klines_path(const config_t *cfg, char *out, size_t outsz);
/* classes.json (the classes CLASS ADD made), next to the config file; 0 when there is no config file. */
int config_classes_path(const config_t *cfg, char *out, size_t outsz);
/* A [[classes]] host as written -> as the server spells addresses (zero-padded IPv6 groups, a leading ::). Warns when it changes a glob. */
void config_ip_mask_normalize(char *host, const char *what);
/* [spam] filters_file resolved against the config dir; 0 if unset. */
int config_spamfilters_path(const config_t *cfg, char *out, size_t outsz);
/* [security] protection_file resolved against the config dir; 0 if unset. */
int config_protection_path(const config_t *cfg, char *out, size_t outsz);
/* Scanner protocol name <-> SCAN_* (case-insensitive). 0 / "?" if unknown. */
int config_scan_proto_parse(const char *name);
const char *config_scan_proto_name(int type);
/* Returns 1 and fills `out`, or 0 (out untouched) if accounts are disabled. */
int config_history_path(const config_t *cfg, char *out, size_t outsz);
/* Always-on sessions kept across restarts (net.c): alwayson.json next to the config. */
void config_alwayson_path(const config_t *cfg, char *out, size_t outsz);
void config_tls_cert_path(const config_t *cfg, char *out, size_t outsz);
void config_tls_key_path(const config_t *cfg, char *out, size_t outsz);

/* {token}/{network}/{suffix} template substitution for
 * security.host_masking_format (validated at load time in config_load,
 * reused at runtime for the actual per-connection cloak). `suffix` is the
 * visible tail kept from a resolved real hostname (irc_host_tail), or a
 * "users.{network}"-style fallback when none was resolved -- see net.c's
 * apply_masked_host. Supports only {token}, {network}, {suffix}, {{, }} --
 * an unknown placeholder or unbalanced brace returns -1.
 * ponytail: three placeholders is all this format ever needed; not a
 * general str.format clone. */
int config_format_cloak(const char *fmt, const char *token, const char *network,
                         const char *suffix, char *out, size_t outsz);

#endif /* SEKURIRCD_CONFIG_H */
