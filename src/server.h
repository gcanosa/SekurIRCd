/* Global server state and registries. Ported (reduced scope for v1.0.1) from
 * sekurircd/src/sekurircd/server.py: the users/channels registries, the
 * registration/welcome sequence, MOTD delivery, and broadcast helpers.
 * Single-threaded poll() loop (net.c) drives everything here -- no locking,
 * same reasoning as the Python daemon's single asyncio event loop.
 */
#ifndef SEKURIRCD_SERVER_H
#define SEKURIRCD_SERVER_H

#include "channel.h"
#include "client.h"
#include "config.h"
#include "link.h"
#include "protection.h"

#include <signal.h>
#include <time.h>

#define MOTD_MAX_LINES 200
#define MOTD_LINE_LEN  400
#define WHOWAS_MAX     CFG_WHOWAS_MAX

/* The DEFCON level now in force on this server: 5 = normal, 4 stricter connection limits, 3 + login required (SASL), 2 + TLS only,
 * 1 = lockdown, no new connections. An expiry that has passed is applied (and announced) here. */
int server_defcon(struct server *srv);

/* [privacy] hide_part_quit_reasons: the reason other users are shown for a PART/QUIT (NULL = none; the network still gets the real one). */
#define PRIVACY_REASON(srv, reason) ((srv)->cfg.privacy.hide_part_quit_reasons ? NULL : (reason))

/* MOTD / oper MOTD / rules: each line is its own exact-size heap string (a reload frees and re-reads them), so a
 * three-line MOTD costs bytes, not MOTD_MAX_LINES * MOTD_LINE_LEN of fixed arrays. */
typedef struct {
    char **lines;
    int n;
} textfile_t;

/* One WHOWAS record: the strings share a single heap block (nick is its start). NULLs until the slot is first used. */
typedef struct {
    const char *nick, *user, *host, *realname, *ip, *account, *server; /* account: "" = not logged in */
    time_t when; /* when they quit or changed nick */
} whowas_entry_t;

typedef struct kline_entry {
    char mask[256];      /* IP or hostname glob (see server_kline_add) */
    char reason[256];
    char set_by[128];
    char line_type[2];   /* "K" or "G" -- both enforced identically in v1.0.1 */
    time_t expires_at;   /* 0 = permanent */
    int global;          /* a Z-line or ELINE set with GLOBAL (or received over a link): every server holds it, UNZLINE/UNELINE lifts it everywhere */
    struct kline_entry *next;
} kline_entry_t;

typedef struct { double times[21]; int head, count, suppressed; } snote_guard_t; /* ring sized SNOTE_MAX + 1 */

typedef struct server {
    config_t cfg;
    /* HMAC key behind every deterministic host-cloak token (net.c's
     * apply_masked_host). Copied from [security] host_masking_secret if set
     * (share it across linked servers so the same real host cloaks the same
     * way network-wide); otherwise a random one is generated once in
     * server_init and left untouched by later rehashes, so an unset secret
     * doesn't recloak every connected user on every SIGHUP -- it's just not
     * stable across a full restart. */
    char cloak_secret[65];
    struct hist_buf *history;         /* CHATHISTORY: conversation key -> ring (history.c) */
    int history_dirty;
    time_t history_last_save;
    struct marker *markers;           /* draft/read-marker: account+target -> last-read time (ms) */
    /* When the channel service's link was last lost (boot time until it first links) and when it last came back:
     * a channel created between the two was created with nobody watching, so ChanServ vets it as a takeover. */
    time_t svc_gone_at, svc_back_at;
    struct netserver *servers;        /* netsync: every server on the network by SID (incl. ourselves) */
    struct netserver *self_srv;
    struct client *by_uid;            /* netsync: every user (local and remote) by UID */
    unsigned long uid_counter;
    struct { time_t next; double backoff; } dial[CFG_MAX_LINK_PEERS]; /* per dial-out peer reconnect state */
    int class_count[64]; /* live connections per class_tab entry (SRV_MAX_CLASSES, classes.h) */
    const cfg_class_t *class_tab[64]; /* the connection classes in the order they are tried: config, CLASS ADD, other servers'; classes.c rebuilds it */
    int n_class_tab;
    struct sclass *rt_classes;  /* classes added with CLASS ADD (classes.json) */
    struct sclass *net_classes; /* global classes other servers published */
    int n_watchers;        /* clients with a non-empty MONITOR/WATCH list */
    struct watch_entry *mon_idx, *watch_idx; /* watched nick (casefolded) -> the clients watching it; see server_watch_index_add */
    char msgid_prefix[17]; /* random per run, so msgids stay unique across restarts */
    uint64_t msgid_counter;
    /* What the hub we dial says our opers may do (netsync.c's OPERSCOPE, set by the hub's [[links.peers]] oper_scope / oper_deny):
     * oper_local = nothing that reaches past this server; oper_deny = OPER_PRIV_* bits taken off every local oper. Kept while
     * the link is down, so a dropped uplink doesn't lift the limits; the next link-up restates them. */
    int oper_local;
    unsigned oper_deny;
    int listen_fd;
#define L6_MAIN 0
#define L6_TLS 1
#define L6_WS 2
#define L6_LINK 3
    /* What each listener is actually bound to, so a rehash can tell which ones to rebind (net_apply_listeners). */
    struct { char bind[256]; int port; } bound_main, bound_tls, bound_ws, bound_link;
    /* [server] ipv6: each listener's IPv6-only twin (index L6_*), -1 when off. Separate sockets, so IPv4 clients keep
     * plain IPv4 addresses (a dual-stack socket would show them as ::ffff:a.b.c.d and miss every existing IPv4 ban). */
    struct { int fd; char bind[256]; int port; } l6[4];
    /* [server] extra_ports / [tls] extra_ports (+ their IPv6 twins): extra client listeners, a free-slot table (fd -1 =
     * unused) that apply_extra_listeners keeps equal to the config at start and on every rehash. */
#define MAX_XL (2 * 2 * CFG_MAX_EXTRA_PORTS) /* plain + TLS, IPv4 + IPv6 */
    struct { int fd; int tls; char bind[64]; int port; } xl[MAX_XL];
    int xl_dirty;       /* an extra listener was closed: net_run re-registers them all (its fd number may come straight back) */
    int ws_listen_fd;   /* -1 unless [websocket] enabled */
    int tls_listen_fd;  /* -1 unless [tls] enabled (see net.c's TLS listener) */
    SSL_CTX *tls_ctx;
    int link_listen_fd; /* -1 unless [links] enabled + mode=hub (see link.h) */
    link_conn_t *links;  /* linked list of connected/pending link peers */
    double leaf_backoff;    /* leaf mode: current reconnect delay (doubles to reconnect_delay_max) */
    time_t leaf_next_attempt; /* leaf mode: 0 = try on the next tick */
    time_t start_time;

    client_t *users;        /* uthash, keyed by casefold_nick (registered clients) */
    channel_t *channels;    /* uthash, keyed by casefold_name */
    int services_online;    /* a NickServ service user is on the network (cmd_services_tick; drives the sasl cap) */
    client_t *all_clients;  /* doubly-linked list, EVERY live connection (net.c's poll set) */
    client_t *dirty_head;   /* connections with output to flush or interest to update (client_mark_dirty) */
    client_t *dead_head;    /* connections to tear down at the end of this loop pass (client_mark_quit) */
    client_t *by_conn_id;   /* uthash (hh_conn), keyed by conn_id -- real (fd >= 0) connections
                              * only, see server_add_connection; O(1) worker-result lookup */
    int n_clients;          /* includes not-yet-registered connections */
    int n_ghosts;           /* detached always-on clients (in users/by_uid, not in all_clients) */
    uint64_t next_conn_id;  /* monotonic; see client_t.conn_id / worker.h */
    int max_users_seen;     /* peak of HASH_COUNT(users), for LOCALUSERS/GLOBALUSERS/STATSCONN */
    long total_connections; /* every accept(), regardless of whether it registered */
    time_t accept_paused_until; /* fd exhaustion: stop polling the listeners until then (see net.c) */
    long refused_connections; /* accept()ed then turned away before registering (full, banned, flood, class/IP caps) */
    /* STATS t: totals since start, kept here so closed connections still count. */
    struct { unsigned long long cl_in, cl_out, ln_in, ln_out; unsigned long cl_min, cl_mout, ln_min, ln_mout; } traffic;
    long dnsbl_hits;        /* every connection a configured DNSBL zone listed, kline'd or just rejected */
    protection_state_t prot; /* active proxy scanner + its caches (protection.c) */

    textfile_t motd, smotd, bot_motd, oper_motd, rules;
    char rehash_report[2048]; /* what the last server_rehash re-read/changed, '\n'-separated (server_rehash_note) */

    whowas_entry_t whowas[WHOWAS_MAX]; /* ring buffer */
    int whowas_head;                   /* next slot to write */
    int whowas_count;                  /* how many slots are valid (<= WHOWAS_MAX) */

    kline_entry_t *klines;
    unsigned kline_gen;     /* bumped whenever the list changes -- invalidates client_t's cached SHUN verdict */
    int klines_dirty;       /* a write is pending -- net.c's tick flushes it (see server_kline_flush) */
    struct xline *xlines;   /* Q-lines, RESVs, X-lines (xline.h) */
    int defcon_level;       /* DEFCON: 0 = normal (5); 4..1 as set by an oper, see server_defcon */
    time_t nu_start;        /* new_users_per_minute: start of the current minute, newcomers let in and turned away in it */
    int nu_in, nu_refused;
    long nu_total;          /* turned away since the limit was hit; nonzero = opers were told */
    time_t defcon_until;    /* 0 = until lifted; else the level drops back to normal then */
    int xlines_dirty;       /* same, for xlines.json */

    /* Exact concurrent-connection count per IP, maintained by
     * server_add_connection/unlink_connection -- replaces walking every
     * client on each accept() to enforce max_connections_per_ip. */
    struct ipcount *ip_counts;

    struct spam_filter *spam_filters; /* spam.c: linked list, file order */
    struct spam_filter *spam_net;     /* spam.c: global rules other servers sent us, checked after ours */
    long spam_hits;                   /* messages a spam rule/limit acted on */

    /* STATS m: per-command invocation counts. Linear array, fine at this
     * daemon's scale (a few dozen distinct command names). */
    struct cmd_count { char name[32]; int count, remote; unsigned long long bytes; } command_counts[128]; /* >= the number of DISPATCH entries in cmd.c */
    int n_command_counts;

    uint64_t fanout_gen;   /* see server_send_common_channels */

    /* IRCv3 netsplit/netjoin batches (server_fbatch_*): slot FB_NETSPLIT / FB_NETJOIN; fb_cur = the slot lines sent
     * through server_fbatch_send go into right now (0 = none). A client's batch opens on its first line. */
    struct { int active; char id[24], type[12], a[128], b[128]; uint64_t gen; } fb[3];
    int fb_cur;
    uint64_t fb_seq;
    void *netjoin_lc;      /* the link whose burst is the open netjoin (ends at its EOB) */

    /* server_notify_opers()'s own flood guard -- see that function's doc
     * comment. Fixed-size ring, unlike Python's unbounded deque, but the
     * ring is sized to the same threshold so the suppression decision
     * matches exactly. */
    double snote_times[21];
    int snote_head, snote_count, snote_suppressed;
    snote_guard_t far_guard; /* server_notify_far's: a connect storm elsewhere must not mute our own notices */

    volatile sig_atomic_t shutdown_requested;
    volatile sig_atomic_t rehash_requested;
    int restart_requested; /* DIE vs RESTART -- main.c execv's on exit if set */
} server_t;

/* "SekurIRCd-<version>" -- daemon-name+version form for wire fields that
 * must name the software (004 MYINFO, 351 VERSION). buf must hold at least
 * strlen("SekurIRCd-") + sizeof(cfg.server.version). */
extern const char sekurircd_build[]; /* build.c */
/* Fills `out` with a fresh, unique message id (IRCv3 msgid tag). */
struct marker { long long ms; UT_hash_handle hh; char key[]; }; /* key allocated to fit (was a fixed 200 bytes) */
/* draft/read-marker store. Keys are casefolded "account\x01target". set only moves forward. Returns the stored value (0 = none). */
long long server_marker_get(server_t *srv, const char *account, const char *target);
long long server_marker_set(server_t *srv, const char *account, const char *target, long long ms);
void server_marker_rename(server_t *srv, const char *oldname, const char *newname);
void server_next_msgid(server_t *srv, char *out, size_t outsz);
void server_software_version(const server_t *srv, char *buf, size_t bufsz);
/* Send the 005 RPL_ISUPPORT lines (also re-sent by /VERSION, ircu-style). */
void server_send_isupport(server_t *srv, client_t *cl);

int server_init(server_t *srv, const config_t *cfg);
void server_load_motd(server_t *srv);
int server_rehash(server_t *srv, char *errbuf, size_t errbufsz);
/* Appends one line to srv->rehash_report (no logging -- callers log their own); used by server_rehash and the listener/TLS reload. */
void server_rehash_note(server_t *srv, const char *fmt, ...) __attribute__((format(printf, 2, 3)));

client_t *server_find_user(server_t *srv, const char *nick);
/* O(1) lookup by client_t.conn_id (server_add_connection's hh_conn hash),
 * used by net.c to apply a worker.c job result to its owning connection. */
client_t *server_find_by_conn_id(server_t *srv, uint64_t conn_id);
channel_t *server_find_channel(server_t *srv, const char *name);
channel_t *server_get_or_create_channel(server_t *srv, const char *name); /* NULL on allocation failure */

/* Link a freshly-accepted connection into srv->all_clients (net.c's poll
 * set) -- called once, right after client_new. */
void server_add_connection(server_t *srv, client_t *cl);
/* Concurrent connections currently held by `ip` (max_connections_per_ip). */
int server_ip_count(server_t *srv, const char *ip);
/* cl->ip changed (a gateway gave the real address): count the connection under it instead. */
void server_ip_recount(server_t *srv, client_t *cl);
/* The key per-IP limits use for `ip`: itself, or for IPv6 its /ipv6_limit_prefix ("2001:db8:1:2::/64"), which is
 * also a valid ban mask. */
void server_ip_key(const server_t *srv, const char *ip, char *out, size_t outsz);
/* Writes the K-line file if anything changed since the last flush. Called
 * from net.c's one-second tick: a connect flood or a DNSBL burst would
 * otherwise re-serialize and rewrite the whole list once per event. */
void server_kline_flush(server_t *srv);
/* Shutdown only: flush a pending K-line write and free the K-line list and
 * the per-IP counter table (the client sweep at shutdown frees clients
 * directly, bypassing unlink_connection's decrement). */
void server_free_tables(server_t *srv);
/* Register `cl` (casefold_nick already set) into srv->users. */
void server_add_user(server_t *srv, client_t *cl);
/* Tear down `cl`: broadcast QUIT to every channel-mate, leave every channel,
 * remove from srv->users and srv->all_clients, and free it. Does NOT close
 * cl->fd or touch net.c's pollfd array -- the caller (net.c, at the end of
 * a poll tick) owns the socket lifecycle. Safe to call exactly once per
 * client. */
void server_remove_client(server_t *srv, client_t *cl, const char *quit_reason);
/* Out of all_clients, the per-IP count and the conn_id index (a real connection only: no-op when fd < 0). */
void server_unlink_connection(server_t *srv, client_t *cl);

/* Send 001-005 + LUSERS + MOTD, matching server._send_welcome's order. */
void server_send_welcome(server_t *srv, client_t *cl);
void server_send_motd(server_t *srv, client_t *cl, int on_connect);
/* /OPERMOTD (also sent on successful /OPER) and /RULES. */
void server_send_bot_motd(server_t *srv, client_t *cl);
void server_send_oper_motd(server_t *srv, client_t *cl);
void server_send_rules(server_t *srv, client_t *cl);
void server_send_lusers(server_t *srv, client_t *cl);

/* Broadcast `line` (already built, no CRLF) to every member of `chan` except
 * `except` (may be NULL). */
/* MODE from `source` to the channel's local members: as many lines as it takes, `maxargs` arguments at most in each. */
void server_tell_modes(channel_t *chan, const char *source, const char *modes, const char *const *args, int nargs, int maxargs);
void server_broadcast_channel(channel_t *chan, const char *line, client_t *except);
void server_history_event(server_t *srv, channel_t *chan, const char *line);
enum { FB_NETSPLIT = 1, FB_NETJOIN = 2 };
void server_fbatch_begin(server_t *srv, int slot, const char *type, const char *a, const char *b);
void server_fbatch_end(server_t *srv, int slot);
void server_fbatch_send(server_t *srv, client_t *c, const char *line);
/* Send `line` once to every client sharing a channel with `cl` (not `cl`
 * itself), de-duplicated across all of cl's channels via a per-client
 * generation stamp -- O(total memberships), no seen-list cap. If `cap` is
 * nonzero, only recipients that negotiated that CAP_* bit get it. Used for
 * QUIT/NICK/AWAY/SETNAME/CHGHOST/ACCOUNT fan-out. */
void server_send_common_channels(server_t *srv, client_t *cl, const char *line, unsigned int cap);

/* log.c hook: relays log lines at/above [debug_channel] min_level as server
 * NOTICEs to [debug_channel] name. Installed by net_run. */
void server_install_debug_log_hook(server_t *srv);

/* Log `cl` in as `account` (+r, 900) and tell channel-mates with
 * account-notify. Shared by SASL and /REGISTER. */
void server_logout(server_t *srv, client_t *cl); /* drop the account login, tell account-notify clients */
void server_login(server_t *srv, client_t *cl, const char *account);

/* A server notice ("*** Notice -- <message>") to every currently-connected
 * oper with user mode +s set -- client connects, K/G-line add/remove/expiry,
 * a connection getting refused (limit/K-line/DNSBL), and DIE/RESTART. Ported
 * from Python's Server.notify_opers, including its own sliding-window flood
 * guard (at most 20 delivered in any 5s window; anything past that is
 * silently dropped with a one-line log warning and folded into the next
 * delivered notice's "(+N more notice(s) were suppressed)" suffix). */
void server_notify_opers(server_t *srv, const char *message);
/* "Client connecting/exiting at <server>" notices: to +o users with +F, under their own flood guard. */
void server_notify_far(server_t *srv, const char *message);
void server_notify_network(server_t *srv, const char *message);           /* here and on every other server */
void server_debug_line(server_t *srv, const char *tag, const char *text); /* one line into the debug channel */
void server_rehash_announce(server_t *srv, const char *who, int ok, const char *err);

/* Link `cl`'s channels list to include `chan` (does NOT touch chan->members
 * -- pair with channel_add_member). Shared by cmd_chan.c's JOIN paths and
 * link.c's trusted GUARD JOIN from a services link. */
/* Records `chan` in cl->channels. Returns -1 if the node couldn't be
 * allocated, in which case the caller must undo the channel-side join. */
int server_attach_membership(client_t *cl, channel_t *chan);
/* Inverse of server_attach_membership (does NOT touch chan->members --
 * pair with channel_remove_member). */
void server_detach_membership(client_t *cl, channel_t *chan);

/* Drop a channel from the registry (and free it) once it has zero members
 * and isn't otherwise persistent (v1.0.1 has no +P/registered-channel
 * persistence yet). */
void server_maybe_drop_channel(server_t *srv, channel_t *chan);

/* K/G-lines -- persisted to [security] klines_file if set (see
 * config_klines_path), in-memory only otherwise. Both line types are
 * enforced identically (matches Python's KlineEntry: "K" vs "G" is cosmetic
 * bookkeeping, not different enforcement). */
void server_kline_load(server_t *srv);
void server_kline_prune_expired(server_t *srv);
/* duration_secs == 0 means permanent. Always (re)saves. */
void server_kline_add(server_t *srv, const char *mask, const char *reason,
                       const char *set_by, const char *line_type, long duration_secs);
/* Returns 1 and removes+saves, or 0 if no line matched `mask` exactly. */
int server_kline_remove_typed(server_t *srv, const char *mask, char type, const char *by); /* type 'S'/'E' for SHUN/ELINE; 0 = ban lines */
kline_entry_t *server_kline_find(server_t *srv, const char *mask, char type); /* the line of that type on exactly that mask, or NULL */
int server_is_shunned(server_t *srv, client_t *cl);
/* First matching line's reason (K-Lined: <reason>), or NULL if `ip` isn't
 * listed. Does NOT prune expired lines itself -- call server_kline_prune_expired
 * periodically (net.c's tick). */
/* True if `mask` (of the given line type) hits this connection. Z matches the
 * IP alone; K and G also match user@host, in both the bare and tilde-prefixed
 * ident spellings. */
int server_line_mask_hits(const char *mask, const char *line_type, const char *ip,
                           const char *user, const char *host, int ident_confirmed);
/* Marks every connected client matching `mask` (per server_line_mask_hits
 * for `line_type`) as quitting with `quit_reason`, except `except`. Returns how
 * many. Shared by the KLINE/GLINE/ZLINE commands, DNSBL hits and the scanner. */
int server_kline_enforce(server_t *srv, const char *mask, const char *line_type,
                          const char *quit_reason, client_t *except);
/* `cloak`: the client's +x cloak (cl->cloak) or NULL -- K/G/E-lines and shuns match it too, so a line an oper copied
 * from a cloaked WHOIS bites; a Z-line never (IP only). */
const char *server_kline_match(server_t *srv, const char *ip, const char *user,
                                const char *host, int ident_confirmed, const char *cloak);
int server_client_line_hits(const char *mask, const char *line_type, const struct client *c);
/* An ELINE on a whole address ("1.2.3.4", "2001:db8::/64", "*@10.0.*") exempts it from every line, the connect-flood
 * throttle, the per-IP cap, the DNSBL and the scanner. _hits_ip tests one entry (TESTLINE), server_eline_ip the list. */
int server_eline_hits_ip(const kline_entry_t *e, const char *ip);
int server_eline_ip(server_t *srv, const char *ip);

/* Records who `cl` is now into the WHOWAS ring buffer -- called right before
 * a client is freed or its nick changes. */
void server_whowas_record(server_t *srv, const client_t *cl);

/* Removes `cl` from every other client's /MONITOR list and notifies
 * watchers of the online/offline transition (server->all_clients scan --
 * no separate reverse index, fine at this daemon's expected scale). Called
 * from cmd_nick (online) and server_remove_client (offline). */
/* IRCv3 extended-monitor: after server_send_common_channels(cl, line, cap), also send `line` to clients that
 * MONITOR cl's nick, negotiated extended-monitor and `cap`, and weren't already reached through a shared channel. */
void server_monitor_extend(server_t *srv, client_t *cl, const char *line, unsigned int cap);
/* Inverted index behind the notifications below: casefolded watched nick -> clients watching it, so a connect/quit/nick change
 * reaches its watchers directly instead of scanning every connection. `legacy` picks the /WATCH index over MONITOR's. Kept in
 * step with client_t's monitor/watch lists by cmd_user.c; _drop removes every entry of a client (idempotent), _free is shutdown. */
void server_watch_index_add(server_t *srv, int legacy, client_t *cl, const char *cf);
int server_watch_index_count(server_t *srv, const char *cf); /* clients with this nick on their WATCH list */
void server_watch_index_del(server_t *srv, int legacy, client_t *cl, const char *cf);
void server_watch_index_drop(server_t *srv, client_t *cl);
void server_watch_index_free(server_t *srv);
void server_monitor_notify(server_t *srv, client_t *cl, int online);

/* Same as server_monitor_notify but for the legacy /WATCH list (600 RPL_LOGON /
 * 601 RPL_LOGOFF instead of MONITOR's 730/731) -- called from the same hook
 * points. */
void server_watch_notify(server_t *srv, client_t *cl, int online);

#endif /* SEKURIRCD_SERVER_H */
