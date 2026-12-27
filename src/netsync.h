/* Multi-server networking ("netsync"): a tree of linked sekurircd servers that share users, channels and state.
 *
 * Topology: a tree. Every server has a name and a 3-character SID; every user has a network-unique UID
 * (SID + 6 chars). A message from one server floods along the tree (each server forwards what it receives on
 * link L to every other server link); a message for one user is routed toward that user's server.
 *
 * The wire protocol (newline-delimited IRC lines, see proto.c) is spoken only on links that negotiated it with
 * "CAPAB :SEKURNET" during the handshake. Links without it (ChanServ and other service links, or a peer that
 * predates this) behave exactly as before: authenticated, no state sync.
 *
 *   handshake   PASS <secret> / CAPAB :SEKURNET / SERVER <name> <hop> <sid> :<desc>   (both directions)
 *   burst       :<sid> SERVER <name> <hop> <sid> :<desc>               one per server behind the sender
 *               :<sid> UID <nick> <hop> <nickts> <+modes> <user> <host> <realhost> <ip> <uid> <account|*> <identd 0|1> :<realname>
 *               :<uid> AWAY :<msg>                                      for away users
 *               :<sid> SJOIN <chants> <#chan> <+modes> [args] :<[~&@%+]uid ...>
 *               :<sid> BMASK <chants> <#chan> <b|e|I> :<mask mask ...>
 *               :<sid> TB <#chan> <topicts> <setter> :<topic>
 *               :<sid> GLINE <mask> <setter> <expires|0> :<reason>
 *               :<sid> EOB
 *   runtime     :<uid> NICK <newnick> <ts>       :<uid> QUIT :<reason>        :<uid> JOIN <chants> <#chan>
 *               :<uid> PART <#chan> :<reason>    :<uid> KICK <#chan> <uid> :<reason>
 *               :<uid> TOPIC <#chan> :<text>     :<uid> MODE <#chan> <modes> [args]   :<uid> UMODE <+modes>
 *               [@tags] :<uid> PRIVMSG|NOTICE|TAGMSG <target> [:text]     (target: uid, #chan, or @#chan etc.)
 *               :<uid> MLINE <target> <msgid> <c|-> :text  one line of a multiline batch, ahead of its flattened PRIVMSG/NOTICE
 *               :<uid> INVITE <uid> <#chan>      :<uid> AWAY [:msg]           :<uid> SETNAME :<realname>
 *               :<uid> METADATA avatar :<url>    (IRCv3 metadata; no url = removed; in the burst too, after UID)
 *               :<sid> CHGHOST <uid> <user> <host>   :<sid> ACCOUNT <uid> <account|*>
 *               :<uid> KILL <uid> :<reason>      :<sid> SQUIT <sid> :<reason>
 *               :<sid> PUSH <uid> :<raw line>    (deliver a reply/notice to a user on the receiving server)
 *               :<uid> WALLOPS|GLOBOPS :<text>   :<uid> RENAME <#old> <#new> :<reason>
 *               :<sid> GLINE ... / UNGLINE <mask>
 *               :<operuid> ENCAP <uid> SAJOIN|SAPART|SANICK|CHGHOST|CHGIDENT|CHGNAME|METADATA <args...>   (routed to the user's server)
 *               :<uid> CERTFP <sha256-hex>    (TLS client certificate, after UID; services use it)
 *               :<sid> SVCRELAY <uid|sid.connid> :<line>   (account-services traffic, routed: see cmd_reg.c / link.h)
 *               :<uid> RQUERY <sid> WHOIS|VERSION|TIME|ADMIN|MOTD|INFO [args]   (run by that server, replies PUSHed back)
 *               :<sid> SHUN <mask> <setter> <expires|0> :<reason>  /  UNSHUN <mask>   (like GLINE; also in the burst)
 *               :<sid> SPAMFILTER CLEAR  /  SPAMFILTER ADD :<rule>   (a server's whole set of global spam rules, replaced as a
 *                                                     set; in the burst too; the rule is the spamfilters.conf line without "global")
 *               :<sid> SPAMFILTER DEL <origin sid> :<rule>   (ask the server that owns a global rule to drop it; routed to it)
 * Channel state converges by timestamp (TS6-style): the older channel wins; the younger side drops its modes and
 * strips its members' ranks. A nick collision is settled by nick timestamp (older wins, a tie kills both).
 */
#ifndef SEKURIRCD_NETSYNC_H
#define SEKURIRCD_NETSYNC_H

#include "proto.h"
#include "vendor/uthash.h"

#include <stddef.h>
#include <time.h>

struct server;
struct client;
struct channel;
struct link_conn;

/* Link protocol version, exchanged in CAPAB ("SEKURNET PROTO=<n> MINPROTO=<n> VERSION=<software>"). Bump NETSYNC_PROTO when
 * the wire changes in a way an older server would misread; raise NETSYNC_PROTO_MIN only when we stop speaking an old
 * one. A new verb an older server just ignores (ENCAP) doesn't need a bump. A peer that sends no PROTO is protocol 1. */
#define NETSYNC_PROTO 2 /* 2: accounts moved to services (SVCRELAY/CERTFP; no ACCT replication) */
#define NETSYNC_PROTO_MIN 1

#define SID_LEN 3
#define UID_LEN 9

typedef struct netserver {
    char name[128];
    char sid[SID_LEN + 1];
    char desc[128];
    int hop;                       /* links away from us (0 = us) */
    struct netserver *uplink;      /* next server toward us; NULL for ourselves */
    struct link_conn *route;       /* the local link that leads there; NULL for ourselves */
    int n_users;
    int synced;                    /* its burst is over (EOB): new UIDs from it are real connects, not burst */
    time_t linked_at;              /* fallback for a path through servers that don't forward EOB */
    UT_hash_handle hh;             /* srv->servers, keyed by sid */
} netserver_t;

/* --- table / identity ------------------------------------------------------------------------------- */
void netsync_init(struct server *srv);                 /* creates the self entry; call after the config is loaded */
void netsync_free(struct server *srv);
int netsync_valid_sid(const char *sid);
void netsync_global_notice(struct server *srv, const char *text); /* every user on the network, as a server notice */
void netsync_user_certfp(struct server *srv, struct client *cl);   /* its TLS client certificate changed (always-on resume) */
netserver_t *netsync_find_sid(struct server *srv, const char *sid);
netserver_t *netsync_find_name(struct server *srv, const char *name);
/* Is `s` equal to, or behind (in the tree), `ancestor`? */
int netsync_is_behind(const netserver_t *s, const netserver_t *ancestor);
/* Give a just-registered local client its UID (and index it). Idempotent. */
void netsync_assign_uid(struct server *srv, struct client *cl);
struct client *netsync_find_uid(struct server *srv, const char *uid);
/* Derived SID for a server name when [server] sid is unset. */
void netsync_default_sid(const char *name, char *out /* >= SID_LEN+1 */);
/* The server name a client lives on (ours for local clients). */
const char *netsync_server_name_of(struct server *srv, const struct client *cl);
/* The server name `viewer` is shown for `u`: [privacy] hide_server_name stands in for everyone's, except to opers. */
const char *netsync_server_name_shown(struct server *srv, const struct client *viewer, const struct client *u);

/* --- links ------------------------------------------------------------------------------------------ */
/* Handshake finished on `lc` with a SEKURNET peer `name`/`sid`/`desc` (hop = 1): register it, send our burst.
 * Returns 0, or -1 (after sending an ERROR) if the name or SID is already on the network. */
int netsync_link_up(struct server *srv, struct link_conn *lc, const char *name, const char *sid, const char *desc);
/* Our CAPAB line for the handshake. */
void netsync_capab_line(struct server *srv, char *out, size_t outsz);
/* Compare the peer's CAPAB (lc->peer_capab) with ours: logs and snotices the versions, returns -1 if the protocols
 * don't overlap (the caller refuses the link), 0 otherwise. */
int netsync_check_peer(struct server *srv, struct link_conn *lc, const char *name);
/* The link is gone (or was SQUIT): remove the servers and users behind it. */
void netsync_link_down(struct server *srv, struct link_conn *lc, const char *reason);
/* One line from a SEKURNET link, already parsed. */
void netsync_handle(struct server *srv, struct link_conn *lc, irc_message_t *msg);
int netsync_has_links(const struct server *srv);

/* --- local events -> the rest of the network (all no-ops without server links) ---------------------- */
void netsync_introduce_user(struct server *srv, struct client *cl);              /* registration complete */
void netsync_user_quit(struct server *srv, struct client *cl, const char *reason);
void netsync_user_nick(struct server *srv, struct client *cl);                   /* after the nick changed */
void netsync_user_modes(struct server *srv, struct client *cl);                  /* current umodes */
void netsync_user_away(struct server *srv, struct client *cl);
void netsync_user_chghost(struct server *srv, struct client *cl);                /* user/host changed */
void netsync_user_setname(struct server *srv, struct client *cl);
void netsync_user_avatar(struct server *srv, struct client *cl, struct link_conn *except);
void netsync_user_account(struct server *srv, struct client *cl);                /* login/logout */
void netsync_chan_join(struct server *srv, struct channel *chan, struct client *cl, int created);
void netsync_chan_part(struct server *srv, struct channel *chan, struct client *cl, const char *reason);
void netsync_chan_kick(struct server *srv, struct channel *chan, struct client *kicker, struct client *target, const char *reason);
void netsync_chan_topic(struct server *srv, struct channel *chan, struct client *setter, const char *text);
void netsync_chan_mode(struct server *srv, struct channel *chan, struct client *setter, const char *modes, const char **args, int nargs);
void netsync_chan_rename(struct server *srv, struct channel *chan, struct client *cl, const char *oldname, const char *reason);
void netsync_invite(struct server *srv, struct client *from, struct client *target, struct channel *chan);
/* PRIVMSG/NOTICE/TAGMSG: `target` is as typed (#chan, @#chan, or a nick -> sent as the target's UID if remote). `tags` is
 * a ready "@k=v;k2=v2" string or "" . A target that is a local user needs no relay (returns without sending). */
/* REDACT: to every server for a channel, or to the recipient's server for a private message. */
void netsync_redact(struct server *srv, struct client *from, const char *chan, struct client *dst, const char *msgid, const char *reason);
/* One line of a draft/multiline batch, sent just before the batch's flattened PRIVMSG/NOTICE (same msgid):
 * ":<uid> MLINE <target> <msgid> <c|-> :<text>" (c: draft/multiline-concat). Servers older than 1.3.2 ignore the
 * verb and deliver the flattened message; newer ones rebuild the batch (cmd_ml_part / cmd_deliver_remote_message). */
void netsync_mline(struct server *srv, struct client *from, const char *target, struct client *remote_target,
                   const char *msgid, int concat, const char *text);
void cmd_ml_part(struct server *srv, struct client *from, const char *msgid, int concat, const char *text);
void netsync_message(struct server *srv, struct client *from, const char *verb, const char *target,
                     struct client *remote_target, const char *text, const irc_tag_t *tags, int ntags);
void netsync_kill(struct server *srv, struct client *oper, struct client *target, const char *reason);
/* Always-on across servers: tell the network a local user detached/reattached (":uid DETACH 1|0"), and ask a remote
 * detached user's server to drop it because the account resumed it here. */
void netsync_user_detach(struct server *srv, struct client *cl);
void netsync_resume_kill(struct server *srv, struct client *target);
/* Channel state straight from a "+modes args..." string (no broadcast; replace=1 clears first), and ":source MODE"
 * lines giving/taking ranks shown to the channel's local members. */
int netsync_opers_limited(struct server *srv, const struct link_conn *lc);
void netsync_set_state_modes(struct channel *chan, const char *modes, const char **args, int nargs, int replace);
void netsync_broadcast_rank_modes(struct channel *chan, const char *source, char sign, const char letters[], const char *args[], int n);
void netsync_wallops(struct server *srv, struct client *from, const char *verb, const char *text); /* WALLOPS / GLOBOPS */
void netsync_gline(struct server *srv, const char *mask, const char *setter, long expires, const char *reason);
void netsync_ungline(struct server *srv, const char *mask);
void netsync_defcon(struct server *srv, int level, time_t until, const char *setter);
void netsync_global_line(struct server *srv, char type, int unset, const char *mask, const char *setter, long expires, const char *reason);
void netsync_shun(struct server *srv, const char *mask, const char *setter, long expires, const char *reason);
void netsync_unshun(struct server *srv, const char *mask);
/* Q-lines / RESVs / X-lines (xline.h): `:<sid> XLN <Q|R|X> <mask> <setter> <expires> :<reason>` and `:<sid> UNXLN <type> <mask>`. */
/* Global connection classes (classes.h): `:<origin> CLASS CLEAR` then `:<origin> CLASS ADD :<definition>` per class; `to` NULL = every link,
 * origin NULL = this server's. netsync_class_del asks the owner of a class (a server we hold it from) to drop it. */
/* [[links.peers]] introduces / leaf: a server behind `lc` its entry no longer allows (link_reconcile checks it after a rehash), or NULL. */
const char *netsync_introduces_violation(struct server *srv, struct link_conn *lc);
void netsync_class(struct server *srv, struct link_conn *to, const char *origin, const char *rule);
void netsync_class_del(struct server *srv, const char *origin, const char *name);
void netsync_xline(struct server *srv, char type, const char *mask, const char *setter, long expires, const char *reason);
void netsync_unxline(struct server *srv, char type, const char *mask);
/* One line of `origin`'s (NULL = our own) global spam rule set: `rule` NULL is CLEAR. To one link (its burst), or to every
 * link when `to` is NULL. A link that leads to the origin is skipped. */
void netsync_spamfilter(struct server *srv, struct link_conn *to, const char *origin, const char *rule);
/* Asks `origin` (a SID) to drop its global rule `rule`; routed toward it, nothing if it is not linked. */
void netsync_spamfilter_del(struct server *srv, const char *origin, const char *rule);
/* "VERSION other.server", "WHOIS nick nick" for a remote nick...: `verb` (with `args`) is run by `dest`, which sends its
 * replies back to `cl`. */
void netsync_rquery(struct server *srv, struct client *cl, const netserver_t *dest, const char *verb, char **args, int nargs);
/* Reply/notice for a user on another server. */
/* Route a services line toward `dest` (a UID, or a connection id "<sid>.<conn_id>"). */
void netsync_svcrelay(struct server *srv, const char *dest, const char *line);
/* Reply/notice for a user on another server. */
void netsync_push(struct server *srv, struct client *target, const char *line);
void netsync_snote(struct server *srv, char kind, const char *text); /* 's' oper notice / 'd' debug channel, network-wide */
/* An oper override (SAJOIN/SAPART/SANICK/CHGHOST/CHGIDENT) on a user of another server: routed there and run by it.
 * `args` are the command's parameters after the target nick. */
void netsync_encap(struct server *srv, struct client *oper, struct client *target, const char *cmd, char **args, int nargs);

/* --- remote -> local application, implemented in cmd_*.c ---------------------------------------------- */
void cmd_deliver_remote_message(struct server *srv, struct client *from, const char *verb, const char *target,
                                const char *text, const irc_message_t *tags);
void netsync_squit_command(struct server *srv, struct client *oper, const char *name, const char *reason);

/* [[links.peers]] oper_scope / oper_deny. The hub states a leaf's limits in `:<sid> OPERSCOPE <local|global> <priv,..|->` (at link-up
 * and after every rehash); the leaf takes them off its own opers (server.oper_local / oper_deny) and refuses what would reach past
 * itself with a clear message. The hub drops the same things when they arrive anyway (an older or modified leaf), see netsync.c. */
void netsync_oper_policy_resend(struct server *srv);
/* 1 (and tells the oper) when this server's opers are limited to local scope and `what` would reach another server. */
int netsync_scope_refuse(struct server *srv, struct client *cl, const char *what);

#endif
