/* Shared between the services core (chanserv.c: link, config, main loop, ChanServ) and nickserv.c. */
#ifndef SEKURIRCD_SVC_H
#define SEKURIRCD_SVC_H

#include "../src/accounts.h"
#include "../src/proto.h"
#include "../src/tomlx.h"

#include <stddef.h>
#include <sys/types.h>

#define SERVICES_VERSION "1.8.0"

/* chanserv.c: queue one line for the hub. */
void svc_queue_line(const char *line);
/* chanserv.c, for every service: `out` = the string at t.k (left alone when `t` or the key is missing), and `s` past its first n words. */
void svc_toml_str(toml_node_t *t, const char *k, char *out, size_t outsz);
const char *svc_skip_words(const char *s, int n);
/* chanserv.c: the first word of a SUSPEND reason as a time ("+30d", "12h", "+3600"): its seconds, at most 10 years; 0 = it is text. */
long svc_duration(const char *word);
long svc_take_time(const char **text); /* the "+2h" `*text` starts with, taken off it: seconds, 0 = there is none */
/* chanserv.c: a user left the network / changed nick (from the user feed, which sees every user, not only the ones in
 * channels ChanServ sits in) -- IDENTIFY / auto-mode state is per nick and must not pass to whoever takes it next. */
void cs_user_quit(const char *nick);
void cs_user_nick(const char *old_nick, const char *new_nick);
/* A user just logged in: give them their ACCESS modes in the registered channels they are already in. */
void cs_user_login(const char *nick);
/* NickServ LISTCHANS: cb(channel, "founder" or the ACCESS level) for each registered channel whose founder is `account`
 * or that has an =account ACCESS entry for it. */
void cs_account_chans(const char *account, void (*cb)(const char *chan, const char *level, void *ctx), void *ctx);

/* nickserv.c -------------------------------------------------------------------------------------------------- */
/* [nickserv] from services.toml (`config_path` resolves relative paths). -1 + err on a bad value. */
int ns_config(toml_node_t *raw, const char *config_path, char *err, size_t errsz);
void *ns_save(void);                                      /* rehash: a copy of the NickServ settings */
void ns_restore(void *old);                               /* rehash refused: put them back (frees old) */
void ns_rehashed(void *old, char *kept, size_t keptsz);   /* rehash done: keep what needs a restart, named in kept (frees old) */
int ns_enabled(void);
/* Load the account database. -1 + err if it exists but can't be read (never starts empty over it). */
int ns_start(char *err, size_t errsz);
/* A new link session: introduce NickServ, ask for the user feed, forget the old session's users. */
void ns_session_start(void);
/* A PRIVMSG addressed to NickServ. 1 if `target` is NickServ (handled). */
int ns_privmsg(const char *target, const char *from_nick, const char *text);
/* SVCUSER/SVCNICK/SVCQUIT/SVCACCOUNT/SVCSASL/SVCREGISTER. 1 if it was one of those. The user feed is tracked even
 * with NickServ disabled (ChanServ needs its QUIT/NICK). */
int ns_event(irc_message_t *msg);
/* The services account `nick` is logged in to, or NULL (unknown nick / not logged in). */
const char *ns_account_of(const char *nick);
int ns_online(const char *nick); /* 1 also when NickServ is off: then nobody here knows */
void ns_tick(void);    /* once a second: enforcement deadlines, SASL timeouts, store flush */
void ns_shutdown(void); /* flush and free */
int ns_account_count(void); /* registered accounts, -1 with NickServ off */
account_store_t *ns_accounts(void); /* the account database (MemoServ keeps memos on the records), NULL with NickServ off */
/* cb(nick) for every connection logged in to `account` right now. */
void ns_each_login(const char *account, void (*cb)(const char *nick, void *ctx), void *ctx);
const char *ns_nick_of_uid(const char *uid); /* a user's current nick, or NULL */
int ns_is_admin_account(const char *account); /* [nickserv] admins */
int ns_hub_marks_new(void); /* 1 = the hub says who has just connected (SVCUSER's last field; older hubs don't) */
int ns_autoop(const char *account); /* 0 = SET AUTOOP OFF: ChanServ gives this account no mode by itself */
/* SET NEVEROP / NEVERGROUP ON: nobody else puts this account on a channel's access list (or makes it founder), or in a group. */
enum { NS_NEVEROP, NS_NEVERGROUP };
int ns_refuses(const char *account, int what);
/* cb(account) for every [nickserv] admins and [[opers]] account, each once (it may not be registered). */
void ns_each_staff_account(void (*cb)(const char *account, void *ctx), void *ctx);
/* The account vhosts, for HostServ (NickServ VHOST uses the same). */
void ns_vhost_expand(const char *fmt, const char *account, char *out, size_t outsz); /* $account/{account}, {network} */
void ns_vhost_list(const char *account, char *out, size_t outsz); /* "a.example, b.example [in use]" */
int ns_vhost_has(const char *account, const char *host);
/* Wear `host`, one of the account's own (NULL = none), on every login. Its stored spelling, or NULL if it isn't theirs
 * (NULL for host == NULL too). */
const char *ns_vhost_wear(const char *account, const char *host);
int ns_vhost_remove(const char *account, const char *host); /* -1 if not theirs */
int ns_is_vhost_staff(const char *account); /* [nickserv] admins, or [[opers]] with the host privilege */
void ns_each_vhost_staff(void (*cb)(const char *nick, void *ctx), void *ctx); /* every staff member logged in now */

/* memoserv.c -------------------------------------------------------------------------------------------------- */
int ms_config(toml_node_t *raw, const char *config_path, char *err, size_t errsz); /* [memoserv] */
int ms_start(char *err, size_t errsz); /* load the news */
void ms_tick(void);
void ms_shutdown(void);
void *ms_save(void);
void ms_restore(void *old);
void ms_rehashed(void *old, char *kept, size_t keptsz);
void ms_session_start(void); /* introduce MemoServ */
int ms_privmsg(const char *target, const char *from_nick, const char *text); /* 1 if `target` is MemoServ */
void ms_login(const char *nick, const char *account); /* a real login (not a services-restart resend): "you have N new memos" */
void ms_connected(const char *nick); /* somebody has just connected to the network: the news */
/* SVCOFFLINE <uid> <nick>: a PRIVMSG from <uid> to <nick> found nobody. A registered <nick>: "leave a memo" to the sender. */
void ms_offline(irc_message_t *msg);
/* A memo from a service (HostServ's answer to someone who is away). 0 if MemoServ is off or the box is full. */
int ms_system_memo(const char *from, const char *account, const char *text);

/* chanserv.c: HELP for a service. One entry per command: '|'-separated names ("SET MLOCK|MLOCK"), a one-line summary
 * for the command list, and the detailed text ('\n' between lines). HELP alone lists the commands; HELP <cmd> [sub]
 * shows the entry, or every entry under it ("HELP SET"). admin entries only show when `admin`. */
typedef struct { const char *names, *summary, *text; int admin; } svc_help_t;
void svc_help(const char *svc, const char *intro, const svc_help_t *t, size_t n, const char *args, int admin,
              void (*out)(const char *to, const char *line), const char *to);

/* chanserv.c: registered channels. */
int cs_registered_count(void);
/* An account was dropped (DROP, FDROP, expiry): it is no channel's founder, access entry or successor any more, so whoever
 * registers that name next inherits nothing; a channel it founded goes to its successor. Returns how many channels changed. */
int cs_account_dropped(const char *account);
/* An account has another name now (NickServ SET ACCOUNTNAME): every service that keeps account names follows. */
void cs_account_renamed(const char *was, const char *now);
void gs_account_renamed(const char *was, const char *now);
void bs_account_renamed(const char *was, const char *now);
void ms_account_renamed(const char *was, const char *now);
/* MemoServ SEND #chan: cb(account, level) for the founder account (level 'F') and every =account ACCESS entry (v h o a q).
 * -1 if the channel isn't registered. */
int cs_chan_accounts(const char *chan, void (*cb)(const char *account, char level, void *ctx), void *ctx);
/* GroupServ: a group was dropped -- its !group ACCESS entries go, so a group registered later under that name inherits nothing. */
int cs_group_dropped(const char *group);
/* GroupServ: the group's members changed -- channels that list it apply their ACCESS modes again to who is there. */
void cs_group_changed(const char *group);
/* GroupServ LISTCHANS: cb(channel, level) for each registered channel with an ACCESS entry for `group`. */
void cs_group_chans(const char *group, void (*cb)(const char *chan, const char *level, void *ctx), void *ctx);

/* chanserv.c, for BotServ. A channel's record (NULL = not registered) holds "bot" (its bot's name) and "bs" (BotServ's settings
 * for it), so DROP, expiry and the backups cover them. cs_changed() persists an edit. */
cJSON *cs_chan(const char *chan);
void cs_changed(void);
void cs_touch(cJSON *rec);                                             /* "still in use", for expire_days */
char cs_level(cJSON *rec, const char *nick, const char *account);      /* v h o a q F (founder), 0 = none */
int cs_level_rank(char level);                                         /* 0..6, to compare them */
/* The channel's bot becomes `bot` ("" = none): it joins, then the old one or ChanServ leaves (or ChanServ comes back, if JOIN is on). */
void cs_bot_assign(cJSON *rec, const char *bot);
void cs_bot_replace(const char *bot, const char *with);                /* cs_bot_assign on every channel that has `bot` */
int cs_bot_chans(const char *bot, char *out, size_t outsz);            /* how many; out = their names, as many as fit (outsz may be 0) */
void cs_bot_moved(const char *bot, int up);                            /* bs_prefix() changed its answer: its channels go to whoever can sit there now */
/* A kicker: `nick` out of the channel (and banned), unless the hub says it holds a rank to spare. */
#define CS_SPARE_OPS 1
#define CS_SPARE_VOICES 2
void cs_bot_kick(const char *chan, const char *nick, int ban, int spare, const char *reason);
/* "op bob" typed as "!op bob" in the channel by someone on its access list. Ignored if it is no command of ours. */
void cs_fantasy(const char *chan, const char *nick, const char *account, const char *text);

/* groupserv.c ------------------------------------------------------------------------------------------------ */
/* Groups of accounts ("!staff"): one entry in ChanServ ACCESS (or MemoServ SEND) for all of them. */
#define GS_ROLE_MEMBER 1
#define GS_ROLE_MANAGER 2
#define GS_ROLE_FOUNDER 3
int gs_config(toml_node_t *raw, const char *config_path, char *err, size_t errsz); /* [groupserv] */
void *gs_save(void);
void gs_restore(void *old);
void gs_rehashed(void *old, char *kept, size_t keptsz);
int gs_start(char *err, size_t errsz); /* load groupserv.json; -1 + err if it exists but can't be read */
void gs_session_start(void);           /* introduce GroupServ */
int gs_privmsg(const char *target, const char *from_nick, const char *text);
void gs_tick(void);                    /* flush */
void gs_shutdown(void);
int gs_enabled(void);                  /* introduced: groups exist and can be used */
/* The group's role for `account` (GS_ROLE_*), 0 = not a member or no such group. `group` includes the '!'. */
int gs_role(const char *group, const char *account);
int gs_exists(const char *group);
const char *gs_display_name(const char *group); /* as registered, or NULL */
/* Up to `max` member accounts of `group`; returns how many. */
int gs_members(const char *group, char (*out)[64], int max);
/* An account was dropped: out of every group; a group it founded passes to its oldest manager, else member, else is dropped. */
void gs_account_dropped(const char *account);

/* hostserv.c -------------------------------------------------------------------------------------------------- */
int hs_config(toml_node_t *raw, const char *config_path, char *err, size_t errsz); /* [hostserv] */
void *hs_save(void);
void hs_restore(void *old);
void hs_rehashed(void *old, char *kept, size_t keptsz);
int hs_start(char *err, size_t errsz); /* load hostserv.json (the offers); -1 + err if it exists but can't be read */
int hs_enabled(void);                  /* vhosts can be requested and taken */
void hs_session_start(void);           /* introduce HostServ */
int hs_privmsg(const char *target, const char *from_nick, const char *text);
void hs_login(const char *nick, const char *account); /* staff: "N vhost requests are waiting" */
void hs_group_dropped(const char *group);             /* its !group offers go with it */
void hs_tick(void);                                   /* expire offers, flush */
void hs_shutdown(void);

/* botserv.c --------------------------------------------------------------------------------------------------- */
int bs_config(toml_node_t *raw, const char *config_path, char *err, size_t errsz); /* [botserv] */
void *bs_save(void);
void bs_restore(void *old);
void bs_rehashed(void *old, char *kept, size_t keptsz);
int bs_start(char *err, size_t errsz); /* load botserv.json (the bots); -1 + err if it exists but can't be read */
int bs_enabled(void);
void bs_session_start(int hub_ok);     /* introduce BotServ and every bot, if the hub is new enough for them */
int bs_privmsg(const char *target, const char *from_nick, const char *text); /* 1 if `target` is BotServ or one of its bots */
/* A line said in a channel ChanServ or a bot sits in: kickers, then fantasy commands. */
void bs_chan_msg(const char *chan, const char *prefix, const char *nick, const char *account, const char *text, int is_notice);
void bs_registered(cJSON *rec, const char *founder);     /* a channel was registered: [botserv] default_bot goes there */
void bs_joined(cJSON *rec, const char *chan, const char *nick, const char *account); /* someone on the access list joined: their greet */
int bs_prefix(const char *bot, char *out, size_t outsz); /* nick!user@host of a bot that is on the network now, else 0 */
int bs_is_bot(const char *nick);                         /* the name belongs to one of the bots (or to BotServ) */
void bs_refused(const char *nick);                       /* the hub didn't take the bot: somebody has the nick */
int bs_nick_taken(const char *nick);                     /* a user has this nick now: 1 if it is a bot's (they get renamed) */
void bs_nick_freed(const char *nick);                    /* and now nobody has: that bot comes back */
void bs_account_dropped(const char *account);
void bs_group_dropped(const char *group);
void bs_tick(void);
void bs_shutdown(void);

/* tlslink.c -- TLS on the link to the hub ([link] tls = true), so services can run on another machine than the hub. */
struct ssl_st;
typedef struct {
    int enabled;
    int require; /* [link] require_tls: never send a password in plain text to a hub on another machine */
    char fingerprint[65]; /* pin the hub's certificate (lowercase hex SHA-256); "" = verify it against ca_file / the system CAs */
    char ca_file[512];
    char cert[512], key[512]; /* a client certificate for the hub to pin; both or neither */
} svc_tls_cfg_t;
int svc_tls_cfg_equal(const svc_tls_cfg_t *a, const svc_tls_cfg_t *b);
/* TLS client handshake on the connected, blocking `fd` to `host`. NULL (fd untouched) on failure or a certificate that
 * isn't the hub's -- before any password is sent. */
struct ssl_st *svc_tls_connect(int fd, const char *host, const svc_tls_cfg_t *c);
ssize_t svc_tls_read(struct ssl_st *ssl, void *buf, size_t len);        /* read(2) semantics; EAGAIN = would block */
ssize_t svc_tls_write(struct ssl_st *ssl, const void *buf, size_t len); /* write(2) semantics */
int svc_tls_pending(struct ssl_st *ssl);                                /* decrypted bytes already buffered: poll() can't see them */
void svc_tls_close(struct ssl_st *ssl);

/* stats.c -- the stats collector (stats/stats.toml [collector]); every call is a no-op while it's off. */
void st_config(const char *services_config_path); /* finds stats.toml (beside it, or ../stats/); re-read on change */
void st_started(void);
void st_stopping(void);
void st_session_start(void); /* hub link up: ask for the feed */
void st_session_end(void);
void st_tick(void);          /* once a second */
int st_event(irc_message_t *msg); /* SVCSTAT*: 1 if it was one */

#endif
