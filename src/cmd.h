/* Command dispatch. Ported (reduced scope for v1.0.1 -- see the plan) from
 * sekurircd/src/sekurircd/commands.py: one handler per IRC verb, looked up
 * in a dispatch table, with a registration gate enforced before dispatch.
 */
#ifndef SEKURIRCD_CMD_H
#define SEKURIRCD_CMD_H

#include "client.h"
#include "proto.h"
#include "server.h"
#include "netsync.h"
#include "spam.h"

typedef void (*cmd_handler_t)(server_t *srv, client_t *cl, irc_message_t *msg);

typedef struct {
    const char *name;
    cmd_handler_t handler;
    int min_params;
    int needs_registration;
    int oper_only;
} cmd_entry_t;

/* Entry point called once per parsed line -- enforces the registration gate
 * (only NICK/USER/PASS/CAP/PING/QUIT/PONG before registration completes),
 * min_params, and oper_only, then calls the handler. */
void cmd_dispatch(server_t *srv, client_t *cl, irc_message_t *msg);
/* STATS m's remote column: a command a user on another server had this server run (RQUERY). */
void cmd_count_remote(server_t *srv, const char *name);

/* Shared helpers used across cmd_*.c */
void cmd_send_welcome_if_ready(server_t *srv, client_t *cl);
/* PASS [account:]password from before registration: starts that login (1 = now pending, hold the welcome). */
int cmd_pass_login(server_t *srv, client_t *cl);
void err_need_more_params(client_t *cl, const char *cmdname);
void err_no_such_nick(client_t *cl, const char *nick);
void err_no_such_channel(client_t *cl, const char *chan);
void err_not_registered(client_t *cl);
void err_no_privileges(client_t *cl);
void err_lacks_privilege(client_t *cl, unsigned need); /* an oper, but without these OPER_PRIV_* bits */
void err_not_channel_op(client_t *cl, const char *chan);
/* A system NOTICE to `cl` itself, from the server (not from another user) --
 * matches commands._notice_self. */
void notice_self(server_t *srv, client_t *cl, const char *text);
void oper_notice(server_t *srv, client_t *cl, const char *text); /* the same, also to an oper on another server (REHASH, ENCAP) */

/* True if `cl` is silencing `from` (cmd_user.c). Shared with cmd_chan.c so
 * INVITE honours /SILENCE the same way PRIVMSG does. */
int client_is_silencing(client_t *cl, client_t *from);

/* Registration handlers (cmd_reg.c) */
void cmd_nick(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_user(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_pass(server_t *srv, client_t *cl, irc_message_t *msg);
/* Force `target` to `newnick` (announced like a NICK). 0 ok, -1 invalid/taken. */
int force_nick_change(server_t *srv, client_t *target, const char *newnick);
/* [accounts] enforce_nicks: call after a registered client's nick is set. */
/* account services relay (cmd_reg.c) */
client_t *services_agent(server_t *srv);           /* the NickServ service user, or NULL while services are down */
/* A PRIVMSG to `nick` failed with 401: ask MemoServ to tell `cl` how to leave a memo, if that nick is registered. */
void services_offline_hint(server_t *srv, client_t *cl, const char *nick);
void cmd_services_tick(server_t *srv, time_t now);
void cmd_channels_tick(server_t *srv, time_t now);
void cmd_defcon(server_t *srv, client_t *cl, irc_message_t *msg);
void defcon_apply(server_t *srv, int level, time_t until, const char *who, const char *where); /* where: the server a DEFCON GLOBAL came from */
void cmd_svshost(server_t *srv, client_t *cl, const char *host); /* SVSHOST from services: the account's vhost, or "-" for the usual host */
void cmd_svsoper(server_t *srv, client_t *cl, const char *account, const char *privs); /* SVSOPER from services: privs csv, or "-" to take it back */
void cmd_deoper(server_t *srv, client_t *cl, const char *why); /* -o and the oper-only modes, here and on the network */
int cmd_opers_rehash(server_t *srv); /* after a rehash: privileges from [[operators]] as it is now; gone -> de-opered */
void broadcast_chghost(server_t *srv, client_t *cl, const char *old_prefix); /* IRCv3 CHGHOST to cap holders + the network */
void chghost_fallback(server_t *srv, client_t *cl, const char *old_prefix); /* QUIT + JOIN + MODE for local channel-mates without the cap */
struct channel;
int channel_flood_event(server_t *srv, struct channel *chan, char type);
void server_chan_mode(server_t *srv, struct channel *chan, const char *modes, const char *arg);
void svc_command(server_t *srv, client_t *svc, irc_message_t *msg); /* SVSLOGIN/SVSJOIN/SVSNICK/KILL/SVCSASL/SVCREGRESULT */
int client_cert_fingerprint(client_t *cl, char *out, size_t outsz);
void cmd_accept(server_t *srv, client_t *cl, irc_message_t *msg);
struct member;
void channel_reveal_member(struct channel *chan, struct member *m); /* +D: first message / rank reveals a hidden member */
void cmd_markread(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_redact(server_t *srv, client_t *cl, irc_message_t *msg);
/* The effect of a REDACT (local or from another server): drop it from history, tell our members/the recipient with the cap. */
void cmd_apply_redact(server_t *srv, client_t *from, channel_t *chan, client_t *dst, const char *msgid, const char *reason);
void cmd_batch(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_rename(server_t *srv, client_t *cl, irc_message_t *msg);
/* Tell the channel's local members that `cl` joined (honours +D/+u visibility; also pings a guarding service). */
void cmd_channel_rename_apply(struct server *srv, struct channel *chan, struct client *by, const char *newname, const char *reason);
void cmd_announce_join(struct channel *chan, struct client *cl);
void cmd_chathistory(server_t *srv, client_t *cl, irc_message_t *msg);
/* Always-on: tell channel-mates (away-notify) and the network that cl's away state changed. */
void cmd_away_changed(server_t *srv, client_t *cl);
/* +i: `viewer` may not see `u` in WHO, NAMES or a mask search (no shared channel, no auspex, not itself). */
int cmd_invisible_to(const client_t *u, const client_t *viewer);
/* Always-on takeover: JOIN + topic + NAMES of a channel cl is already in, to cl alone. */
void cmd_replay_join(client_t *cl, struct channel *chan);
void cmd_tagmsg(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_globops(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_gnotice(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_chgident(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_setident(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_chgname(server_t *srv, client_t *cl, irc_message_t *msg);
void user_set_realname(server_t *srv, client_t *cl, const char *name);
void cmd_sanick(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_shun(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_unshun(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_eline(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_uneline(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_locops(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_testline(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_clearchan(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_clones(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_userip(server_t *srv, client_t *cl, irc_message_t *msg);
/* After a rehash flipped sasl / chathistory on or off: tell cap-notify clients with CAP NEW / CAP DEL. */
void cmd_cap_notify_changes(server_t *srv, int old_accounts, int old_history, int old_metadata);
int client_apply_real_address(server_t *srv, client_t *cl, const char *ip, const char *hostname);
void cmd_webirc(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_cap(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_isupport(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_ping(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_pong(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_quit(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_authenticate(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_register(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_verify(server_t *srv, client_t *cl, irc_message_t *msg);
/* Bind/clear/report the caller's own account's SASL EXTERNAL cert fingerprint. */
void cmd_cert(server_t *srv, client_t *cl, irc_message_t *msg);
int auth_fail_throttled(const char *ip); /* per-IP failed-password budget shared by logins and password-protected [[vhosts]] */
void auth_fail_record(const char *ip);
void cmd_to_nickserv(server_t *srv, client_t *cl, const char *text); /* as if `cl` had sent /msg NickServ <text> */
void cmd_svc_vhost(server_t *srv, client_t *cl, const char *sub, const char *account, const char *host); /* an oper's VHOST ADD|DEL|LIST, to services */
void cmd_service_alias(server_t *srv, client_t *cl, irc_message_t *msg); /* NS/NICKSERV/CS/CHANSERV */
/* net.c: apply a finished JOB_SASL for AUTH_OPER/AUTH_DIE/AUTH_RESTART
 * (cmd_oper.c) -- `purpose` is an auth_purpose_t (worker.h), passed as int
 * so this header doesn't need to pull in worker.h. */
void cmd_finish_privileged_auth(server_t *srv, client_t *cl, int purpose, int success);

/* Channel handlers (cmd_chan.c) */
void cmd_join(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_part(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_topic(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_names(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_list(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_kick(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_mode(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_invite(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_knock(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_links(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_map(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_sajoin(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_sapart(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_samode(server_t *srv, client_t *cl, irc_message_t *msg);
/* Parses+applies a MODE modestring to `chan`, broadcasting the result.
 * `is_full_op` gates non-halfop-safe letters. Exposed (not static) so
 * link.c can apply a trusted services link's MODE (ACCESS/IDENTIFY
 * op-grants) through the same one implementation. */
void cmd_apply_channel_mode(server_t *srv, client_t *cl, channel_t *chan,
                             const char *modestring, const char **args, int nargs, int is_full_op);
/* Unconditional JOIN with no key/limit/ban/invite checks -- used for
 * [channels] auto_join (same "bypass the usual join gate" role as
 * commands.force_join in the Python daemon). */
void cmd_force_join(server_t *srv, client_t *cl, const char *chan_name);
/* `target`, a member, out of the channel, as `by` (an oper or a service: nothing is checked). The channel may be empty afterwards:
 * server_maybe_drop_channel() is the caller's. */
void cmd_force_kick(server_t *srv, client_t *by, channel_t *chan, client_t *target, const char *reason);
void cmd_svsjoin(server_t *srv, client_t *cl, const char *list); /* SVSJOIN: a login's AJOIN list, through the JOIN checks */

/* User handlers (cmd_user.c) */
void cmd_privmsg(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_notice(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_whois(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_who(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_whowas(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_away(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_setname(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_metadata(server_t *srv, client_t *cl, irc_message_t *msg); /* metadata.c */
const char *batch_open(server_t *srv, client_t *cl, const char *type, const char *arg);
void batch_close(server_t *srv, client_t *cl, const char *bid);
void cmd_userhost(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_ison(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_monitor(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_watch(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_silence(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_glob(server_t *srv, client_t *cl, irc_message_t *msg);

/* Oper handlers (cmd_oper.c) */
void cmd_oper(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_kill(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_wallops(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_rehash(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_die(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_restart(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_vhost(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_chghost(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_sethost(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_kline(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_gline(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_zline(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_unkline(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_ungline(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_unzline(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_squit(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_connect(server_t *srv, client_t *cl, irc_message_t *msg);

/* Info handlers (cmd_info.c) */
void cmd_version(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_time(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_motd(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_rules(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_opermotd(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_lusers(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_uptime(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_uptime_str(server_t *srv, char *out, size_t outsz); /* "Server Up 3 days 01:02:03" */
void cmd_admin(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_stats(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_trace(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_servlist(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_squery(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_info(server_t *srv, client_t *cl, irc_message_t *msg);
void cmd_help(server_t *srv, client_t *cl, irc_message_t *msg);

#endif /* SEKURIRCD_CMD_H */
