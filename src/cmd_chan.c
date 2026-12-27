/* Channels: JOIN, PART, TOPIC, NAMES, LIST, KICK, MODE, INVITE, KNOCK,
 * LINKS, MAP, SAJOIN, SAPART, SAMODE. Ported from commands.py's channel
 * handlers. Not yet ported: STATUSMSG delivery lives in cmd_user.c
 * (PRIVMSG/NOTICE); EXTBAN a: lives in channel.c's mask matcher. */
#include "cmd.h"
#include "metadata.h"
#include "xline.h"
#include "net.h"
#include "history.h"
#include "link.h"
#include "log.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <limits.h>
#include <string.h>
#include <strings.h>
#include <time.h>

#define KICK_MAX_REASON 300 /* the most [limits] kick_length may be: the reason buffer's size */

#define invite_key_of(c) client_invite_key(c)

static void send_names(client_t *cl, channel_t *chan) {
    char line[400];
    size_t pos = 0;
    line[0] = '\0';
    /* ":server 353 nick = #chan :" + the names + CRLF must fit in 512 */
    size_t overhead = strlen(cl->srv->cfg.server.name) + strlen(cl->nick) + strlen(chan->name) + 16;
    size_t budget = overhead < 510 - 64 ? 510 - overhead : 64;
    if (budget > sizeof line - 1) budget = sizeof line - 1;
    const char *chantype = "=";
    if (chan->modes & CMODE_S) chantype = "@"; /* secret wins over private */
    else if (chan->modes & CMODE_P) chantype = "*";

    int multi = cl->caps & CAP_MULTI_PREFIX;
    int userhost = cl->caps & CAP_USERHOST_IN_NAMES;

    member_t *m, *tmp;
    member_t *viewer = channel_find_member(chan, cl);
    HASH_ITER(hh, chan->members, m, tmp) {
        if (!channel_member_visible(chan, m, viewer)) continue; /* +D not yet revealed / +u unranked */
        if (!viewer && cmd_invisible_to(m->client, cl)) continue; /* outsiders don't see +i members, as in WHO */
        char nickbuf[NICKLEN + HOSTLEN + 8];
        char rankch[8];
        channel_rank_prefix(m->rank, multi, rankch);
        if (userhost) snprintf(nickbuf, sizeof nickbuf, "%s%s!%s@%s", rankch, m->client->nick, client_ident(m->client), m->client->host);
        else snprintf(nickbuf, sizeof nickbuf, "%s%s", rankch, m->client->nick);
        size_t nl = strlen(nickbuf);
        if (pos && pos + nl + 1 > budget) {
            const char *p[] = {chantype, chan->name};
            client_reply(cl, N_NAMEREPLY, p, 2, line);
            pos = 0;
            line[0] = '\0';
        }
        if (pos > 0) line[pos++] = ' ';
        memcpy(line + pos, nickbuf, nl);
        pos += nl;
        line[pos] = '\0';
    }
    const char *p[] = {chantype, chan->name};
    client_reply(cl, N_NAMEREPLY, p, 2, line);
    const char *pe[] = {chan->name};
    client_reply(cl, N_ENDOFNAMES, pe, 1, "End of /NAMES list.");
}

static void send_join_burst(client_t *cl, channel_t *chan);

void cmd_announce_join(channel_t *chan, client_t *cl) {
    char prefix[320];
    client_prefix(cl, prefix, sizeof prefix);

    /* IRCv3 extended-join: JOIN carries the account (or "*") and realname
     * for members that negotiated it; everyone else gets the plain form. */
    char plain_join[400], ext_join[600];
    const char *p1[] = {chan->name};
    irc_build(plain_join, sizeof plain_join, NULL, 0, prefix, "JOIN", p1, 1, NULL);
    const char *p2[] = {chan->name, cl->account[0] ? cl->account : "*"};
    irc_build(ext_join, sizeof ext_join, NULL, 0, prefix, "JOIN", p2, 2, cl->realname);

    char account_line[300];
    const char *p3[] = {cl->account};
    irc_build(account_line, sizeof account_line, NULL, 0, prefix, "ACCOUNT", p3, 1, NULL);

    char avatar_line[600];
    if (cl->avatar) metadata_line(cl->srv, cl, avatar_line, sizeof avatar_line);

    server_history_event(cl->srv, chan, plain_join);
    member_t *m, *tmp;
    member_t *subject = channel_find_member(chan, cl);
    HASH_ITER(hh, chan->members, m, tmp) {
        if (subject && !channel_member_visible(chan, subject, m)) continue; /* +D hidden / +u audience: this member isn't told */
        server_fbatch_send(cl->srv, m->client, (m->client->caps & CAP_EXTENDED_JOIN) ? ext_join : plain_join); /* netjoin batch during a burst */
        /* account-notify's own ACCOUNT line would just duplicate what
         * extended-join already embedded in JOIN -- skip it for those. */
        if (cl->account[0] && (m->client->caps & CAP_ACCOUNT_NOTIFY) && !(m->client->caps & CAP_EXTENDED_JOIN))
            server_fbatch_send(cl->srv, m->client, account_line); /* after its JOIN, in the same batch */
        if (cl->avatar && m != subject && (m->client->caps & CAP_META_AVATAR)) server_fbatch_send(cl->srv, m->client, avatar_line);
    }
    link_notify_channel_join(chan, cl);
    if (!cl->remote) send_join_burst(cl, chan); /* a remote user's topic/NAMES come from its own server */
}

/* Topic + (unless draft/no-implicit-names) the member list: what a client gets right after joining. */
static void send_join_burst(client_t *cl, channel_t *chan) {
    if ((cl->caps & CAP_READ_MARKER) && cl->account[0]) { /* draft/read-marker: where this account stopped reading here */
        long long ms = server_marker_get(cl->srv, cl->account, chan->name);
        char line[300], val[80], ts[40];
        if (ms > 0) { irc_iso8601_from_ms(ts, sizeof ts, ms); snprintf(val, sizeof val, "timestamp=%s", ts); }
        else snprintf(val, sizeof val, "timestamp=*");
        const char *p[] = {chan->name, val};
        irc_build(line, sizeof line, NULL, 0, cl->srv->cfg.server.name, "MARKREAD", p, 2, NULL);
        client_send(cl, line);
    }
    if (chan->topic[0]) { /* no topic: say nothing on join (331 only answers TOPIC) */
        const char *pt[] = {chan->name};
        client_reply(cl, N_TOPIC, pt, 1, chan->topic);
        char tbuf[32];
        snprintf(tbuf, sizeof tbuf, "%ld", (long)chan->topic_time);
        const char *p3[] = {chan->name, chan->topic_setter, tbuf};
        client_reply(cl, N_TOPICWHOTIME, p3, 3, NULL);
    }
    if (!(cl->caps & CAP_NO_IMPLICIT_NAMES)) send_names(cl, chan); /* draft/no-implicit-names: client will ask itself */
    metadata_send_channel(cl->srv, cl, chan, 0);
}

/* +D: the member has spoken (or been given a rank): tell everyone who can now see them that they joined. */
void channel_reveal_member(channel_t *chan, member_t *m) {
    if (!m->hidden) return;
    m->hidden = 0;
    client_t *cl = m->client;
    char prefix[320];
    client_prefix(cl, prefix, sizeof prefix);
    char plain[400], ext[600];
    const char *p1[] = {chan->name};
    irc_build(plain, sizeof plain, NULL, 0, prefix, "JOIN", p1, 1, NULL);
    const char *p2[] = {chan->name, cl->account[0] ? cl->account : "*"};
    irc_build(ext, sizeof ext, NULL, 0, prefix, "JOIN", p2, 2, cl->realname);
    member_t *r, *tmp;
    HASH_ITER(hh, chan->members, r, tmp) {
        if (r == m || !channel_member_visible(chan, m, r)) continue; /* the member already saw their own join */
        client_send(r->client, (r->client->caps & CAP_EXTENDED_JOIN) ? ext : plain);
        metadata_send(r->client, cl);
    }
}

static int n_channels_of(client_t *cl) {
    int n = 0;
    for (chan_node_t *n2 = cl->channels; n2; n2 = n2->next) n++;
    return n;
}

void cmd_replay_join(client_t *cl, channel_t *chan) {
    char prefix[320], line[600];
    client_prefix(cl, prefix, sizeof prefix);
    if (cl->caps & CAP_EXTENDED_JOIN) irc_build(line, sizeof line, NULL, 0, prefix, "JOIN", (const char *[]){chan->name, cl->account[0] ? cl->account : "*"}, 2, cl->realname);
    else irc_build(line, sizeof line, NULL, 0, prefix, "JOIN", (const char *[]){chan->name}, 1, NULL);
    client_send(cl, line);
    send_join_burst(cl, chan);
}

void cmd_force_join(server_t *srv, client_t *cl, const char *chan_name) {
    if (!irc_valid_channel(chan_name, srv->cfg.limits.channel_length)) return;
    channel_t *existing = server_find_channel(srv, chan_name);
    int is_new = (existing == NULL);
    channel_t *chan = existing ? existing : server_get_or_create_channel(srv, chan_name);
    if (!chan) return;
    if (channel_find_member(chan, cl)) return;
    member_t *m = channel_add_member(chan, cl);
    if (!m) { server_maybe_drop_channel(srv, chan); return; }
    /* Only op on actually creating the channel, matching do_join_one --
     * "first member currently present" also fired for the first (re)join of
     * an existing, previously-emptied +P channel, handing ops to whoever
     * happened to reconnect first rather than nobody, as a normal JOIN of
     * the same channel would. */
    if (is_new) m->rank |= RANK_OP;
    if (server_attach_membership(cl, chan) != 0) {
        channel_remove_member(chan, cl);
        server_maybe_drop_channel(srv, chan);
        return;
    }
    cmd_announce_join(chan, cl);
    netsync_chan_join(srv, chan, cl, is_new);
}

static void do_join_one(server_t *srv, client_t *cl, const char *chan_name, const char *key);

/* +L: a JOIN refused because the channel is full (+l) or invite-only (+i) is forwarded to the +L target instead.
 * One hop only -- the target's own +L isn't followed, so two channels can't bounce a user around forever. */
static int g_redirect_depth;
/* +L (to == NULL) or a ~f: forward ban (to = its channel). One hop only. */
static int try_redirect(server_t *srv, client_t *cl, channel_t *chan, const char *to) {
    if (!to && (!(chan->modes & CMODE_REDIRECT) || !chan->redirect[0])) return 0;
    if (g_redirect_depth || !irc_valid_channel(to ? to : chan->redirect, srv->cfg.limits.channel_length)) return 0;
    char target[CHAN_NAMELEN];
    snprintf(target, sizeof target, "%s", to ? to : chan->redirect);
    const char *p[] = {chan->name, target};
    client_reply(cl, N_LINKCHANNEL, p, 2, "Forwarding to another channel");
    g_redirect_depth = 1;
    do_join_one(srv, cl, target, NULL);
    g_redirect_depth = 0;
    return 1;
}

static void do_join_one(server_t *srv, client_t *cl, const char *chan_name, const char *key) {
    if (!irc_valid_channel(chan_name, srv->cfg.limits.channel_length)) {
        err_no_such_channel(cl, chan_name);
        return;
    }
    if (srv->cfg.debug_channel.enabled && !(cl->umodes & UMODE_O)) {
        char cf1[CHAN_NAMELEN], cf2[CHAN_NAMELEN];
        irc_casefold(cf1, sizeof cf1, chan_name);
        irc_casefold(cf2, sizeof cf2, srv->cfg.debug_channel.name);
        if (strcmp(cf1, cf2) == 0) { err_no_such_channel(cl, chan_name); return; }
    }
    if (!OPER_CAN(cl, OPER_PRIV_OVERRIDE) && !cl->is_service) { /* RESV: a reserved name; those already in it stay */
        const char *why = xline_match(srv, 'R', chan_name);
        if (why) {
            char m[300];
            snprintf(m, sizeof m, "Channel is reserved: %s", why);
            const char *p[] = {chan_name};
            client_reply(cl, N_UNAVAILRESOURCE, p, 1, m);
            return;
        }
    }
    channel_t *chan = server_find_channel(srv, chan_name);
    /* Already in: nothing happens, as on other ircds. A client's autojoin lands here whenever it resumes an always-on
     * session or NickServ AJOIN got there first. */
    if (chan && channel_find_member(chan, cl)) return;
    if (n_channels_of(cl) >= srv->cfg.limits.channels_per_user && !OPER_CAN(cl, OPER_PRIV_OVERRIDE)) {
        const char *p[] = {chan_name};
        client_reply(cl, N_TOOMANYCHANNELS, p, 1, "You have joined too many channels");
        return;
    }
    int is_new = (chan == NULL);

    if (is_new) {
        if (srv->cfg.channels.restrict_creation && !OPER_CAN(cl, OPER_PRIV_OVERRIDE)) {
            int allowed = 0;
            for (int i = 0; i < srv->cfg.channels.n_allowed_channels; i++) {
                if (strcasecmp(srv->cfg.channels.allowed_channels[i], chan_name) == 0) { allowed = 1; break; }
            }
            if (!allowed) { err_no_such_channel(cl, chan_name); return; }
        }
        chan = server_get_or_create_channel(srv, chan_name);
        if (!chan) { err_no_such_channel(cl, chan_name); return; }
    } else if (!OPER_CAN(cl, OPER_PRIV_OVERRIDE)) {
        ban_extra_t bx = {cl->realname, (cl->umodes & UMODE_Z) != 0, cl};
        channel_set_ban_extra(&bx); /* for ~r/~z/~j in +b/+e/+I */
        if ((chan->modes & CMODE_I) && !channel_is_invited(chan, invite_key_of(cl), cl->nick, cl->user, cl->host, cl->account, cl->ident_confirmed)) {
            const char *p[] = {chan->name};
            if (try_redirect(srv, cl, chan, NULL)) return;
            client_reply(cl, N_INVITEONLYCHAN, p, 1, "Cannot join channel (+i)");
            return;
        }
        if ((chan->modes & CMODE_K) && chan->key[0] && (!key || strcmp(key, chan->key) != 0)) {
            const char *p[] = {chan->name};
            client_reply(cl, N_NOCHANNELKEY, p, 1, "Cannot join channel (+k)");
            return;
        }
        if ((chan->modes & CMODE_L) && chan->limit > 0 && channel_member_count(chan) >= chan->limit) {
            const char *p[] = {chan->name};
            if (try_redirect(srv, cl, chan, NULL)) return;
            client_reply(cl, N_CHANNELISFULL, p, 1, "Cannot join channel (+l)");
            return;
        }
        if (channel_is_banned(chan, cl->nick, cl->user, cl->host, cl->realhost, cl->ip, cl->account, cl->ident_confirmed)) {
            const char *p[] = {chan->name};
            char fwd[CHAN_NAMELEN];
            if (channel_ban_forward(chan, cl->nick, cl->user, cl->host, cl->realhost, cl->ip, cl->account, cl->ident_confirmed, fwd, sizeof fwd)
                && try_redirect(srv, cl, chan, fwd)) return; /* ~f:#chan: banned here, sent there */
            client_reply(cl, N_BANNED, p, 1, "Cannot join channel (+b)");
            return;
        }
        if ((chan->modes & CMODE_Z) && !(cl->umodes & UMODE_Z)) {
            const char *p[] = {chan->name};
            client_reply(cl, N_SECUREONLYCHAN, p, 1, "Cannot join channel (+z, requires a secure connection)");
            return;
        }
        if ((chan->modes & CMODE_REGONLY) && !cl->account[0]) {
            const char *p[] = {chan->name};
            client_reply(cl, N_NEEDREGGEDNICK, p, 1, "Cannot join channel (+R, requires a registered account)");
            return;
        }
        if ((chan->modes & CMODE_OPERONLY) && !(cl->umodes & UMODE_O)) { /* any oper; override skips this whole block */
            const char *p[] = {chan->name};
            client_reply(cl, N_NEEDREGGEDNICK, p, 1, "Cannot join channel (+O, IRC operators only)");
            return;
        }
        if ((chan->modes & CMODE_JTHROT) && chan->jt_joins > 0) {
            time_t now = time(NULL);
            if (now - chan->jt_start >= chan->jt_secs) { chan->jt_start = now; chan->jt_count = 0; }
            if (++chan->jt_count > chan->jt_joins) { /* attempts count too, so a retry loop can't slip through */
                const char *p[] = {chan->name};
                client_reply(cl, N_CHANNELISFULL, p, 1, "Cannot join channel (+j, joining too fast -- try again shortly)");
                return;
            }
        }
    }

    member_t *m = channel_add_member(chan, cl);
    if (!m) { server_maybe_drop_channel(srv, chan); err_no_such_channel(cl, chan_name); return; }
    if (is_new) m->rank |= RANK_OP;
    if ((chan->modes & CMODE_DELAYJOIN) && m->rank == 0) m->hidden = 1; /* +D: invisible until they speak */
    channel_invite_remove(chan, invite_key_of(cl));
    if (server_attach_membership(cl, chan) != 0) {
        channel_remove_member(chan, cl);
        server_maybe_drop_channel(srv, chan);
        err_no_such_channel(cl, chan_name);
        return;
    }
    cmd_announce_join(chan, cl);
    netsync_chan_join(srv, chan, cl, is_new);
    if (!is_new && !OPER_CAN(cl, OPER_PRIV_IMMUNE)) channel_flood_event(srv, chan, 'j');
}

/* SVSJOIN from services (the account's NickServ SET AJOIN list, comma-separated): each channel goes through the normal
 * JOIN checks (+b +i +k +l +R +z ...), so a refusal is announced like a typed JOIN -- but a channel they are already in
 * is skipped quietly, since a login can repeat the list. */
void cmd_svsjoin(server_t *srv, client_t *cl, const char *list) {
    char buf[512];
    snprintf(buf, sizeof buf, "%s", list);
    char *save = NULL;
    for (char *name = strtok_r(buf, ",", &save); name; name = strtok_r(NULL, ",", &save)) {
        if (!irc_valid_channel(name, srv->cfg.limits.channel_length)) continue;
        channel_t *chan = server_find_channel(srv, name);
        if (chan && channel_find_member(chan, cl)) continue;
        do_join_one(srv, cl, name, NULL);
    }
}

void cmd_join(server_t *srv, client_t *cl, irc_message_t *msg) {
    if (strcmp(msg->params[0], "0") == 0) { /* RFC 2812: JOIN 0 leaves every channel */
        int total = n_channels_of(cl), n = 0;
        char (*names)[CHAN_NAMELEN] = total > 0 ? malloc((size_t)total * sizeof *names) : NULL;
        if (!names) return;
        for (chan_node_t *c = cl->channels; c && n < total; c = c->next) snprintf(names[n++], CHAN_NAMELEN, "%s", c->chan->name);
        for (int i = 0; i < n; i++) { /* one at a time: cmd_part copies its list into a fixed buffer */
            irc_message_t part = {.command = "PART", .nparams = 1};
            part.params[0] = names[i];
            cmd_part(srv, cl, &part);
        }
        free(names);
        return;
    }
    char chanlist[600];
    snprintf(chanlist, sizeof chanlist, "%s", msg->params[0]);
    char keylist[600];
    keylist[0] = '\0';
    if (msg->nparams > 1) snprintf(keylist, sizeof keylist, "%s", msg->params[1]);

    char *chan_save = NULL, *key_save = NULL;
    char *chan_tok = strtok_r(chanlist, ",", &chan_save);
    char *key_tok = keylist[0] ? strtok_r(keylist, ",", &key_save) : NULL;
    while (chan_tok) {
        do_join_one(srv, cl, chan_tok, key_tok);
        chan_tok = strtok_r(NULL, ",", &chan_save);
        if (key_tok) key_tok = strtok_r(NULL, ",", &key_save);
    }
}

void cmd_part(server_t *srv, client_t *cl, irc_message_t *msg) {
    char chanlist[600];
    snprintf(chanlist, sizeof chanlist, "%s", msg->params[0]);
    const char *reason = msg->nparams > 1 ? irc_join_params(msg, 1) : NULL;
    if (reason && spam_check_text(srv, cl, SPAM_T_PART, reason)) reason = NULL;

    char *save = NULL;
    char *tok = strtok_r(chanlist, ",", &save);
    while (tok) {
        channel_t *chan = server_find_channel(srv, tok);
        member_t *m = chan ? channel_find_member(chan, cl) : NULL;
        if (!chan) err_no_such_channel(cl, tok);
        else if (!m) {
            const char *p[] = {tok};
            client_reply(cl, N_NOTONCHANNEL, p, 1, "You're not on that channel");
        } else {
            char prefix[320];
            client_prefix(cl, prefix, sizeof prefix);
            char line[510];
            const char *p[] = {chan->name};
            irc_build(line, sizeof line, NULL, 0, prefix, "PART", p, 1, PRIVACY_REASON(srv, reason));
            netsync_chan_part(srv, chan, cl, reason);
            server_history_event(srv, chan, line);
            { /* only members who could see them in the channel see them leave (+D hidden, +u audience) */
                member_t *pm, *ptmp;
                HASH_ITER(hh, chan->members, pm, ptmp)
                    if (channel_member_visible(chan, m, pm)) client_send(pm->client, line);
            }
            channel_remove_member(chan, cl);
            server_detach_membership(cl, chan);
            server_maybe_drop_channel(srv, chan);
            log_info("chan", "%s left %s", cl->nick, tok);
        }
        tok = strtok_r(NULL, ",", &save);
    }
}

/* RENAME <old> <new> [:reason] (draft/channel-rename): a chanop renames a live channel, keeping members, modes,
 * bans and topic. Clients that negotiated the cap get a RENAME; the rest see themselves part and rejoin. */
void cmd_rename(server_t *srv, client_t *cl, irc_message_t *msg) {
    const char *oldname = msg->params[0], *newname = msg->params[1];
    const char *reason = msg->nparams > 2 ? irc_join_params(msg, 2) : "No reason";
    channel_t *chan = server_find_channel(srv, oldname);
    if (!chan) { err_no_such_channel(cl, oldname); return; }
    member_t *me = channel_find_member(chan, cl);
    if (!me && !OPER_CAN(cl, OPER_PRIV_OVERRIDE)) { const char *p[] = {chan->name}; client_reply(cl, N_NOTONCHANNEL, p, 1, "You're not on that channel"); return; }
    if (!OPER_CAN(cl, OPER_PRIV_OVERRIDE) && !(me->rank & (RANK_OP | RANK_HALFOP))) { err_not_channel_op(cl, chan->name); return; }
    char fail[300];
    const char *fp[] = {"RENAME", NULL, chan->name, newname};
    const char *code = NULL, *desc = NULL;
    char ncf[CHAN_NAMELEN];
    irc_casefold(ncf, sizeof ncf, newname);
    channel_t *clash = irc_valid_channel(newname, srv->cfg.limits.channel_length) ? server_find_channel(srv, newname) : NULL;
    if (!irc_valid_channel(newname, srv->cfg.limits.channel_length)) { code = "CANNOT_RENAME"; desc = "That is not a valid channel name"; }
    else if (clash && clash != chan) { code = "CHANNEL_NAME_IN_USE"; desc = "A channel with that name already exists"; }
    else if (chan->modes & CMODE_R) { code = "CANNOT_RENAME"; desc = "A registered channel can't be renamed"; }
    else if (srv->cfg.debug_channel.enabled) {
        char dcf[CHAN_NAMELEN];
        irc_casefold(dcf, sizeof dcf, srv->cfg.debug_channel.name);
        if (strcmp(dcf, ncf) == 0) { code = "CANNOT_RENAME"; desc = "That name is reserved"; }
    }
    if (code) {
        fp[1] = code;
        irc_build(fail, sizeof fail, NULL, 0, srv->cfg.server.name, "FAIL", fp, 4, desc);
        client_send(cl, fail);
        return;
    }
    char old_display[CHAN_NAMELEN];
    snprintf(old_display, sizeof old_display, "%s", chan->name);
    cmd_channel_rename_apply(srv, chan, cl, newname, reason);
    netsync_chan_rename(srv, chan, cl, old_display, reason);
    log_info("chan", "%s renamed %s to %s", cl->nick, old_display, newname);
}

/* The rename itself, shared by the local RENAME command and one arriving from another server: rekey the channel and
 * tell its LOCAL members (RENAME for clients with the cap, a part+join for the rest). */
void cmd_channel_rename_apply(server_t *srv, channel_t *chan, client_t *by, const char *newname, const char *reason) {
    char ncf[CHAN_NAMELEN];
    irc_casefold(ncf, sizeof ncf, newname);
    char old_display[CHAN_NAMELEN];
    snprintf(old_display, sizeof old_display, "%s", chan->name);
    client_t *cl = by;
    char prefix[320], rename_line[500];
    client_prefix(cl, prefix, sizeof prefix);
    const char *rp[] = {old_display, newname};
    irc_build(rename_line, sizeof rename_line, NULL, 0, prefix, "RENAME", rp, 2, reason);

    HASH_DEL(srv->channels, chan);
    history_rename_channel(srv, old_display, newname);
    snprintf(chan->name, sizeof chan->name, "%s", newname);
    snprintf(chan->casefold_name, sizeof chan->casefold_name, "%s", ncf);
    HASH_ADD_STR(srv->channels, casefold_name, chan);
    server_marker_rename(srv, old_display, newname);
    /* To services the new name is a new channel: a registered one (empty until now) gets +r/MLOCK/SECUREOPS like after a
     * JOIN created it. Without this, renaming any channel onto a registered name walked past ChanServ entirely. */
    link_notify_channel_new(srv, chan, NULL);

    member_t *m, *tmp;
    HASH_ITER(hh, chan->members, m, tmp) {
        if (m->client->remote) continue;
        if (m->client->caps & CAP_CHANNEL_RENAME) { client_send(m->client, rename_line); continue; }
        char mp[320], part[500], join[400];
        client_prefix(m->client, mp, sizeof mp);
        const char *pp[] = {old_display};
        irc_build(part, sizeof part, NULL, 0, mp, "PART", pp, 1, reason);
        const char *jp[] = {chan->name};
        irc_build(join, sizeof join, NULL, 0, mp, "JOIN", jp, 1, NULL);
        client_send(m->client, part);
        client_send(m->client, join);
        send_join_burst(m->client, chan);
    }
}

/* --- SAJOIN / SAPART (oper-only overrides) ---------------------------------- */

void cmd_sajoin(server_t *srv, client_t *cl, irc_message_t *msg) {
    client_t *target = server_find_user(srv, msg->params[0]);
    if (!target) { err_no_such_nick(cl, msg->params[0]); return; }
    if (target->remote) { netsync_encap(srv, cl, target, "SAJOIN", msg->params + 1, msg->nparams - 1); return; }
    char joined[600] = "";
    char chanlist[600];
    snprintf(chanlist, sizeof chanlist, "%s", msg->params[1]);
    char *save = NULL;
    for (char *tok = strtok_r(chanlist, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
        if (!irc_valid_channel(tok, srv->cfg.limits.channel_length)) { err_no_such_channel(cl, tok); continue; }
        channel_t *existing = server_find_channel(srv, tok);
        if (existing && channel_find_member(existing, target)) {
            client_reply(cl, N_USERONCHANNEL, (const char *[]){target->nick, tok}, 2, "is already on channel");
            continue;
        }
        cmd_force_join(srv, target, tok);
        if (joined[0]) strncat(joined, ", ", sizeof joined - strlen(joined) - 1);
        strncat(joined, tok, sizeof joined - strlen(joined) - 1);
    }
    if (joined[0]) {
        char m[700];
        snprintf(m, sizeof m, "%s joined: %s", target->nick, joined);
        oper_notice(srv, cl, m);
        log_info("chan", "%s SAJOINed %s to %s", cl->nick, target->nick, joined);
        char snote[800];
        snprintf(snote, sizeof snote, "%s used SAJOIN to put %s in %s", cl->nick, target->nick, joined);
        server_notify_opers(srv, snote);
    }
}

void cmd_sapart(server_t *srv, client_t *cl, irc_message_t *msg) {
    client_t *target = server_find_user(srv, msg->params[0]);
    if (!target) { err_no_such_nick(cl, msg->params[0]); return; }
    if (msg->nparams > 2) irc_join_params(msg, 2);
    if (target->remote) { netsync_encap(srv, cl, target, "SAPART", msg->params + 1, msg->nparams - 1); return; }
    const char *reason = msg->nparams > 2 ? msg->params[2] : cl->nick;
    char parted[600] = "";
    char chanlist[600];
    snprintf(chanlist, sizeof chanlist, "%s", msg->params[1]);
    char *save = NULL;
    for (char *tok = strtok_r(chanlist, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
        channel_t *chan = server_find_channel(srv, tok);
        if (!chan) { err_no_such_channel(cl, tok); continue; }
        if (!channel_find_member(chan, target)) {
            client_reply(cl, N_USERNOTINCHANNEL, (const char *[]){target->nick, chan->name}, 2, "They aren't on that channel");
            continue;
        }
        char prefix[320];
        client_prefix(target, prefix, sizeof prefix);
        char line[500];
        const char *p[] = {chan->name};
        irc_build(line, sizeof line, NULL, 0, prefix, "PART", p, 1, PRIVACY_REASON(srv, reason));
        server_broadcast_channel(chan, line, NULL);
        netsync_chan_part(srv, chan, target, reason);
        char chan_name_buf[CHAN_NAMELEN];
        snprintf(chan_name_buf, sizeof chan_name_buf, "%s", chan->name); /* chan may be freed below */
        channel_remove_member(chan, target);
        server_detach_membership(target, chan);
        server_maybe_drop_channel(srv, chan);
        if (parted[0]) strncat(parted, ", ", sizeof parted - strlen(parted) - 1);
        strncat(parted, chan_name_buf, sizeof parted - strlen(parted) - 1);
    }
    if (parted[0]) {
        char m[700];
        snprintf(m, sizeof m, "%s parted: %s", target->nick, parted);
        oper_notice(srv, cl, m);
        log_info("chan", "%s SAPARTed %s from %s", cl->nick, target->nick, parted);
        char snote[800];
        snprintf(snote, sizeof snote, "%s used SAPART to remove %s from %s", cl->nick, target->nick, parted);
        server_notify_opers(srv, snote);
    }
}

void cmd_topic(server_t *srv, client_t *cl, irc_message_t *msg) {
    const char *chan_name = msg->params[0];
    channel_t *chan = server_find_channel(srv, chan_name);
    if (!chan) { err_no_such_channel(cl, chan_name); return; }
    member_t *m = channel_find_member(chan, cl);
    /* anyone may read a public channel's topic (as LIST shows it); +s/+p ones (but for auspex opers) and changing it need membership */
    if ((!m && msg->nparams >= 2) || channel_hidden_from(chan, cl)) {
        const char *p[] = {chan->name};
        client_reply(cl, N_NOTONCHANNEL, p, 1, "You're not on that channel");
        return;
    }

    if (msg->nparams < 2) {
        if (chan->topic[0]) {
            const char *p[] = {chan->name};
            client_reply(cl, N_TOPIC, p, 1, chan->topic);
            char tbuf[32];
            snprintf(tbuf, sizeof tbuf, "%ld", (long)chan->topic_time);
            const char *p3[] = {chan->name, chan->topic_setter, tbuf};
            client_reply(cl, N_TOPICWHOTIME, p3, 3, NULL);
        } else {
            const char *p[] = {chan->name};
            client_reply(cl, N_NOTOPIC, p, 1, "No topic is set");
        }
        return;
    }

    if ((chan->modes & CMODE_T) && !channel_has_ops(chan, cl) && !OPER_CAN(cl, OPER_PRIV_OVERRIDE)) {
        err_not_channel_op(cl, chan->name);
        return;
    }
    const char *newtopic = irc_join_params(msg, 1);
    if (spam_check_text(srv, cl, SPAM_T_TOPIC, newtopic)) return;
    snprintf(chan->topic, (size_t)srv->cfg.limits.topic_length + 1, "%s", newtopic); /* TOPICLEN (<= TOPIC_MAX_LEN): longer would overflow the broadcast line */
    client_prefix(cl, chan->topic_setter, sizeof chan->topic_setter);
    chan->topic_time = time(NULL);

    char prefix[320];
    client_prefix(cl, prefix, sizeof prefix);
    char line[510];
    const char *p[] = {chan->name};
    irc_build(line, sizeof line, NULL, 0, prefix, "TOPIC", p, 1, chan->topic);
    server_broadcast_channel(chan, line, NULL);
    netsync_chan_topic(srv, chan, cl, chan->topic);
}

void cmd_names(server_t *srv, client_t *cl, irc_message_t *msg) {
    if (msg->nparams < 1) {
        const char *star[] = {"*"};
        client_reply(cl, N_ENDOFNAMES, star, 1, "End of /NAMES list.");
        return;
    }
    char chanlist[600];
    snprintf(chanlist, sizeof chanlist, "%s", msg->params[0]);
    char *save = NULL;
    char *tok = strtok_r(chanlist, ",", &save);
    while (tok) {
        channel_t *chan = server_find_channel(srv, tok);
        if (chan) {
            if (channel_hidden_from(chan, cl) || (srv->cfg.privacy.names_members_only && !OPER_CAN(cl, OPER_PRIV_AUSPEX) && !channel_find_member(chan, cl))) {
                const char *pe[] = {chan->name};
                client_reply(cl, N_ENDOFNAMES, pe, 1, "End of /NAMES list.");
            } else {
                send_names(cl, chan);
            }
        } else {
            const char *pe[] = {tok};
            client_reply(cl, N_ENDOFNAMES, pe, 1, "End of /NAMES list.");
        }
        tok = strtok_r(NULL, ",", &save);
    }
}

void cmd_list(server_t *srv, client_t *cl, irc_message_t *msg) {
    client_reply(cl, N_LISTSTART, (const char *[]){"Channel"}, 1, "Users  Name");

    int have_wanted = 0;
    char wanted[32][CHAN_NAMELEN];
    int n_wanted = 0;
    char masks[32][CHAN_NAMELEN];
    int n_masks = 0;
    char neg_masks[32][CHAN_NAMELEN]; /* ELIST 'N': !mask excludes a match */
    int n_neg = 0;
    int min_users = -1, max_users = -1;

    if (msg->nparams > 0 && msg->params[0][0]) {
        char buf[600];
        snprintf(buf, sizeof buf, "%s", msg->params[0]);
        char *save = NULL;
        for (char *tok = strtok_r(buf, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
            if (!tok[0]) continue;
            int negate = tok[0] == '!' && tok[1];
            const char *body = negate ? tok + 1 : tok;
            /* A '#'-led token is only an exact channel name if it has no
             * glob characters -- "#*linux*" is a pattern (ELIST 'M'), not a
             * request for a literal channel named "#*linux*". */
            int is_pattern = strchr(body, '*') || strchr(body, '?');
            if (!negate && tok[0] == '>' && isdigit((unsigned char)tok[1])) min_users = atoi(tok + 1);
            else if (!negate && tok[0] == '<' && isdigit((unsigned char)tok[1])) max_users = atoi(tok + 1);
            else if (negate) { if (n_neg < 32) { irc_casefold(neg_masks[n_neg], CHAN_NAMELEN, body); n_neg++; } }
            else if (body[0] == '#' && !is_pattern) { if (n_wanted < 32) { irc_casefold(wanted[n_wanted], CHAN_NAMELEN, body); n_wanted++; have_wanted = 1; } }
            else { if (n_masks < 32) { irc_casefold(masks[n_masks], CHAN_NAMELEN, body); n_masks++; } }
        }
    }

    channel_t *c, *tmp;
    HASH_ITER(hh, srv->channels, c, tmp) {
        if (have_wanted) {
            int hit = 0;
            for (int i = 0; i < n_wanted; i++) if (strcmp(wanted[i], c->casefold_name) == 0) { hit = 1; break; }
            if (!hit) continue;
        }
        if (n_masks > 0) {
            int hit = 0;
            for (int i = 0; i < n_masks; i++) if (irc_glob_match(masks[i], c->casefold_name)) { hit = 1; break; }
            if (!hit) continue;
        }
        if (n_neg > 0) {
            int excluded = 0;
            for (int i = 0; i < n_neg; i++) if (irc_glob_match(neg_masks[i], c->casefold_name)) { excluded = 1; break; }
            if (excluded) continue;
        }
        int count = channel_member_count(c);
        if (min_users >= 0 && count <= min_users) continue;
        if (max_users >= 0 && count >= max_users) continue;
        int hidden = channel_hidden_from(c, cl);
        if ((c->modes & CMODE_S) && hidden) continue;
        char cnt[16];
        snprintf(cnt, sizeof cnt, "%d", count);
        if (hidden) { /* +p: counted, not named */
            const char *p[] = {"*", cnt};
            client_reply(cl, N_LIST, p, 2, "");
            continue;
        }
        const char *p[] = {c->name, cnt};
        client_reply(cl, N_LIST, p, 2, c->topic);
    }
    client_reply(cl, N_LISTEND, NULL, 0, "End of /LIST");
}

/* [privacy] hide_links / hide_server_name: a user who is not an oper sees only this server (under the stand-in name, if one is set). */
static int links_flattened(server_t *srv, client_t *cl) {
    return (srv->cfg.privacy.hide_links || srv->cfg.privacy.hide_server_name[0]) && !(cl->umodes & UMODE_O);
}

static const char *own_name_shown(server_t *srv) {
    return srv->cfg.privacy.hide_server_name[0] ? srv->cfg.privacy.hide_server_name : srv->cfg.server.name;
}

/* LINKS [[<server>] <mask>] (RFC 2812); the first of two parameters asks another server, whose list is the same as ours. */
void cmd_links(server_t *srv, client_t *cl, irc_message_t *msg) {
    const char *mask = msg->nparams > 0 && msg->params[msg->nparams - 1][0] ? msg->params[msg->nparams - 1] : "*";
    const char *pe[] = {mask};
    if (links_flattened(srv, cl)) {
        const char *p[] = {own_name_shown(srv), own_name_shown(srv)};
        char m[300];
        snprintf(m, sizeof m, "0 %s", srv->cfg.server.network);
        if (irc_glob_match(mask, p[0])) client_reply(cl, N_LINKS, p, 2, m);
        client_reply(cl, N_ENDOFLINKS, pe, 1, "End of /LINKS list.");
        return;
    }
    netserver_t *s, *tmp;
    HASH_ITER(hh, srv->servers, s, tmp) {
        if (!irc_glob_match(mask, s->name)) continue;
        const char *p[] = {s->name, s->uplink ? s->uplink->name : srv->cfg.server.name};
        char m[200];
        snprintf(m, sizeof m, "%d %s", s->hop, s->desc);
        client_reply(cl, N_LINKS, p, 2, m);
    }
    for (link_conn_t *lc = srv->links; lc; lc = lc->next) { /* plain (service) links aren't in the server table */
        if (!lc->authenticated || lc->is_server || !irc_glob_match(mask, lc->peer_name)) continue;
        const char *p[] = {lc->peer_name, srv->cfg.server.name};
        char m[128]; snprintf(m, sizeof m, "1 %s", lc->peer_name);
        client_reply(cl, N_LINKS, p, 2, m);
    }
    client_reply(cl, N_ENDOFLINKS, pe, 1, "End of /LINKS list.");
}

/* /MAP: the servers as a tree, one row each:  <tree><name> ---- | Users: N (P.PP%)
 * Real users only (a services daemon's bots are not people), and P is the share of all the users on the listed servers, so the
 * column adds up to 100. The "|" lines up on the longest row: a first pass measures, a second prints. The services link is not
 * a server with user slots: its row is always 0 (0.00%). */
typedef struct {
    server_t *srv;
    client_t *cl;
    int print, width, nsvc, svc_seen, udigits, pw;
    long total, maxu;
} map_t;

/* ponytail: one scan of srv->users per server per pass; a few servers x thousands of users is far below a millisecond. */
static int map_real_users(const server_t *srv, const netserver_t *node) {
    int n = node->n_users;
    for (const client_t *u = srv->users; u; u = u->hh.next)
        if (u->is_service && (u->remote ? u->nserver : srv->self_srv) == node) n--;
    return n < 0 ? 0 : n;
}

static void map_row(map_t *m, const char *text, int users) {
    if (!m->print) {
        int w = (int)strlen(text);
        if (w > m->width) m->width = w;
        m->total += users;
        if (users > m->maxu) m->maxu = users;
        return;
    }
    char dash[96], line[300];
    int nd = m->width - (int)strlen(text) + 2; /* at least two dashes after the longest row */
    if (nd > (int)sizeof dash - 1) nd = (int)sizeof dash - 1;
    memset(dash, '-', (size_t)nd);
    dash[nd] = '\0';
    double pct = m->total > 0 ? 100.0 * users / (double)m->total : 0.0;
    snprintf(line, sizeof line, "%s %s | Users: %*d (%*.2f%%)", text, dash, m->udigits, users, m->pw, pct);
    client_reply(m->cl, N_MAP, NULL, 0, line);
}

/* `lead` is what the ancestors put in front of this row ("| " under one with younger siblings, "  " under the last). */
static void map_walk(map_t *m, const netserver_t *node, const char *lead, int root, int last) {
    char text[200], below[64];
    if (root) snprintf(text, sizeof text, "%s", node->name);
    else snprintf(text, sizeof text, "%s%s%s", lead, last ? "`-" : "|-", node->name);
    map_row(m, text, map_real_users(m->srv, node));
    if (root) below[0] = '\0';
    else snprintf(below, sizeof below, "%s%s", lead, last ? "  " : "| ");
    if (strlen(below) > 40) return; /* a chain this deep is not a network; keeps `lead` short */
    const netserver_t *lastc = NULL;
    netserver_t *s, *tmp;
    HASH_ITER(hh, m->srv->servers, s, tmp) if (s->uplink == node) lastc = s;
    for (s = m->srv->servers; s; s = s->hh.next)
        if (s->uplink == node) map_walk(m, s, below, 0, s == lastc && !(root && m->nsvc));
    if (!root) return;
    for (link_conn_t *lc = m->srv->links; lc; lc = lc->next) { /* services links hang off this server, after its servers */
        if (!lc->authenticated || lc->is_server) continue;
        char t[200];
        snprintf(t, sizeof t, "%s%s", ++m->svc_seen == m->nsvc ? "`-" : "|-", lc->peer_name);
        map_row(m, t, 0);
    }
}

void cmd_map(server_t *srv, client_t *cl, irc_message_t *msg) {
    (void)msg;
    if (links_flattened(srv, cl)) { /* only this server is shown, so no share: "100%" would claim it is the whole network */
        char m[300];
        snprintf(m, sizeof m, "%s -- | Users: %d", own_name_shown(srv), srv->self_srv ? map_real_users(srv, srv->self_srv) : srv->n_clients);
        client_reply(cl, N_MAP, NULL, 0, m);
        client_reply(cl, N_MAPEND, NULL, 0, "End of /MAP");
        return;
    }
    if (srv->self_srv) {
        map_t m = {.srv = srv, .cl = cl};
        for (link_conn_t *lc = srv->links; lc; lc = lc->next) m.nsvc += lc->authenticated && !lc->is_server;
        map_walk(&m, srv->self_srv, "", 1, 1);
        m.print = 1;
        m.svc_seen = 0;
        for (long v = m.maxu; v >= 10; v /= 10) m.udigits++;
        m.udigits++;
        m.pw = m.total > 0 && m.maxu >= m.total ? 6 : 5; /* "100.00" when one server holds everybody, else "48.76" */
        map_walk(&m, srv->self_srv, "", 1, 1);
    }
    client_reply(cl, N_MAPEND, NULL, 0, "End of /MAP");
}

void cmd_invite(server_t *srv, client_t *cl, irc_message_t *msg) {
    client_t *target = server_find_user(srv, msg->params[0]);
    if (!target || !target->registered) { err_no_such_nick(cl, msg->params[0]); return; }
    const char *chan_name = msg->params[1];
    /* An INVITE for a channel that doesn't exist still delivers its second
     * parameter verbatim to the target. Unvalidated, that made INVITE an
     * arbitrary-text channel to any nick on the server, around /SILENCE, +D
     * and +R -- all of which PRIVMSG enforces. Validate the name, and apply
     * the same three checks. */
    if (!irc_valid_channel(chan_name, srv->cfg.limits.channel_length)) { err_no_such_channel(cl, chan_name); return; }
    if (client_is_silencing(target, cl)) return; /* dropped without telling the sender, as PRIVMSG does */
    if ((target->umodes & UMODE_NOPM) && !OPER_CAN(cl, OPER_PRIV_OVERRIDE) && cl != target) {
        const char *pe[] = {target->nick};
        client_reply(cl, N_NONONREG, pe, 1, "is not accepting private messages");
        return;
    }
    if ((target->umodes & UMODE_REGONLY) && !cl->account[0] && !OPER_CAN(cl, OPER_PRIV_OVERRIDE) && cl != target) {
        const char *pe[] = {target->nick};
        client_reply(cl, N_NONONREG, pe, 1, "is only accepting messages from registered users");
        return;
    }
    channel_t *chan = server_find_channel(srv, chan_name);
    if (chan) {
        member_t *me = channel_find_member(chan, cl);
        if (!me) {
            const char *p[] = {chan->name};
            client_reply(cl, N_NOTONCHANNEL, p, 1, "You're not on that channel");
            return;
        }
        if (channel_find_member(chan, target)) {
            const char *p[] = {target->nick, chan->name};
            client_reply(cl, N_USERONCHANNEL, p, 2, "is already on channel");
            return;
        }
        if ((chan->modes & CMODE_I) && !channel_has_ops(chan, cl) && !OPER_CAN(cl, OPER_PRIV_OVERRIDE)) {
            err_not_channel_op(cl, chan->name);
            return;
        }
        if ((chan->modes & CMODE_NOINVITE) && !channel_has_ops(chan, cl) && !OPER_CAN(cl, OPER_PRIV_OVERRIDE)) {
            err_not_channel_op(cl, chan->name);
            return;
        }
        chan_name = chan->name;
    }
    /* An INVITE reaches a stranger as a PM does: same new-connection lock, filters (as a PRIVMSG to a user) and limits. */
    int spam = spam_check_message(srv, cl, target->nick, chan_name, 0);
    if (spam == 1) return;
    if (chan && spam == 0) {
        if (chan->modes & CMODE_I) channel_invite_add(chan, invite_key_of(target)); /* only meaningful under +i -- don't let -i channels burn the 64 slots */
    }
    const char *p[] = {target->nick, chan_name};
    client_reply(cl, N_INVITING, p, 2, NULL);
    if (spam) return; /* hide/shun: looks sent */
    char prefix[320];
    client_prefix(cl, prefix, sizeof prefix);
    char line[300];
    const char *pt[] = {target->nick};
    irc_build(line, sizeof line, NULL, 0, prefix, "INVITE", pt, 1, chan_name);
    client_send(target, line);
    if (chan) netsync_invite(srv, cl, target, chan); /* other servers deliver it to a remote invitee and remember it for +i */

    /* IRCv3 invite-notify: every other op (not the inviter, not the
     * invitee -- they already got the INVITE above) that negotiated it. */
    if (chan) {
        char notify_line[300];
        const char *pn[] = {target->nick, chan->name};
        irc_build(notify_line, sizeof notify_line, NULL, 0, prefix, "INVITE", pn, 2, NULL);
        member_t *m, *tmp;
        HASH_ITER(hh, chan->members, m, tmp) {
            if (m->client == cl || m->client == target) continue;
            if ((m->rank & (RANK_OP | RANK_HALFOP)) && (m->client->caps & CAP_INVITE_NOTIFY))
                client_send(m->client, notify_line);
        }
    }
    log_info("chan", "%s invited %s to %s", cl->nick, target->nick, chan_name);
}

/* A mode change made by this server (":server MODE #chan <modes> [arg]"), sent to the channel and the network. */
void server_chan_mode(server_t *srv, channel_t *chan, const char *modes, const char *arg) {
    char line[600];
    const char *p[] = {chan->name, modes, arg};
    if (irc_build(line, sizeof line, NULL, 0, srv->cfg.server.name, "MODE", p, arg ? 3 : 2, NULL) >= 0)
        server_broadcast_channel(chan, line, NULL);
    netsync_chan_mode(srv, chan, NULL, modes, arg ? &arg : NULL, arg ? 1 : 0);
}

/* +f [..]:secs, a channel-wide event of `type` (c j k m n). Counts it, and once over the limit sets the action mode (and
 * schedules its removal). Returns 1 if the limit was just exceeded. ponytail: each server counts only its own users'
 * events, so on a network the effective limit is per server; a network-wide count would need the counters synced. */
int channel_flood_event(server_t *srv, channel_t *chan, char type) {
    floodprot_t *f = chan->fp;
    const char *t = f ? strchr(FP_TYPES, type) : NULL;
    if (!t) return 0;
    int i = (int)(t - FP_TYPES);
    if (!f->limit[i]) return 0;
    time_t now = time(NULL);
    if (now - f->start[i] >= chan->flood_secs) { f->start[i] = now; f->count[i] = 0; }
    if (++f->count[i] <= f->limit[i]) return 0;
    unsigned bit = channel_flag_bit(f->action[i]);
    if (bit && !(chan->modes & bit)) {
        chan->modes |= bit;
        char m[3] = {'+', f->action[i], 0};
        server_chan_mode(srv, chan, m, NULL);
        char note[200];
        snprintf(note, sizeof note, "Channel %s: flood protection (+f %c) set +%c", chan->name, type, f->action[i]);
        server_notify_opers(srv, note);
        if (f->unset_mins[i]) f->unset_at[i] = now + (time_t)f->unset_mins[i] * 60;
    }
    f->count[i] = 0; /* one action per burst, not one per further event */
    return 1;
}

/* Every few seconds: expired ~t: list entries go, and +f action modes past their unset time are removed. */
void cmd_channels_tick(server_t *srv, time_t now) {
    static time_t last;
    if (now - last < 5) return;
    last = now;
    channel_t *chan, *ctmp;
    HASH_ITER(hh, srv->channels, chan, ctmp) {
        masklist_t *lists[] = {&chan->bans, &chan->exceptions, &chan->invex};
        for (int li = 0; li < 3; li++) {
            for (int i = lists[li]->n - 1; i >= 0; i--) {
                if (!channel_mask_expired(lists[li], i, now)) continue;
                char mask[256];
                snprintf(mask, sizeof mask, "%s", lists[li]->masks[i]);
                masklist_del(lists[li], mask);
                char m[3] = {'-', "beI"[li], 0};
                server_chan_mode(srv, chan, m, mask);
            }
        }
        floodprot_t *f = chan->fp;
        for (int i = 0; f && i < 7; i++) {
            if (!f->unset_at[i] || now < f->unset_at[i]) continue;
            f->unset_at[i] = 0;
            unsigned bit = channel_flag_bit(f->action[i]);
            if (!bit || !(chan->modes & bit)) continue;
            chan->modes &= ~bit;
            char m[3] = {'-', f->action[i], 0};
            server_chan_mode(srv, chan, m, NULL);
        }
    }
}

void cmd_knock(server_t *srv, client_t *cl, irc_message_t *msg) {
    channel_t *chan = server_find_channel(srv, msg->params[0]);
    if (!chan) { err_no_such_channel(cl, msg->params[0]); return; }
    if (channel_find_member(chan, cl)) {
        const char *p[] = {chan->name};
        client_reply(cl, N_KNOCKONCHAN, p, 1, "You are already on that channel");
        return;
    }
    if (chan->modes & CMODE_NOKNOCK) {
        const char *p[] = {chan->name};
        client_reply(cl, N_CANNOTKNOCK, p, 1, "No knocks are allowed! (+K)");
        return;
    }
    if (!(chan->modes & (CMODE_I | CMODE_K))) {
        const char *p[] = {chan->name};
        client_reply(cl, N_CHANOPEN, p, 1, "Channel is open");
        return;
    }
    if (channel_flood_event(srv, chan, 'k')) return; /* +f k: too many knocks, +K is now set */
    char prefix[320];
    client_prefix(cl, prefix, sizeof prefix);
    member_t *m, *tmp;
    HASH_ITER(hh, chan->members, m, tmp) {
        if (!(m->rank & RANK_OP)) continue;
        const char *p[] = {chan->name, prefix};
        client_reply(m->client, N_KNOCK, p, 2, "has asked for an invite");
    }
    const char *pd[] = {chan->name};
    client_reply(cl, N_KNOCKDLVR, pd, 1, "Your KNOCK has been delivered");
    log_info("chan", "%s knocked on %s", cl->nick, chan->name);
}

void cmd_kick(server_t *srv, client_t *cl, irc_message_t *msg) {
    const char *chan_name = msg->params[0];
    const char *target_nick = msg->params[1];
    /* cut to KICKLEN bytes, backing off to a character boundary */
    char reason_buf[KICK_MAX_REASON + 1];
    const char *raw = msg->nparams > 2 ? irc_join_params(msg, 2) : cl->nick;
    size_t rl = strlen(raw);
    if (rl > (size_t)srv->cfg.limits.kick_length) {
        rl = (size_t)srv->cfg.limits.kick_length;
        while (rl > 0 && ((unsigned char)raw[rl] & 0xC0) == 0x80) rl--;
    }
    memcpy(reason_buf, raw, rl);
    reason_buf[rl] = '\0';
    const char *reason = reason_buf;

    channel_t *chan = server_find_channel(srv, chan_name);
    if (!chan) { err_no_such_channel(cl, chan_name); return; }
    member_t *me = channel_find_member(chan, cl);
    if (!me) {
        const char *p[] = {chan->name};
        client_reply(cl, N_NOTONCHANNEL, p, 1, "You're not on that channel");
        return;
    }
    if (!(me->rank & (RANK_OP | RANK_HALFOP)) && !OPER_CAN(cl, OPER_PRIV_OVERRIDE)) { err_not_channel_op(cl, chan->name); return; }
    if ((chan->modes & CMODE_NOKICK) && !OPER_CAN(cl, OPER_PRIV_OVERRIDE)) { err_not_channel_op(cl, chan->name); return; }

    client_t *target = server_find_user(srv, target_nick);
    if (!target) { err_no_such_nick(cl, target_nick); return; }
    member_t *tm = channel_find_member(chan, target);
    if (!tm) {
        const char *p[] = {target_nick, chan->name};
        client_reply(cl, N_USERNOTINCHANNEL, p, 2, "They aren't on that channel");
        return;
    }
    if ((target->umodes & UMODE_Q) && !OPER_CAN(cl, OPER_PRIV_OVERRIDE)) { err_not_channel_op(cl, chan->name); return; }
    if (target->is_service && !cl->is_service) { /* kicking ChanServ out would switch off everything GUARD enforces */
        const char *p[] = {target->nick, chan->name};
        client_reply(cl, N_ISCHANSERVICE, p, 2, "Cannot kick or deop a network service");
        return;
    }
    /* a halfop (not full op/oper) may only kick "downward" */
    if ((me->rank & RANK_HALFOP) && !(me->rank & RANK_OP) && !OPER_CAN(cl, OPER_PRIV_OVERRIDE) && (tm->rank & (RANK_OP | RANK_HALFOP))) {
        err_not_channel_op(cl, chan->name);
        return;
    }
    /* owners and admins can't be kicked by someone more junior */
    if (!OPER_CAN(cl, OPER_PRIV_OVERRIDE) && channel_rank_level(tm->rank) > channel_rank_level(me->rank)) {
        err_not_channel_op(cl, chan->name);
        return;
    }

    char prefix[320];
    client_prefix(cl, prefix, sizeof prefix);
    char line[500];
    const char *p[] = {chan->name, target->nick};
    irc_build(line, sizeof line, NULL, 0, prefix, "KICK", p, 2, reason);
    server_broadcast_channel(chan, line, NULL);
    netsync_chan_kick(srv, chan, cl, target, reason);

    /* server_maybe_drop_channel frees chan once it's empty (e.g. the kicker
     * kicking themself from a channel they're alone in) -- log using the
     * name captured before that, not chan->name after. */
    char chan_name_buf[CHAN_NAMELEN];
    snprintf(chan_name_buf, sizeof chan_name_buf, "%s", chan->name);
    channel_remove_member(chan, target);
    server_detach_membership(target, chan);
    server_maybe_drop_channel(srv, chan);
    log_info("chan", "%s kicked %s from %s: %s", cl->nick, target->nick, chan_name_buf, reason);
}

/* --- MODE --------------------------------------------------------------- */

static void cmd_mode_user(server_t *srv, client_t *cl, irc_message_t *msg, const char *target) {
    char cf[NICKLEN];
    irc_casefold(cf, sizeof cf, target);
    if (strcmp(cf, cl->casefold_nick) != 0) {
        if (!server_find_user(srv, target)) { err_no_such_nick(cl, target); return; }
        client_reply(cl, N_USERSDONTMATCH, NULL, 0, "Cannot change mode for other users");
        return;
    }
    if (msg->nparams < 2) {
        char modestr[32];
        client_mode_string(cl, modestr, sizeof modestr);
        client_reply(cl, N_UMODEIS, NULL, 0, modestr);
        return;
    }

    char old_prefix[320];
    client_prefix(cl, old_prefix, sizeof old_prefix);
    unsigned had_x = cl->umodes & UMODE_X, had_b = cl->umodes & UMODE_B;
    char sign = '+';
    char applied[32] = "";
    size_t ap = 0;
    char cursign = 0;
    int unknown = 0;
    /* each accepted letter appends at most 2 bytes (sign + letter) */
    for (const char *p = msg->params[1]; *p && ap + 3 <= sizeof applied; p++) {
        char c = *p;
        if (c == '+' || c == '-') { sign = c; continue; }
        unsigned int bit = 0;
        if (c == 'o') {
            if (sign == '-') bit = UMODE_O; /* +o only via /OPER, never MODE */
            else continue;
        } else if (c == 'i') bit = UMODE_I;
        else if (c == 'w') bit = UMODE_W;
        else if (c == 'd') bit = UMODE_DEAF;
        else if (c == 'T') bit = UMODE_D;
        else if (c == 'Z') bit = UMODE_SECUREONLY;
        else if (c == 'x') bit = UMODE_X;
        else if (c == 'W') { if (cl->umodes & UMODE_O) bit = UMODE_WHOISNOTE; else continue; } /* oper-only, like H */
        else if (c == 'F') { if (cl->umodes & UMODE_O) bit = UMODE_FARCONN; else continue; }
        else if (c == 's') bit = UMODE_S;
        else if (c == 'p') bit = UMODE_P;
        else if (c == 'I') bit = UMODE_HIDEIDLE;
        else if (c == 'q') { if (cl->umodes & UMODE_O) bit = UMODE_Q; else continue; } /* q: unkickable -- oper-only settable, like H */
        else if (c == 'R') bit = UMODE_REGONLY;
        else if (c == 'D') bit = UMODE_NOPM;
        else if (c == 'B') bit = UMODE_B;
        else if (c == 'g') bit = UMODE_G;
        else if (c == 'H') { if (cl->umodes & UMODE_O) bit = UMODE_H; else continue; }
        else { unknown = 1; continue; }
        if ((sign == '+') == ((cl->umodes & bit) != 0)) continue; /* already so: not echoed */
        if (sign == '+') cl->umodes |= bit; else cl->umodes &= ~bit;
        if (c == 'o' && sign == '-') { /* de-opered: drop the oper-only modes too */
            cl->umodes &= ~UMODE_OPERONLY;
            cl->oper_name[0] = '\0';
            cl->oper_privs = 0;
            cl->oper_svc = 0;
            cl->oper_svc_privs = 0;
        }
        if (cursign != sign) { applied[ap++] = sign; cursign = sign; }
        applied[ap++] = c;
    }
    applied[ap] = '\0';
    if (unknown) client_reply(cl, N_UMODEUNKNOWNFLAG, NULL, 0, "Unknown MODE flag");
    if (!ap) return;

    char prefix[320];
    client_prefix(cl, prefix, sizeof prefix);
    char line[200];
    const char *p2[] = {cl->nick, applied};
    irc_build(line, sizeof line, NULL, 0, prefix, "MODE", p2, 2, NULL);
    client_send(cl, line);
    netsync_user_modes(srv, cl);
    if ((cl->umodes & UMODE_X) != had_x) { /* +x cloaks, -x shows the real host (bans match both anyway) */
        net_reset_host(srv, cl);
        broadcast_chghost(srv, cl, old_prefix);
        const char *ph[] = {cl->host};
        client_reply(cl, N_HOSTHIDDEN, ph, 1, "is now your displayed host");
    }
    if ((cl->umodes & UMODE_B) && !had_b) server_send_bot_motd(srv, cl);
}

/* Shared by /MODE (is_full_op reflects the caller's real rank) and /SAMODE
 * (always full_op=1 -- that command's whole point is bypassing the rank
 * gate). Halfop may only toggle v/b/e/I; everything else needs full op/oper. */
/* "<n>:<secs>" for +f/+j -- n in 1..100, secs in 1..600, nothing trailing. */
static int parse_rate(const char *s, int *n, int *secs) {
    char *e1, *e2;
    long a = strtol(s, &e1, 10);
    if (e1 == s || *e1 != ':') return 0;
    long b = strtol(e1 + 1, &e2, 10);
    if (e2 == e1 + 1 || *e2) return 0;
    if (a < 1 || a > 100 || b < 1 || b > 600) return 0;
    *n = (int)a; *secs = (int)b;
    return 1;
}

/* A channel mode left unset because of its parameter ("" = none given). */
static void bad_mode_param(client_t *cl, channel_t *chan, char letter, const char *arg, const char *why) {
    const char *p[] = {chan->name, (char[]){letter, '\0'}, arg[0] && arg[0] != ':' && !strchr(arg, ' ') ? arg : "*"};
    client_reply(cl, N_INVALIDMODEPARAM, p, 3, why);
}

/* A key must survive as one middle parameter of MODE/JOIN, and JOIN splits its keys at commas. */
static int valid_key(const char *k) {
    return k[0] && k[0] != ':' && strlen(k) < CHAN_KEYLEN && !strpbrk(k, " ,");
}

static void reply_masklist(client_t *cl, channel_t *chan, char letter);

void cmd_apply_channel_mode(server_t *srv, client_t *cl, channel_t *chan,
                             const char *modestring, const char **args, int nargs, int is_full_op) {
    int argi = 0;
    char sign = '+';
    char outflags[64];
    size_t of = 0;
    char cursign = 0;
    char outparams[16][256];
    int n_outparams = 0;
    char listed[4] = ""; /* the b/e/I lists already shown */
    int missing = 0;

    for (const char *pch = modestring; *pch; pch++) {
        /* Bounds check FIRST: several branches below end in `continue`, so a
         * check at the bottom of the loop is simply not reached by them --
         * an argument-free flag letter (the `flagbit` branch) then appends
         * to outflags[] unboundedly, and "MODE #c +nnnn...", 500 letters
         * long, smashes the stack. Every write below appends at most a sign
         * plus a letter, so leaving 2 bytes plus the NUL is sufficient. */
        if (of + 2 >= sizeof outflags || n_outparams >= srv->cfg.limits.modes_per_command) break; /* == ISUPPORT MODES= */
        char c = *pch;
        if (c == '+' || c == '-') { sign = c; continue; }

        if (c == 'r' && !cl->is_service) {
            const char *p[] = {chan->name};
            client_reply(cl, N_NOTCHANNELOP, p, 1, "Mode +r is set by services only");
            continue;
        }
        if (c == 'P' && sign == '+' && !cl->is_service && !(is_full_op == 2 || OPER_CAN(cl, OPER_PRIV_OVERRIDE))) {
            /* +P keeps an empty channel alive forever; for anyone who can create
             * a channel that is an unbounded memory sink. */
            const char *p[] = {chan->name};
            client_reply(cl, N_NOTCHANNELOP, p, 1, "Mode +P is set by operators only");
            continue;
        }
        int is_halfop_mode = (c == 'v' || c == 'b' || c == 'e' || c == 'I');
        if (!is_full_op && !is_halfop_mode && c != 'r') {
            err_not_channel_op(cl, chan->name);
            continue;
        }

        unsigned int flagbit = 0;
        switch (c) {
            case 'n': flagbit = CMODE_N; break;
            case 'i': flagbit = CMODE_I; break;
            case 'p': flagbit = CMODE_P; break;
            case 't': flagbit = CMODE_T; break;
            case 's': flagbit = CMODE_S; break;
            case 'm': flagbit = CMODE_M; break;
            case 'z': flagbit = CMODE_Z; break;
            case 'r': flagbit = CMODE_R; break;
            case 'P': flagbit = CMODE_PERM; break;
            case 'C': flagbit = CMODE_NOCTCP; break;
            case 'T': flagbit = CMODE_NONOTICE; break;
            case 'S': flagbit = CMODE_STRIPCOLOR; break;
            case 'V': flagbit = CMODE_NOINVITE; break;
            case 'Q': flagbit = CMODE_NOKICK; break;
            case 'N': flagbit = CMODE_NONICK; break;
            case 'R': flagbit = CMODE_REGONLY; break;
            case 'O': flagbit = CMODE_OPERONLY; break;
            case 'M': flagbit = CMODE_MODREG; break;
            case 'c': flagbit = CMODE_NOCOLOR; break;
            case 'D': flagbit = CMODE_DELAYJOIN; break;
            case 'u': flagbit = CMODE_AUDITORIUM; break;
            case 'G': flagbit = CMODE_CENSOR; break;
            case 'K': flagbit = CMODE_NOKNOCK; break;
            default: break;
        }
        if (flagbit) {
            if ((sign == '+') == ((chan->modes & flagbit) != 0)) continue; /* already so: nothing to announce, like Unreal */
            if (sign == '+') chan->modes |= flagbit; else chan->modes &= ~flagbit;
            if (sign == '-' && flagbit == CMODE_DELAYJOIN) { /* -D: everyone still hidden becomes visible */
                member_t *hm, *htmp;
                HASH_ITER(hh, chan->members, hm, htmp) if (hm->hidden) channel_reveal_member(chan, hm);
            }
            if (sign == '-' && flagbit == CMODE_AUDITORIUM) { /* -u: announce the members the audience couldn't see */
                /* nothing to replay: they were always in NAMES for ranked viewers; ordinary members just start seeing each other
                 * on their next NAMES/WHO. */
            }
            if (cursign != sign) { outflags[of++] = sign; cursign = sign; }
            outflags[of++] = c;
            continue;
        }

        if (argi >= nargs && (strchr("ohvqa", c) || (sign == '+' && strchr("klfjL", c)))) {
            if (!missing++) bad_mode_param(cl, chan, c, "", "You must give a parameter for this mode"); /* once, however many letters */
            continue;
        }

        if (c == 'L') { /* redirect target */
            if (sign == '+') {
                const char *target = args[argi++];
                char tcf[CHAN_NAMELEN], ccf[CHAN_NAMELEN];
                irc_casefold(tcf, sizeof tcf, target);
                irc_casefold(ccf, sizeof ccf, chan->name);
                if (!irc_valid_channel(target, srv->cfg.limits.channel_length) || strcmp(tcf, ccf) == 0) { /* junk, or a channel forwarding to itself */
                    err_no_such_channel(cl, target);
                    continue;
                }
                chan->modes |= CMODE_REDIRECT;
                snprintf(chan->redirect, sizeof chan->redirect, "%s", target);
                if (cursign != sign) { outflags[of++] = sign; cursign = sign; }
                outflags[of++] = 'L';
                snprintf(outparams[n_outparams++], sizeof outparams[0], "%s", target);
            } else {
                if (!(chan->modes & CMODE_REDIRECT)) continue;
                chan->modes &= ~CMODE_REDIRECT;
                chan->redirect[0] = '\0';
                if (cursign != sign) { outflags[of++] = sign; cursign = sign; }
                outflags[of++] = 'L';
            }
        } else if (c == 'f' || c == 'j') {
            int is_f = c == 'f';
            if (sign == '+') {
                int n, secs;
                if (is_f) {
                    if (channel_set_flood(chan, args[argi]) != 0) { bad_mode_param(cl, chan, c, args[argi++], "Invalid flood limit, use <lines>:<seconds>"); continue; }
                    channel_flood_param(chan, outparams[n_outparams], sizeof outparams[0]);
                } else {
                    if (!parse_rate(args[argi], &n, &secs)) { bad_mode_param(cl, chan, c, args[argi++], "Invalid join limit, use <joins>:<seconds>"); continue; }
                    chan->modes |= CMODE_JTHROT; chan->jt_joins = n; chan->jt_secs = secs; chan->jt_count = 0; chan->jt_start = 0;
                    snprintf(outparams[n_outparams], sizeof outparams[0], "%d:%d", n, secs);
                }
                n_outparams++;
                if (cursign != sign) { outflags[of++] = sign; cursign = sign; }
                outflags[of++] = c;
                argi++;
            } else {
                if (!(chan->modes & (is_f ? CMODE_FLOOD : CMODE_JTHROT))) continue;
                if (is_f) channel_clear_flood(chan);
                else { chan->modes &= ~CMODE_JTHROT; chan->jt_joins = chan->jt_secs = 0; }
                if (cursign != sign) { outflags[of++] = sign; cursign = sign; }
                outflags[of++] = c;
            }
        } else if (c == 'k') {
            if (sign == '+') {
                if (!valid_key(args[argi])) { bad_mode_param(cl, chan, c, args[argi++], "Invalid channel key"); continue; }
                snprintf(chan->key, sizeof chan->key, "%s", args[argi]);
                chan->modes |= CMODE_K;
                if (cursign != sign) { outflags[of++] = sign; cursign = sign; }
                outflags[of++] = 'k';
                snprintf(outparams[n_outparams++], sizeof outparams[0], "%s", args[argi]);
                argi++;
            } else {
                if (argi < nargs) argi++; /* "-k <key>": the key arg is consumed, not shifted onto the next mode */
                if (!(chan->modes & CMODE_K)) continue;
                chan->modes &= ~CMODE_K;
                chan->key[0] = '\0';
                if (cursign != sign) { outflags[of++] = sign; cursign = sign; }
                outflags[of++] = 'k';
                snprintf(outparams[n_outparams++], sizeof outparams[0], "*"); /* k always takes one (CHANMODES type B): without it "-ko nick" reads as key "nick" */
            }
        } else if (c == 'l') {
            if (sign == '+') {
                char *endp;
                long lim = strtol(args[argi], &endp, 10);
                if (endp == args[argi] || *endp || lim < 1 || lim > INT_MAX) { bad_mode_param(cl, chan, c, args[argi++], "Invalid user limit"); continue; }
                chan->limit = (int)lim;
                chan->modes |= CMODE_L;
                if (cursign != sign) { outflags[of++] = sign; cursign = sign; }
                outflags[of++] = 'l';
                snprintf(outparams[n_outparams++], sizeof outparams[0], "%ld", lim);
                argi++;
            } else {
                if (!(chan->modes & CMODE_L)) continue;
                chan->modes &= ~CMODE_L;
                chan->limit = 0;
                if (cursign != sign) { outflags[of++] = sign; cursign = sign; }
                outflags[of++] = 'l';
            }
        } else if (c == 'o' || c == 'h' || c == 'v' || c == 'q' || c == 'a') {
            client_t *target = server_find_user(srv, args[argi]);
            member_t *tm = target ? channel_find_member(chan, target) : NULL;
            if (!target) { err_no_such_nick(cl, args[argi]); argi++; continue; }
            if (!tm) {
                const char *pe[] = {target->nick, chan->name};
                client_reply(cl, N_USERNOTINCHANNEL, pe, 2, "They aren't on that channel");
                argi++; continue;
            }
            /* Who may touch whom: owners/admins are protected -- the setter must be at least as senior as the
             * target (opers and services always are), and only an owner may grant +q, only owner/admin +a.
             * A user may always drop their own prefix. */
            if (target->is_service && sign == '-' && !cl->is_service) {
                const char *pe[] = {target->nick, chan->name};
                client_reply(cl, N_ISCHANSERVICE, pe, 2, "Cannot kick or deop a network service");
                argi++; continue;
            }
            member_t *setter = channel_find_member(chan, cl);
            int setter_lvl = (is_full_op == 2 || OPER_CAN(cl, OPER_PRIV_OVERRIDE) || cl->is_service) ? 99 : setter ? channel_rank_level(setter->rank) : 0;
            int need = (c == 'q') ? 5 : (c == 'a') ? 4 : 0;
            int target_lvl = channel_rank_level(tm->rank);
            int self_drop = (target == cl && sign == '-');
            if (!self_drop && (setter_lvl < need || (sign == '-' && target_lvl > setter_lvl))) {
                const char *pe[] = {chan->name};
                client_reply(cl, N_NOTCHANNELOP, pe, 1, "You are not senior enough to change that user's status");
                argi++; continue;
            }
            int rank = (c == 'o') ? RANK_OP : (c == 'h') ? RANK_HALFOP : (c == 'v') ? RANK_VOICE : (c == 'q') ? RANK_OWNER : RANK_ADMIN;
            if ((sign == '+') == ((tm->rank & rank) != 0)) { argi++; continue; } /* already so: nothing to announce */
            if (sign == '+') {
                tm->rank |= rank;
                if (c == 'q' || c == 'a') tm->rank |= RANK_OP; /* owner/admin are ops too -- every op check keeps working */
                if (tm->hidden) channel_reveal_member(chan, tm); /* a ranked member can't stay hidden */
            } else {
                tm->rank &= ~rank;
                if (c == 'o') tm->rank &= ~(RANK_ADMIN | RANK_OWNER); /* -o is a full demotion */
            }
            if (cursign != sign) { outflags[of++] = sign; cursign = sign; }
            outflags[of++] = c;
            snprintf(outparams[n_outparams++], sizeof outparams[0], "%s", target->nick);
            argi++;
        } else if (c == 'b' || c == 'e' || c == 'I') {
            if (argi >= nargs) { /* no mask: show the list, once */
                if (!strchr(listed, c)) { reply_masklist(cl, chan, c); listed[strlen(listed)] = c; }
                continue;
            }
            if (strchr(args[argi], ' ')) { argi++; continue; } /* a spaced mask desyncs every client's parser -- still consume the arg */
            if (sign == '+' && !channel_extban_known(args[argi])) { bad_mode_param(cl, chan, c, args[argi++], "Unknown extended ban type"); continue; }
            char normmask[256];
            channel_normalize_mask(args[argi], normmask, sizeof normmask);
            const char *mask = normmask;
            masklist_t *ml = (c == 'b') ? &chan->bans : (c == 'e') ? &chan->exceptions : &chan->invex;
            int changed;
            if (sign == '+') {
                if (ml->n >= masklist_cap(ml)) {
                    const char *pe[] = {chan->name, mask};
                    client_reply(cl, N_BANLISTFULL, pe, 2, "Channel list is full");
                    argi++; continue;
                }
                changed = masklist_add(ml, mask) == 0;
                if (changed) snprintf(ml->set_by[ml->n - 1], sizeof ml->set_by[0], "%s", cl->nick);
            } else changed = masklist_del(ml, mask) == 0;
            if (!changed) { argi++; continue; } /* duplicate add / absent remove: nothing to announce */
            if (cursign != sign) { outflags[of++] = sign; cursign = sign; }
            outflags[of++] = c;
            snprintf(outparams[n_outparams++], sizeof outparams[0], "%s", mask);
            argi++;
        } else {
            char letterbuf[2] = {c, '\0'};
            const char *p[] = {chan->name, letterbuf};
            client_reply(cl, N_UNKNOWNMODE, p, 2, "is unknown mode char to me");
        }
    }
    outflags[of] = '\0';
    if (of <= 1) return;

    char prefix[320];
    client_prefix(cl, prefix, sizeof prefix);
    const char *outp[18];
    outp[0] = chan->name;
    outp[1] = outflags;
    int total = 2;
    for (int i = 0; i < n_outparams && total < 18; i++) outp[total++] = outparams[i];
    char line[510];
    if (irc_build(line, sizeof line, NULL, 0, prefix, "MODE", outp, total, NULL) >= 0)
        server_broadcast_channel(chan, line, NULL);
    { /* the rest of the network gets the same change (rank-mode arguments travel as UIDs) */
        const char *wire_args[8];
        for (int i = 0; i < n_outparams && i < 8; i++) wire_args[i] = outparams[i];
        netsync_chan_mode(srv, chan, cl, outflags, wire_args, n_outparams < 8 ? n_outparams : 8);
    }
    log_info("chan", "%s set %s %s", cl->nick, chan->name, outflags);
}

static void reply_masklist(client_t *cl, channel_t *chan, char letter) {
    masklist_t *ml = (letter == 'b') ? &chan->bans : (letter == 'e') ? &chan->exceptions : &chan->invex;
    const char *list_n = (letter == 'b') ? N_BANLIST : (letter == 'e') ? N_EXCEPTLIST : N_INVEXLIST;
    const char *end_n = (letter == 'b') ? N_ENDOFBANLIST : (letter == 'e') ? N_ENDOFEXCEPTLIST : N_ENDOFINVEXLIST;
    for (int i = 0; i < ml->n; i++) { /* "<mask> <setter> <time>", as every other ircd sends and clients show */
        char ts[24];
        snprintf(ts, sizeof ts, "%ld", (long)ml->set_at[i]);
        const char *p[] = {chan->name, ml->masks[i], ml->set_by[i][0] ? ml->set_by[i] : cl->srv->cfg.server.name, ts};
        client_reply(cl, list_n, p, 4, NULL);
    }
    const char *pe[] = {chan->name};
    const char *desc = (letter == 'b') ? "End of channel ban list" : (letter == 'e') ? "End of channel exception list" : "End of channel invite exception list";
    client_reply(cl, end_n, pe, 1, desc);
}

static void cmd_mode_channel(server_t *srv, client_t *cl, irc_message_t *msg, const char *chan_name) {
    channel_t *chan = server_find_channel(srv, chan_name);
    if (!chan) { err_no_such_channel(cl, chan_name); return; }

    if (msg->nparams < 2) {
        char modestr[360];
        channel_modes_string(chan, modestr, sizeof modestr);
        /* "+kl key 5": the flag letters and each argument are separate parameters on the wire */
        const char *p[2 + 8] = {chan->name};
        int np = 1;
        char *save = NULL;
        for (char *t = strtok_r(modestr, " ", &save); t && np < 10; t = strtok_r(NULL, " ", &save)) p[np++] = t;
        /* redact the key from a non-member query; it is always the first
         * argument, and the ones after it (+l limit, +L target...) stay */
        if (np > 2 && strchr(p[1], 'k') && !(channel_find_member(chan, cl) || OPER_CAN(cl, OPER_PRIV_AUSPEX)))
            p[2] = "*";
        client_reply(cl, N_CHANNELMODEIS, p, np, NULL);
        char tbuf[32];
        snprintf(tbuf, sizeof tbuf, "%ld", (long)chan->created);
        const char *p2[] = {chan->name, tbuf};
        client_reply(cl, N_CREATIONTIME, p2, 2, NULL);
        return;
    }

    const char *modestring = msg->params[1];
    char bare[4]; snprintf(bare, sizeof bare, "%s", modestring);
    char *lp = bare;
    while (*lp == '+' || *lp == '-') lp++;
    if ((strcmp(lp, "b") == 0 || strcmp(lp, "e") == 0 || strcmp(lp, "I") == 0) && msg->nparams < 3) {
        reply_masklist(cl, chan, lp[0]);
        return;
    }

    member_t *me = channel_find_member(chan, cl);
    int has_rank = me && (me->rank & (RANK_OP | RANK_HALFOP));
    if (!has_rank && !OPER_CAN(cl, OPER_PRIV_OVERRIDE)) { err_not_channel_op(cl, chan->name); return; }

    int is_full_op = OPER_CAN(cl, OPER_PRIV_OVERRIDE) || (me && (me->rank & RANK_OP));
    const char *args[16];
    int nargs = 0;
    for (int i = 2; i < msg->nparams && nargs < 16; i++) args[nargs++] = msg->params[i];
    cmd_apply_channel_mode(srv, cl, chan, modestring, args, nargs, is_full_op);
}

void cmd_mode(server_t *srv, client_t *cl, irc_message_t *msg) {
    const char *target = msg->params[0];
    if (target[0] == '#') cmd_mode_channel(srv, cl, msg, target);
    else cmd_mode_user(srv, cl, msg, target);
}

void cmd_samode(server_t *srv, client_t *cl, irc_message_t *msg) {
    const char *chan_name = msg->params[0];
    if (chan_name[0] != '#') { err_no_such_channel(cl, chan_name); return; }
    channel_t *chan = server_find_channel(srv, chan_name);
    if (!chan) { err_no_such_channel(cl, chan_name); return; }
    if (srv->oper_local) { /* a channel with members elsewhere is theirs too: SAMODE past its ranks would change it for all of them */
        member_t *m, *mt;
        HASH_ITER(hh, chan->members, m, mt)
            if (m->client->remote && netsync_scope_refuse(srv, cl, "SAMODE on a channel with users on other servers")) return;
    }
    const char *args[16];
    int nargs = 0;
    for (int i = 2; i < msg->nparams && nargs < 16; i++) args[nargs++] = msg->params[i];
    cmd_apply_channel_mode(srv, cl, chan, msg->params[1], args, nargs, 2); /* 2: SAMODE acts as override too */
    log_info("chan", "%s SAMODEd %s: %s", cl->nick, chan->name, msg->params[1]);
    char snote[400];
    snprintf(snote, sizeof snote, "%s used SAMODE on %s: %s", cl->nick, chan->name, msg->params[1]);
    for (int i = 0; i < nargs && !strchr(msg->params[1], 'k'); i++) { /* a +k key is not for every oper */
        size_t l = strlen(snote);
        snprintf(snote + l, sizeof snote - l, " %s", args[i]);
    }
    server_notify_opers(srv, snote);
}
