/* Registration: NICK, USER, PASS, CAP, PING, PONG, QUIT, plus the relay to account services (AUTHENTICATE, REGISTER,
 * CERT, and the services -> user commands in svc_command). Accounts themselves live in the services daemon. */
#include "cmd.h"
#include "metadata.h"
#include "xline.h"
#include "crypto.h"
#include "log.h"
#include "net.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <netinet/in.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/x509.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

static const char *sasl_mechs(server_t *srv);

void cmd_nick(server_t *srv, client_t *cl, irc_message_t *msg) {
    if (msg->nparams < 1) {
        client_reply(cl, N_NONICKNAMEGIVEN, NULL, 0, "No nickname given");
        return;
    }
    const char *newnick = msg->params[0];
    if (!irc_valid_nick(newnick, srv->cfg.security.max_nick_length)) {
        const char *p[] = {newnick};
        client_reply(cl, N_ERRONEUSNICKNAME, p, 1, "Erroneous nickname");
        return;
    }
    char cf[NICKLEN];
    irc_casefold(cf, sizeof cf, newnick);

    if (!cl->is_service) {
        for (int i = 0; i < srv->cfg.security.n_reserved_nicks; i++) {
            char rcf[CFG_STR];
            irc_casefold(rcf, sizeof rcf, srv->cfg.security.reserved_nicks[i]);
            if (strcmp(rcf, cf) == 0) {
                const char *p[] = {newnick};
                client_reply(cl, N_UNAVAILRESOURCE, p, 1, "Nickname is reserved");
                return;
            }
        }
    }

    if (!cl->is_service && !(cl->umodes & UMODE_O)) { /* a Q-line: a registered oper keeps the nick they have */
        const char *why = xline_match(srv, 'Q', newnick);
        if (why) {
            char m[300];
            snprintf(m, sizeof m, "Nickname is reserved: %s", why);
            const char *p[] = {newnick};
            client_reply(cl, N_UNAVAILRESOURCE, p, 1, m);
            return;
        }
    }

    client_t *existing = server_find_user(srv, newnick);
    if (existing && existing != cl) {
        const char *p[] = {newnick};
        client_reply(cl, N_NICKNAMEINUSE, p, 1, "Nickname is already in use");
        return;
    }

    if (!cl->registered) {
        if (cl->got_nick) {
            /* re-keying a pre-registration NICK change (client changed its
             * mind before USER completed) -- drop the old hash entry first. */
            client_t *found;
            HASH_FIND_STR(srv->users, cl->casefold_nick, found);
            if (found == cl) HASH_DEL(srv->users, cl);
        }
        snprintf(cl->nick, sizeof cl->nick, "%s", newnick);
        snprintf(cl->casefold_nick, sizeof cl->casefold_nick, "%s", cf);
        cl->got_nick = 1;
        server_add_user(srv, cl);
        cmd_send_welcome_if_ready(srv, cl);
        return;
    }

    if (strcmp(cl->nick, newnick) == 0) return; /* identical nick: nothing to announce */

    if (strcmp(cl->casefold_nick, cf) == 0) {
        /* case-only change: no collision, no re-key needed by identity (the
         * hash key is the casefold form, unchanged) -- but it must still be
         * announced like any other NICK. Silently rewriting cl->nick left
         * the client's own display case out of sync with itself and with
         * everyone else's view, permanently, with no way to notice. */
        char prefix[320];
        client_prefix(cl, prefix, sizeof prefix);
        char line[400];
        irc_build(line, sizeof line, NULL, 0, prefix, "NICK", NULL, 0, newnick);
        client_send(cl, line);
        server_send_common_channels(srv, cl, line, 0);
        snprintf(cl->nick, sizeof cl->nick, "%s", newnick);
        netsync_user_nick(srv, cl);
        return;
    }

    if (!OPER_CAN(cl, OPER_PRIV_OVERRIDE)) {
        for (chan_node_t *n = cl->channels; n; n = n->next) {
            channel_t *chan = n->chan;
            member_t *me = channel_find_member(chan, cl);
            if (chan->modes & CMODE_NONICK) {
                if (!(me && (me->rank & (RANK_OP | RANK_HALFOP)))) {
                    const char *p[] = {chan->name};
                    client_reply(cl, N_CANTCHANGENICK, p, 1, "Can not change nickname while on channel (+N)");
                    return;
                }
            }
            if (!(me && me->rank) && channel_flood_event(srv, chan, 'n')) { /* +f [..n]: too many nick changes, +N is now set */
                const char *p[] = {chan->name};
                client_reply(cl, N_CANTCHANGENICK, p, 1, "Can not change nickname while on channel (+N)");
                return;
            }
            if (chan->bans.n && !(me && me->rank)) { /* voice and up are exempt (as in UnrealIRCd) */
                ban_extra_t bx = {cl->realname, (cl->umodes & UMODE_Z) != 0, cl};
                channel_set_ban_extra(&bx);
                int hit = channel_is_nickbanned(chan, cl->nick, cl->user, cl->host, cl->realhost, cl->ip, cl->account, cl->ident_confirmed);
                int banned = 0, quieted = 0; /* a new nick would slip out of a ban on the old one */
                if (!hit) channel_ban_state(chan, me, cl->nick, cl->user, cl->host, cl->realhost, cl->ip, cl->account, cl->ident_confirmed, &banned, &quieted);
                channel_set_ban_extra(NULL);
                if (banned || quieted) {
                    const char *p[] = {chan->name};
                    client_reply(cl, N_CANTCHANGENICK, p, 1, "Can not change nickname while banned on channel");
                    return;
                }
                if (hit) {
                    const char *p[] = {chan->name};
                    client_reply(cl, N_CANTCHANGENICK, p, 1, "Can not change nickname while banned from changing it (~n)");
                    return;
                }
            }
        }
    }

    char prefix[320];
    client_prefix(cl, prefix, sizeof prefix);
    char line[400];
    irc_build(line, sizeof line, NULL, 0, prefix, "NICK", NULL, 0, newnick);

    client_send(cl, line);
    server_send_common_channels(srv, cl, line, 0);
    server_whowas_record(srv, cl);
    server_monitor_notify(srv, cl, 0); /* MONITOR: old nick went offline, new one online below */
    server_watch_notify(srv, cl, 0);

    HASH_DEL(srv->users, cl);
    snprintf(cl->nick, sizeof cl->nick, "%s", newnick);
    snprintf(cl->casefold_nick, sizeof cl->casefold_nick, "%s", cf);
    server_add_user(srv, cl);
    server_monitor_notify(srv, cl, 1);
    server_watch_notify(srv, cl, 1);
    netsync_user_nick(srv, cl);
}

void cmd_user(server_t *srv, client_t *cl, irc_message_t *msg) {
    if (cl->registered) {
        client_reply(cl, N_ALREADYREGISTERED, NULL, 0, "You may not reregister");
        return;
    }
    /* Clients send the OS login name by default (irssi, WeeChat, HexChat), and "john.doe" or "Jöhn" are normal there:
     * keep the characters an ident may hold and truncate, as other ircds do, instead of refusing the connection. */
    char user[USERLEN];
    size_t max = (size_t)srv->cfg.security.max_nick_length + 1;
    if (!irc_clean_user(user, max < sizeof user ? max : sizeof user, msg->params[0])) snprintf(user, sizeof user, "user");
    const char *realname = msg->nparams > 3 ? irc_join_params(msg, 3) : msg->params[msg->nparams - 1];
    /* An identd that already answered is authoritative -- confirmed ident
     * overrides whatever the client itself claims in USER, same convention
     * every ircd follows. */
    if (!cl->ident_confirmed) snprintf(cl->user, sizeof cl->user, "%s", user);
    snprintf(cl->realname, sizeof cl->realname, "%.*s", irc_cut(realname, SETNAME_MAX), realname); /* as long as SETNAME allows (NAMELEN) */
    cl->got_user = 1;
    cmd_send_welcome_if_ready(srv, cl);
}

/* Password limits are the services' (services/nickserv.c: 6-199); keep them in step. */
#define ACCOUNT_REG_VALUE "custom-account-name,min-password-length=6,max-password-length=199"

/* `tokens302` goes to clients that negotiated CAP 302 (cap values allowed), `tokens` to the rest (bare names). */
static void cap_notify_send(server_t *srv, const char *verb, const char *tokens302, const char *tokens, unsigned drop_bit) {
    for (client_t *c = srv->all_clients; c; c = c->all_next) {
        if (c->fd < 0 || c->quitting || !(c->caps & CAP_CAP_NOTIFY)) continue;
        char line[500];
        const char *p[] = {c->nick[0] ? c->nick : "*", verb};
        irc_build(line, sizeof line, NULL, 0, srv->cfg.server.name, "CAP", p, 2, c->cap_version >= 302 ? tokens302 : tokens);
        client_send(c, line);
        if (drop_bit) c->caps &= ~drop_bit; /* a removed cap is no longer in effect */
    }
}

/* SASL/REGISTER follow account services being reachable (cmd_services_tick), chathistory and metadata follow the config. */
void cmd_cap_notify_changes(server_t *srv, int old_accounts, int old_history, int old_metadata) {
    int accounts = services_agent(srv) != NULL, history = srv->cfg.messages.history_size > 0;
    if (accounts != old_accounts) {
        if (accounts) {
            char t302[200];
            snprintf(t302, sizeof t302, "draft/account-registration=" ACCOUNT_REG_VALUE " sasl=%s", sasl_mechs(srv)); /* alphabetical, draft/ ignored */
            cap_notify_send(srv, "NEW", t302, "draft/account-registration sasl", 0);
        } else {
            cap_notify_send(srv, "DEL", "draft/account-registration sasl", "draft/account-registration sasl", CAP_ACCOUNT_REG | CAP_SASL);
        }
    }
    if (history != old_history) {
        if (history) cap_notify_send(srv, "NEW", "draft/chathistory", "draft/chathistory", 0);
        else cap_notify_send(srv, "DEL", "draft/chathistory", "draft/chathistory", CAP_CHATHISTORY);
    }
    if (srv->cfg.metadata.enabled != old_metadata) {
        if (!old_metadata) cap_notify_send(srv, "NEW", "draft/metadata-2=" METADATA_CAP_VALUE, "draft/metadata-2", 0);
        else {
            cap_notify_send(srv, "DEL", "draft/metadata-2", "draft/metadata-2", CAP_METADATA | CAP_META_AVATAR);
            metadata_turned_off(srv);
        }
    }
}

/* A trusted intermediary (WEBIRC gateway or PROXY-protocol load balancer)
 * says the connection's real address is `ip`. Rewrites ip/realhost/host,
 * drops the lookups already started against the intermediary's address, and
 * re-checks K-lines. Returns -1 (and queues a disconnect) on junk. */
int client_apply_real_address(server_t *srv, client_t *cl, const char *given, const char *hostname) {
    char ip[sizeof cl->ip]; /* normalized: an IPv6 one can't start with ':' on the wire, see irc_ip_normalize */
    if (irc_ip_normalize(given, ip, sizeof ip) != 0) {
        log_warn("net", "trusted intermediary sent an invalid IP '%s'", given);
        snprintf(cl->quit_reason, sizeof cl->quit_reason, "Invalid forwarded address");
        client_mark_quit(cl);
        return -1;
    }
    snprintf(cl->ip, sizeof cl->ip, "%s", ip);
    /* The intermediary vouches for the hostname; fall back to the IP if it's junk or just the IP again. */
    snprintf(cl->realhost, sizeof cl->realhost, "%s", (hostname && irc_valid_host(hostname) && strcmp(hostname, ip) != 0) ? hostname : ip);
    net_reset_host(srv, cl);
    if (net_assign_class(srv, cl) != 0) { /* the real address belongs to a full class */
        snprintf(cl->quit_reason, sizeof cl->quit_reason, "Too many connections in your class");
        client_mark_quit(cl);
        return -1;
    }
    cl->webirc = 1; /* "address supplied by a trusted intermediary" */
    cl->rdns_pending = cl->ident_pending = cl->dnsbl_pending = 0;
    if (cl->ident_confirmed) { cl->ident_confirmed = 0; cl->user[0] = '\0'; } /* the intermediary's own identd was faster than this */
    const char *kl = server_kline_match(srv, cl->ip, NULL, cl->realhost, 0, cl->cloak);
    if (kl) {
        snprintf(cl->quit_reason, sizeof cl->quit_reason, "%s", kl);
        client_mark_quit(cl);
        return -1;
    }
    return net_recheck_address(srv, cl);
}

/* WEBIRC <password> <gateway> <hostname> <ip> [:flags] -- a trusted web
 * gateway (matched by source IP *and* password, see [[webirc]]) tells us the
 * real client's address. Only valid before registration. */
void cmd_webirc(server_t *srv, client_t *cl, irc_message_t *msg) {
    if (cl->registered || cl->webirc || cl->got_user) return;
    const cfg_webirc_t *match = NULL;
    for (int i = 0; i < srv->cfg.n_webirc && !match; i++) {
        const cfg_webirc_t *w = &srv->cfg.webirc[i];
        int host_ok = 0;
        for (int j = 0; j < w->n_hosts; j++) if (irc_ip_mask_match(w->hosts[j], cl->ip)) { host_ok = 1; break; }
        if (host_ok && crypto_secure_streq(msg->params[0], w->password)) match = w;
    }
    if (!match) {
        log_warn("webirc", "rejected WEBIRC from %s (no matching [[webirc]] host+password)", cl->ip);
        snprintf(cl->quit_reason, sizeof cl->quit_reason, "WEBIRC: not authorized");
        client_mark_quit(cl);
        return;
    }
    /* IRCv3 WEBIRC options: "secure" = the user reached the gateway over TLS -> +z */
    if (msg->nparams > 4) {
        char opts[256];
        snprintf(opts, sizeof opts, "%s", msg->params[4]);
        for (char *save, *t = strtok_r(opts, " ", &save); t; t = strtok_r(NULL, " ", &save))
            if (strcmp(t, "secure") == 0 || strncmp(t, "secure=", 7) == 0) cl->umodes |= UMODE_Z;
    }
    if (client_apply_real_address(srv, cl, msg->params[3], msg->params[2]) == 0)
        log_info("webirc", "gateway %s: client is %s (%s)", match->name[0] ? match->name : "?", cl->ip, cl->realhost);
}

/* Every cap this server can grant via CAP REQ/LS (when: see cap_offered). */
static const struct { const char *name; unsigned int bit; } CAP_ATTRS[] = {
    {"away-notify", CAP_AWAY_NOTIFY},
    {"sasl", CAP_SASL},
    {"draft/account-registration", CAP_ACCOUNT_REG},
    {"multi-prefix", CAP_MULTI_PREFIX},
    {"userhost-in-names", CAP_USERHOST_IN_NAMES},
    {"setname", CAP_SETNAME},
    {"chghost", CAP_CHGHOST},
    {"account-notify", CAP_ACCOUNT_NOTIFY},
    {"extended-join", CAP_EXTENDED_JOIN},
    {"echo-message", CAP_ECHO_MESSAGE},
    {"message-tags", CAP_MESSAGE_TAGS},
    {"server-time", CAP_SERVER_TIME},
    {"account-tag", CAP_ACCOUNT_TAG},
    {"invite-notify", CAP_INVITE_NOTIFY},
    {"standard-replies", CAP_STANDARD_REPLIES},
    {"cap-notify", CAP_CAP_NOTIFY},
    {"batch", CAP_BATCH},
    {"labeled-response", CAP_LABELED_RESPONSE},
    {"draft/no-implicit-names", CAP_NO_IMPLICIT_NAMES},
    {"draft/pre-away", CAP_PRE_AWAY},
    {"extended-monitor", CAP_EXTENDED_MONITOR},
    {"draft/channel-rename", CAP_CHANNEL_RENAME},
    {"draft/multiline", CAP_MULTILINE},
    {"draft/read-marker", CAP_READ_MARKER},
    {"draft/chathistory", CAP_CHATHISTORY},
    {"draft/message-redaction", CAP_MESSAGE_REDACTION},
    {"draft/extended-isupport", CAP_EXTENDED_ISUPPORT},
    {"draft/event-playback", CAP_EVENT_PLAYBACK},
    {"draft/metadata-2", CAP_METADATA},
};
#define N_CAP_ATTRS (int)(sizeof CAP_ATTRS / sizeof CAP_ATTRS[0])

/* Some follow the config, or need services. */
static int cap_offered(server_t *srv, unsigned bit) {
    if (bit & (CAP_SASL | CAP_ACCOUNT_REG)) return services_agent(srv) != NULL; /* accounts live in services: offered while they are reachable */
    if (bit == CAP_CHATHISTORY) return srv->cfg.messages.history_size > 0;
    if (bit == CAP_METADATA) return srv->cfg.metadata.enabled;
    return 1;
}

#define MAX_CAP_TOKENS 40
#define CAP_TOKEN_LEN 128

/* The tokens a CAP LS shows `cl`. Values ("sasl=PLAIN", sts=...) and `sts`
 * itself are only sent to clients that asked for version 302 -- an older
 * client must see bare names. "sasl" (if config-gated on) carries its
 * mechanism list as a value, like upstream's `f"{c}=PLAIN" if c == "sasl"`. */
static int supported_cap_tokens(server_t *srv, client_t *cl, char tok[][CAP_TOKEN_LEN]) {
    int n = 0, v302 = cl->cap_version >= 302;
    for (int i = 0; i < N_CAP_ATTRS && n < MAX_CAP_TOKENS; i++) {
        if (!cap_offered(srv, CAP_ATTRS[i].bit)) continue;
        if (CAP_ATTRS[i].bit == CAP_MULTILINE && v302) snprintf(tok[n++], CAP_TOKEN_LEN, "draft/multiline=max-bytes=%d,max-lines=%d", ML_MAX_BYTES, ML_MAX_LINES);
        else if (CAP_ATTRS[i].bit == CAP_METADATA && v302) snprintf(tok[n++], CAP_TOKEN_LEN, "draft/metadata-2=" METADATA_CAP_VALUE);
        else if (CAP_ATTRS[i].bit == CAP_SASL && v302) snprintf(tok[n++], CAP_TOKEN_LEN, "sasl=%s", sasl_mechs(srv));
        /* custom-account-name: the account needn't match the nick; no before-connect (REGISTER needs a registered connection) */
        else if (CAP_ATTRS[i].bit == CAP_ACCOUNT_REG && v302) snprintf(tok[n++], CAP_TOKEN_LEN, "draft/account-registration=" ACCOUNT_REG_VALUE);
        else snprintf(tok[n++], CAP_TOKEN_LEN, "%s", CAP_ATTRS[i].name);
    }
    /* IRCv3 STS: a plaintext connection is told to switch to the TLS port
     * and pin that for sts_duration seconds; an already-TLS connection just
     * gets the duration (no port= -- it has nothing to redirect to). */
    if (v302 && srv->cfg.tls.enabled && srv->cfg.tls.sts_duration > 0 && n < MAX_CAP_TOKENS) {
        if (cl->umodes & UMODE_Z) snprintf(tok[n++], CAP_TOKEN_LEN, "sts=duration=%d", srv->cfg.tls.sts_duration);
        else snprintf(tok[n++], CAP_TOKEN_LEN, "sts=port=%d,duration=%d", srv->cfg.tls.port, srv->cfg.tls.sts_duration);
    }
    return n;
}

/* Sends "CAP <nick> <sub> [*] :tokens", splitting across lines so none can
 * overflow 512 bytes; every line but the last carries the "*" continuation
 * marker (IRCv3 multi-line LS/LIST). */
static int cap_cmp(const void *a, const void *b) { /* alphabetical, "draft/" ignored so a cap keeps its slot once ratified */
    const char *x = a, *y = b;
    if (!strncmp(x, "draft/", 6)) x += 6;
    if (!strncmp(y, "draft/", 6)) y += 6;
    return strcmp(x, y);
}

static void send_cap_lines(server_t *srv, client_t *cl, const char *sub, char tok[][CAP_TOKEN_LEN], int n) {
    qsort(tok, (size_t)n, sizeof tok[0], cap_cmp); /* LS and LIST go out sorted, whatever order the table or config adds them in */
    const char *target = cl->nick[0] ? cl->nick : "*";
    int i = 0;
    do {
        char caps[420];
        caps[0] = '\0';
        size_t len = 0;
        while (i < n) {
            size_t tl = strlen(tok[i]);
            if (len && len + 1 + tl >= sizeof caps) break;
            if (len) caps[len++] = ' ';
            memcpy(caps + len, tok[i], tl);
            len += tl;
            caps[len] = '\0';
            i++;
        }
        char line[600];
        const char *p3[] = {target, sub, "*"};
        const char *p2[] = {target, sub};
        int more = i < n;
        irc_build(line, sizeof line, NULL, 0, srv->cfg.server.name, "CAP", more ? p3 : p2, more ? 3 : 2, caps);
        client_send(cl, line);
    } while (i < n);
}

void cmd_cap(server_t *srv, client_t *cl, irc_message_t *msg) {
    const char *sub = msg->params[0];
    const char *target = cl->nick[0] ? cl->nick : "*";

    if (strcasecmp(sub, "LS") == 0 || strcasecmp(sub, "LIST") == 0) {
        char tok[MAX_CAP_TOKENS][CAP_TOKEN_LEN];
        int n = 0;
        if (strcasecmp(sub, "LS") == 0) {
            cl->cap_negotiating = 1; /* holds registration until CAP END, as a REQ does; LIST only asks */
            if (msg->nparams > 1 && atoi(msg->params[1]) >= 302) {
                if (cl->cap_version < 302) cl->cap_version = atoi(msg->params[1]);
                cl->caps |= CAP_CAP_NOTIFY; /* 302 implicitly enables cap-notify */
            }
            n = supported_cap_tokens(srv, cl, tok);
        } else {
            for (int i = 0; i < N_CAP_ATTRS && n < MAX_CAP_TOKENS; i++)
                if (cl->caps & CAP_ATTRS[i].bit) snprintf(tok[n++], CAP_TOKEN_LEN, "%s", CAP_ATTRS[i].name);
        }
        send_cap_lines(srv, cl, strcasecmp(sub, "LS") == 0 ? "LS" : "LIST", tok, n);
    } else if (strcasecmp(sub, "REQ") == 0) {
        /* All-or-nothing (IRCv3): ACK only if every requested token (minus
         * an optional leading '-') names a cap we grant. */
        const char *requested = msg->nparams > 1 ? msg->params[msg->nparams - 1] : "";
        /* Up to a whole line: gamja/Kiwi/Halloy request everything they know in one REQ, which is ~360 bytes here. */
        int ok = requested[0] != '\0' && strlen(requested) < 512; /* longer would be truncated yet ACKed in full */
        if (!cl->registered) cl->cap_negotiating = 1; /* IRCv3: a REQ also holds registration until CAP END */
        char buf[512];
        snprintf(buf, sizeof buf, "%s", requested);
        if (ok) {
            char probe[512];
            snprintf(probe, sizeof probe, "%s", requested);
            char *save = NULL;
            for (char *tok = strtok_r(probe, " ", &save); tok; tok = strtok_r(NULL, " ", &save)) {
                const char *name = tok[0] == '-' ? tok + 1 : tok;
                int known = 0;
                for (int i = 0; !known && i < N_CAP_ATTRS; i++)
                    if (strcasecmp(name, CAP_ATTRS[i].name) == 0 && cap_offered(srv, CAP_ATTRS[i].bit)) known = 1;
                if (!known) { ok = 0; break; }
            }
        }
        if (ok) {
            char *save = NULL;
            for (char *tok = strtok_r(buf, " ", &save); tok; tok = strtok_r(NULL, " ", &save)) {
                int grant = tok[0] != '-';
                const char *name = grant ? tok : tok + 1;
                for (int i = 0; i < N_CAP_ATTRS; i++) {
                    if (strcasecmp(name, CAP_ATTRS[i].name) != 0) continue;
                    if (grant) cl->caps |= CAP_ATTRS[i].bit; else cl->caps &= ~CAP_ATTRS[i].bit;
                }
            }
            metadata_sub_refresh(cl);
        }
        char line[700];
        const char *p[] = {target, ok ? "ACK" : "NAK"};
        irc_build(line, sizeof line, NULL, 0, srv->cfg.server.name, "CAP", p, 2, requested);
        client_send(cl, line);
    } else if (strcasecmp(sub, "END") == 0) {
        cl->cap_negotiating = 0;
        cmd_send_welcome_if_ready(srv, cl);
    } else if (strcasecmp(sub, "ACK") != 0) { /* CAP 3.1 clients confirmed with ACK: nothing to do */
        client_reply(cl, N_INVALIDCAPCMD, (const char *[]){sub}, 1, "Invalid CAP command");
    }
}

/* draft/extended-isupport: the full 005 list on demand, before registration too (only for clients that asked for the cap
 * then -- anyone else unregistered gets nothing, as for any unknown pre-registration command). */
void cmd_isupport(server_t *srv, client_t *cl, irc_message_t *msg) {
    (void)msg;
    if (!cl->registered && !(cl->caps & CAP_EXTENDED_ISUPPORT)) return;
    server_send_isupport(srv, cl);
}

void cmd_ping(server_t *srv, client_t *cl, irc_message_t *msg) {
    const char *token = msg->nparams > 0 ? msg->params[0] : srv->cfg.server.name; /* a second one names the server asked */
    char line[400];
    const char *p[] = {srv->cfg.server.name};
    irc_build(line, sizeof line, NULL, 0, srv->cfg.server.name, "PONG", p, 1, token);
    client_send(cl, line);
    cl->last_activity = time(NULL);
}

void cmd_pong(server_t *srv, client_t *cl, irc_message_t *msg) {
    (void)srv; (void)msg;
    cl->ping_sent = 0;
    cl->last_activity = time(NULL);
}

void cmd_quit(server_t *srv, client_t *cl, irc_message_t *msg) {
    const char *reason = msg->nparams > 0 ? irc_join_params(msg, 0) : "Client Quit";
    int spammy = spam_check_text(srv, cl, SPAM_T_QUIT, reason);
    if (cl->quitting) return; /* a spam rule already disconnected them with its own reason */
    if (spammy) reason = "Client Quit";
    snprintf(cl->quit_reason, sizeof cl->quit_reason, "Quit: %.*s", irc_cut(reason, sizeof cl->quit_reason - sizeof "Quit: "), reason);
    cl->soft_quit = 1; /* an always-on client stays on the network (as on Ergo) */
    client_mark_quit(cl);
}

/* Hex-encodes the SHA-256 fingerprint of `cl`'s TLS client certificate into `out` (>= 65 bytes). -1 if this isn't a TLS
 * connection or no certificate was presented ([tls] request_client_cert = true is needed for that). Set on the client at
 * registration (cl->certfp) and handed to services, which back SASL EXTERNAL and NickServ CERT with it. */
int client_cert_fingerprint(client_t *cl, char *out, size_t outsz) {
    return crypto_peer_fingerprint(cl->ssl, out, outsz);
}

/* Per-IP failed-login throttle, applied before anything is relayed to services (they keep their own too), so a flood of
 * guesses from one address stops here instead of crossing the network. Fixed slots, oldest evicted. */
#define AUTH_FAIL_SLOTS  256
#define AUTH_FAIL_MAX    5
#define AUTH_FAIL_WINDOW 60
typedef struct { char ip[64]; time_t window_start; int count; } auth_fail_track_t;
static auth_fail_track_t g_auth_fail_tracks[AUTH_FAIL_SLOTS];

int auth_fail_throttled(const char *ip) {
    time_t now = time(NULL);
    for (int i = 0; i < AUTH_FAIL_SLOTS; i++) {
        auth_fail_track_t *t = &g_auth_fail_tracks[i];
        if (strcmp(t->ip, ip) != 0) continue;
        return now >= t->window_start && now - t->window_start <= AUTH_FAIL_WINDOW && t->count >= AUTH_FAIL_MAX;
    }
    return 0;
}

void auth_fail_record(const char *ip) {
    time_t now = time(NULL);
    int slot = -1, oldest_i = 0;
    time_t oldest = now + 1;
    for (int i = 0; i < AUTH_FAIL_SLOTS; i++) {
        if (strcmp(g_auth_fail_tracks[i].ip, ip) == 0) { slot = i; break; }
        time_t ws = g_auth_fail_tracks[i].window_start;
        if (!g_auth_fail_tracks[i].ip[0]) { oldest_i = i; oldest = 0; }
        else if (ws < oldest) { oldest = ws; oldest_i = i; }
    }
    if (slot < 0) slot = oldest_i;
    auth_fail_track_t *t = &g_auth_fail_tracks[slot];
    if (strcmp(t->ip, ip) != 0 || now < t->window_start || now - t->window_start > AUTH_FAIL_WINDOW) {
        snprintf(t->ip, sizeof t->ip, "%s", ip);
        t->window_start = now;
        t->count = 0;
    }
    t->count++;
}

/* --- account services (the services daemon's NickServ) ------------------------------------------------------------
 * Accounts, SASL and REGISTER all live in services; this server only relays. Lines for services go to the NickServ
 * pseudo-client -- over its link if it is ours, else through netsync toward the server it sits on. Their answers come
 * back through svc_command (from the services link or relayed). A connection is named by its client id
 * "<sid>.<conn_id>" (it may not have a UID yet), which also tells a relaying server where to deliver the answer. */

client_t *services_agent(server_t *srv) {
    client_t *a = server_find_user(srv, "NickServ");
    return a && a->is_service ? a : NULL;
}

static void client_id(server_t *srv, const client_t *cl, char *out, size_t outsz) {
    snprintf(out, outsz, "%s.%llu", srv->self_srv->sid, (unsigned long long)cl->conn_id);
}

static void to_services(server_t *srv, const char *line) {
    client_t *a = services_agent(srv);
    if (!a) return;
    if (a->link_conn) link_forward_line(a->link_conn, line);
    else netsync_svcrelay(srv, a->uid, line);
}

/* MemoServ, when it is on the network, answers with a "leave a memo" notice if `nick` is registered (it rate-limits, and
 * [memoserv] offline_hint turns it off). Services from before MemoServ never introduce it, so they are never asked. */
void services_offline_hint(server_t *srv, client_t *cl, const char *nick) {
    client_t *ms = server_find_user(srv, "MemoServ"); /* ponytail: found by its default nick; a renamed MemoServ gets no hints */
    if (!ms || !ms->is_service || !cl->uid[0] || !irc_valid_nick(nick, 30)) return;
    char line[200];
    irc_build(line, sizeof line, NULL, 0, NULL, "SVCOFFLINE", (const char *[]){cl->uid, nick}, 2, NULL);
    if (ms->link_conn) link_forward_line(ms->link_conn, line);
    else netsync_svcrelay(srv, ms->uid, line);
}

static const char *sasl_mechs(server_t *srv) {
    /* EXTERNAL only works if the TLS listener asks for client certificates */
    return srv->cfg.tls.enabled && srv->cfg.tls.request_client_cert ? "PLAIN,SCRAM-SHA-256,EXTERNAL" : "PLAIN,SCRAM-SHA-256";
}

#define SASL_TIMEOUT 20 /* services that don't answer by then: 904 */

static void sasl_end(client_t *cl) {
    cl->sasl_mech[0] = '\0';
    cl->sasl_started = 0;
}

static void sasl_start(server_t *srv, client_t *cl, const char *mech) {
    char cid[40], line[300];
    client_id(srv, cl, cid, sizeof cid);
    snprintf(cl->sasl_mech, sizeof cl->sasl_mech, "%s", mech);
    cl->sasl_started = time(NULL);
    char fp[72];
    if (!cl->certfp[0] && client_cert_fingerprint(cl, fp, sizeof fp) == 0) snprintf(cl->certfp, sizeof cl->certfp, "%s", fp);
    irc_build(line, sizeof line, NULL, 0, NULL, "SVCSASL",
              (const char *[]){cid, "S", mech, cl->certfp[0] ? cl->certfp : "*", cl->ip}, 5, NULL);
    to_services(srv, line);
}

static void sasl_data(server_t *srv, client_t *cl, const char *kind, const char *data) {
    char cid[40], line[600];
    client_id(srv, cl, cid, sizeof cid);
    irc_build(line, sizeof line, NULL, 0, NULL, "SVCSASL", (const char *[]){cid, kind, data}, 3, NULL);
    to_services(srv, line);
}

/* SASL: the mechanism exchange runs in services; this relays each AUTHENTICATE and turns the outcome into numerics.
 * Deliberately no multi-line (400-byte chunk) continuation -- none of PLAIN/SCRAM/EXTERNAL needs it in practice. */
void cmd_authenticate(server_t *srv, client_t *cl, irc_message_t *msg) {
    const char *token = msg->params[0];
    if (!cl->sasl_mech[0]) {
        /* Already logged in: a new exchange is a re-authentication (IRCv3 sasl-3.2 allows it); success switches the account
         * through the usual SVSLOGIN path, failure leaves the current login alone. */
        int known = strcasecmp(token, "PLAIN") == 0 || strcasecmp(token, "SCRAM-SHA-256") == 0 || strcasecmp(token, "EXTERNAL") == 0;
        if (!services_agent(srv) || auth_fail_throttled(cl->ip)) { client_reply(cl, N_SASLFAIL, NULL, 0, "SASL authentication failed"); return; }
        if (!known) {
            const char *p[] = {sasl_mechs(srv)}; /* 908 first: tells a client that guessed wrong what exists */
            client_reply(cl, N_SASLMECHS, p, 1, "are available SASL mechanisms");
            client_reply(cl, N_SASLFAIL, NULL, 0, "SASL authentication failed");
            return;
        }
        char mech[16];
        snprintf(mech, sizeof mech, "%s", token);
        for (char *c = mech; *c; c++) *c = (char)toupper((unsigned char)*c);
        cl->auth_style = AUTH_STYLE_LEGACY;
        sasl_start(srv, cl, mech);
        char line[64];
        irc_build(line, sizeof line, NULL, 0, NULL, "AUTHENTICATE", (const char *[]){"+"}, 1, NULL);
        client_send(cl, line);
        return;
    }
    if (strcmp(token, "*") == 0) {
        sasl_data(srv, cl, "D", "A");
        sasl_end(cl);
        client_reply(cl, N_SASLABORTED, NULL, 0, "SASL authentication aborted");
        return;
    }
    if (strlen(token) > 400) {
        sasl_data(srv, cl, "D", "A");
        sasl_end(cl);
        client_reply(cl, N_SASLTOOLONG, NULL, 0, "SASL message too long");
        return;
    }
    sasl_data(srv, cl, "C", token);
}

/* PASS doubles as an account login for clients without SASL (mIRC, bouncers): "PASS account:password", or "PASS password"
 * for the account named like the nick. Tried at welcome time as a PLAIN exchange with services; registration waits for
 * it the way it waits for an in-flight SASL login. */
void cmd_pass(server_t *srv, client_t *cl, irc_message_t *msg) {
    (void)srv;
    if (cl->registered) { client_reply(cl, N_ALREADYREGISTERED, NULL, 0, "You may not reregister"); return; }
    client_auth_set(cl, AUTHTMP_PASS, msg->params[msg->nparams - 1]);
}

int cmd_pass_login(server_t *srv, client_t *cl) {
    if (!client_auth_get(cl, AUTHTMP_PASS)[0]) return 0;
    char pass[256];
    snprintf(pass, sizeof pass, "%s", client_auth_get(cl, AUTHTMP_PASS));
    client_auth_clear(cl, AUTHTMP_PASS);
    if (cl->account[0] || cl->sasl_mech[0]) { OPENSSL_cleanse(pass, sizeof pass); return 0; } /* SASL already did it */
    if (!services_agent(srv) || auth_fail_throttled(cl->ip)) {
        OPENSSL_cleanse(pass, sizeof pass);
        notice_self(srv, cl, "PASS login unavailable right now (account services offline, or too many attempts) -- continuing unidentified");
        return 0;
    }
    char *colon = strchr(pass, ':');
    const char *account = colon ? pass : cl->nick, *password = colon ? colon + 1 : pass;
    if (colon) *colon = '\0';
    unsigned char blob[400];
    int bl = snprintf((char *)blob, sizeof blob, "%s%c%s%c%s", account, 0, account, 0, password);
    char b64[600];
    int ok = bl > 0 && (size_t)bl < sizeof blob && (size_t)bl < 290 && account[0] && password[0];
    if (ok) EVP_EncodeBlock((unsigned char *)b64, blob, bl);
    OPENSSL_cleanse(pass, sizeof pass);
    OPENSSL_cleanse(blob, sizeof blob);
    if (!ok) { notice_self(srv, cl, "PASS login refused (malformed) -- continuing unidentified"); return 0; }
    cl->auth_style = AUTH_STYLE_PASS;
    cl->auth_pending = 1;
    cl->auth_started = time(NULL); /* or net.c's tick takes it for one that never finished */
    sasl_start(srv, cl, "PLAIN");
    sasl_data(srv, cl, "C", b64);
    OPENSSL_cleanse(b64, sizeof b64);
    return 1;
}

/* IRCv3 standard-replies FAIL for clients that negotiated it, a NOTICE otherwise. */
static void send_fail(server_t *srv, client_t *cl, const char *cmd, const char *code, const char *account, const char *desc) {
    if (cl->caps & CAP_STANDARD_REPLIES) {
        char line[1024];
        const char *p[] = {cmd, code, account};
        irc_build(line, sizeof line, NULL, 0, srv->cfg.server.name, "FAIL", p, 3, desc);
        client_send(cl, line);
    } else {
        notice_self(srv, cl, desc);
    }
}

/* A few registrations per connection, spaced out (services also throttle per IP and cap the total). */
#define REGISTER_MAX_PER_CONNECTION 3
#define REGISTER_COOLDOWN 10

/*   REGISTER <account> <password>               legacy form
 *   REGISTER <account|*> <email|*> <password>   draft/account-registration ("*" account = the current nick) */
void cmd_register(server_t *srv, client_t *cl, irc_message_t *msg) {
    const char *account = msg->params[0], *password = msg->params[1], *email = "*";
    int style = AUTH_STYLE_LEGACY;
    if (msg->nparams >= 3) {
        style = AUTH_STYLE_DRAFT;
        email = msg->params[1];
        password = msg->params[2];
        if (strcmp(account, "*") == 0) account = cl->nick;
    }
    if (!password[0]) { err_need_more_params(cl, "REGISTER"); return; }
    if (!services_agent(srv)) { send_fail(srv, cl, "REGISTER", "TEMPORARILY_UNAVAILABLE", account, "Account services are unavailable right now -- try again later"); return; }
    if (cl->account[0]) { send_fail(srv, cl, "REGISTER", "ALREADY_AUTHENTICATED", account, "You are already logged in to an account"); return; }
    time_t now = time(NULL);
    if (cl->register_attempts >= REGISTER_MAX_PER_CONNECTION) {
        send_fail(srv, cl, "REGISTER", "TEMPORARILY_UNAVAILABLE", account, "Too many registrations on this connection -- reconnect to register another account");
        return;
    }
    if (cl->register_last && difftime(now, cl->register_last) < REGISTER_COOLDOWN) {
        send_fail(srv, cl, "REGISTER", "TEMPORARILY_UNAVAILABLE", account, "You are registering too fast -- wait a few seconds and try again");
        return;
    }
    cl->register_last = now;
    cl->register_attempts++;
    cl->auth_style = style;
    char cid[40], line[600];
    client_id(srv, cl, cid, sizeof cid);
    irc_build(line, sizeof line, NULL, 0, NULL, "SVCREGISTER", (const char *[]){cid, cl->ip, account, email}, 4, password);
    to_services(srv, line);
    if (cl->label_capture) { /* labeled-response: services answer later; that answer carries the label, not an ACK now */
        snprintf(cl->label_pending, sizeof cl->label_pending, "%s", cl->label);
        cl->label_defer = 1;
    }
}

/* VERIFY <account> <code> (draft/account-registration): finishes a registration that services hold until its email is
 * confirmed ([nickserv] require_email). Services answer as SVCREGRESULT VERIFIED / VERIFYFAIL. */
void cmd_verify(server_t *srv, client_t *cl, irc_message_t *msg) {
    if (!services_agent(srv)) { send_fail(srv, cl, "VERIFY", "TEMPORARILY_UNAVAILABLE", msg->params[0], "Account services are unavailable right now -- try again later"); return; }
    if (cl->account[0]) { send_fail(srv, cl, "VERIFY", "ALREADY_AUTHENTICATED", msg->params[0], "You are already logged in to an account"); return; }
    /* no REGISTER cooldown here: the mail can arrive within seconds; services limit wrong codes per IP like wrong passwords */
    cl->auth_style = AUTH_STYLE_DRAFT;
    char cid[40], line[600];
    client_id(srv, cl, cid, sizeof cid);
    irc_build(line, sizeof line, NULL, 0, NULL, "SVCVERIFY", (const char *[]){cid, cl->ip, msg->params[0]}, 3, msg->params[1]);
    to_services(srv, line);
    if (cl->label_capture) {
        snprintf(cl->label_pending, sizeof cl->label_pending, "%s", cl->label);
        cl->label_defer = 1;
    }
}

/* A command typed to the ircd that NickServ owns: delivered as /msg NickServ <text> from `cl` (it answers with notices). */
void cmd_to_nickserv(server_t *srv, client_t *cl, const char *text) {
    irc_message_t m;
    memset(&m, 0, sizeof m);
    m.command = "NS";
    m.params[0] = (char *)text;
    m.nparams = 1;
    cmd_service_alias(srv, cl, &m);
}

/* CERT ADD|DEL|INFO -- kept as shorthand for /msg NickServ CERT ..., which owns certificate fingerprints now. */
void cmd_cert(server_t *srv, client_t *cl, irc_message_t *msg) {
    char text[512];
    snprintf(text, sizeof text, "CERT %s", irc_join_params(msg, 0));
    cmd_to_nickserv(srv, cl, text);
}

/* SVCVHOST <uid> ADD|DEL|LIST <account> [host] -- an oper's edit of an account's vhosts (cmd_oper.c's VHOST checked their `host`
 * privilege on this server); NickServ answers with a notice. */
void cmd_svc_vhost(server_t *srv, client_t *cl, const char *sub, const char *account, const char *host) {
    char line[500];
    const char *p[] = {cl->uid, sub, account, host};
    irc_build(line, sizeof line, NULL, 0, NULL, "SVCVHOST", p, host ? 4 : 3, NULL);
    to_services(srv, line);
}

/* A SASL session finished (services said D S|F, or it timed out). */
static void sasl_finish(server_t *srv, client_t *cl, int success) {
    int style = cl->auth_style;
    sasl_end(cl);
    cl->auth_style = AUTH_STYLE_LEGACY;
    if (!success) auth_fail_record(cl->ip);
    if (style == AUTH_STYLE_PASS) {
        cl->auth_pending = 0;
        if (success) { char m[200]; snprintf(m, sizeof m, "You are now identified for %s", cl->account); notice_self(srv, cl, m); }
        else notice_self(srv, cl, "PASS login failed: invalid account or password -- continuing unidentified");
        cmd_send_welcome_if_ready(srv, cl);
        return;
    }
    if (success) client_reply(cl, N_SASLSUCCESS, NULL, 0, "SASL authentication successful");
    else client_reply(cl, N_SASLFAIL, NULL, 0, "SASL authentication failed");
}

/* Once a second (net.c): services that never answered, and the SASL cap following services coming and going. */
void cmd_services_tick(server_t *srv, time_t now) {
    for (client_t *cl = srv->all_clients; cl; cl = cl->all_next)
        if (cl->fd >= 0 && cl->sasl_mech[0] && cl->sasl_started && now - cl->sasl_started > SASL_TIMEOUT) {
            log_warn("sasl", "account services did not answer for %s -- failing the login", cl->ip);
            sasl_finish(srv, cl, 0);
        }
    int online = services_agent(srv) != NULL;
    if (online != srv->services_online) {
        srv->services_online = online;
        cmd_cap_notify_changes(srv, !online, srv->cfg.messages.history_size > 0, srv->cfg.metadata.enabled);
        log_info("services", "account services %s", online ? "available" : "unavailable -- SASL/REGISTER off until they return");
    }
}

/* The local client a services line is about: "<sid>.<conn_id>" (a connection, maybe not registered yet), a UID, or a
 * nick. NULL if it isn't ours; *route then names where to relay it ("" = nowhere: unknown). */
static client_t *svc_target(server_t *srv, const char *id, char *route, size_t routesz) {
    route[0] = '\0';
    const char *dot = strchr(id, '.');
    if (dot) {
        if ((size_t)(dot - id) == strlen(srv->self_srv->sid) && strncmp(id, srv->self_srv->sid, (size_t)(dot - id)) == 0)
            return server_find_by_conn_id(srv, strtoull(dot + 1, NULL, 10));
        snprintf(route, routesz, "%s", id); /* another server's connection: relayed by its SID */
        return NULL;
    }
    client_t *c = strlen(id) == UID_LEN ? netsync_find_uid(srv, id) : NULL;
    if (!c) c = server_find_user(srv, id);
    if (!c || c->is_service) return NULL;
    if (c->remote) { snprintf(route, routesz, "%s", c->uid); return NULL; }
    return c;
}

/* A line from services (its own link, or relayed by netsync): SVSLOGIN, SVSOPER, SVSHOST, SVSJOIN, SVSNICK, KILL, SVCSASL, SVCREGRESULT. Every one
 * names its target first; one that isn't ours is passed on toward its server. `svc` is the bot it came from (NULL when
 * relayed -- the sending services' server already checked that). */
void svc_command(server_t *srv, client_t *svc, irc_message_t *msg) {
    if (msg->nparams < 1) return;
    char route[64];
    client_t *cl = svc_target(srv, msg->params[0], route, sizeof route);
    if (!cl) {
        if (!route[0]) return;
        char line[900];
        irc_build(line, sizeof line, NULL, 0, NULL, msg->command, (const char **)msg->params, msg->nparams - 1,
                  msg->params[msg->nparams - 1]);
        netsync_svcrelay(srv, route, line);
        return;
    }
    const char *c = msg->command;
    if (!strcmp(c, "SVSLOGIN") && msg->nparams >= 2) {
        if (strcmp(msg->params[1], "*") == 0) {
            cl->always_on = 0;
            if (cl->account[0]) server_logout(srv, cl);
            if (cl->detached_at) { snprintf(cl->quit_reason, sizeof cl->quit_reason, "Logged out"); client_mark_quit(cl); }
            return;
        }
        cl->always_on = msg->nparams > 3 ? atol(msg->params[3]) : 0; /* services' 4th parameter, see nickserv.c login() */
        if (cl->account[0] && !strcasecmp(cl->account, msg->params[1])) { /* SET ALWAYS-ON re-sent the login: only the flag changed */
            if (cl->detached_at && !cl->always_on) { snprintf(cl->quit_reason, sizeof cl->quit_reason, "Always-on disabled"); client_mark_quit(cl); }
            return;
        }
        cl->acct_created = msg->nparams > 2 ? atol(msg->params[2]) : 0;
        snprintf(cl->acct_created_for, sizeof cl->acct_created_for, "%s", msg->params[1]);
        if (cl->oper_svc) cmd_deoper(srv, cl, "your account changed"); /* the old account's oper grant goes; services says if the new one has one */
        server_login(srv, cl, msg->params[1]);
        log_info("sasl", "%s logged in as %s", cl->nick[0] ? cl->nick : cl->ip, msg->params[1]);
    } else if (!strcmp(c, "SVSOPER") && msg->nparams >= 2) {
        if (cl->registered) cmd_svsoper(srv, cl, msg->nparams > 2 ? msg->params[2] : "?", msg->params[1]);
    } else if (!strcmp(c, "SVSHOST") && msg->nparams >= 2) {
        if (cl->registered) cmd_svshost(srv, cl, msg->params[1]);
    } else if (!strcmp(c, "SVSJOIN") && msg->nparams >= 2) {
        if (cl->registered) cmd_svsjoin(srv, cl, msg->params[1]); /* not yet on the network: the SVCACCOUNT path retries */
    } else if (!strcmp(c, "SVSNICK") && msg->nparams >= 2) {
        if (cl->registered) force_nick_change(srv, cl, msg->params[1]);
    } else if (!strcmp(c, "KILL")) {
        snprintf(cl->quit_reason, sizeof cl->quit_reason, "Killed (%s (%s))", svc ? svc->nick : "NickServ",
                 msg->nparams > 1 ? msg->params[msg->nparams - 1] : "");
        client_mark_quit(cl);
    } else if (!strcmp(c, "SVCSASL") && msg->nparams >= 3) {
        if (!cl->sasl_mech[0]) return; /* aborted or timed out meanwhile */
        if (!strcmp(msg->params[1], "C")) {
            char line[600];
            irc_build(line, sizeof line, NULL, 0, NULL, "AUTHENTICATE", (const char *[]){msg->params[2]}, 1, NULL);
            client_send(cl, line);
        } else if (!strcmp(msg->params[1], "D")) sasl_finish(srv, cl, !strcmp(msg->params[2], "S"));
    } else if (!strcmp(c, "SVCREGRESULT") && msg->nparams >= 5) {
        int style = cl->auth_style;
        cl->auth_style = AUTH_STYLE_LEGACY;
        const char *text = msg->params[msg->nparams - 1];
        if (cl->label_pending[0]) client_label_begin(cl, cl->label_pending), cl->label_pending[0] = '\0';
        const char *st = msg->params[1];
        if (!strcmp(st, "VERIFICATION_REQUIRED") || !strcmp(st, "VERIFIED")) { /* require_email: held until VERIFY, then done */
            int reg = !strcmp(st, "VERIFICATION_REQUIRED");
            if (style == AUTH_STYLE_DRAFT) {
                char line[500];
                irc_build(line, sizeof line, NULL, 0, srv->cfg.server.name, reg ? "REGISTER" : "VERIFY",
                          (const char *[]){reg ? "VERIFICATION_REQUIRED" : "SUCCESS", msg->params[3]}, 2, text);
                client_send(cl, line);
            } else notice_self(srv, cl, text);
            if (!reg) log_info("main", "%s verified account %s", cl->nick[0] ? cl->nick : cl->ip, msg->params[3]);
        } else if (!strcmp(st, "VERIFYFAIL")) send_fail(srv, cl, "VERIFY", msg->params[2], msg->params[3], text);
        else if (strcmp(st, "SUCCESS") != 0) send_fail(srv, cl, "REGISTER", msg->params[2], msg->params[3], text);
        else {
            if (style == AUTH_STYLE_DRAFT) {
                char line[500];
                irc_build(line, sizeof line, NULL, 0, srv->cfg.server.name, "REGISTER", (const char *[]){"SUCCESS", msg->params[3]}, 2, text);
                client_send(cl, line);
            } else notice_self(srv, cl, text);
            log_info("main", "%s registered account %s", cl->nick, msg->params[3]);
        }
        client_label_end(cl);
    }
}
