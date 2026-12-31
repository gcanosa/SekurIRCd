/* Oper commands: OPER, KILL, WALLOPS, REHASH, DIE, RESTART, VHOST, CHGHOST,
 * SETHOST, KLINE/GLINE/ZLINE/UNKLINE/UNGLINE/UNZLINE, SQUIT.
 * Ported from commands.py's cmd_oper/cmd_kill/etc.
 *
 * Every quit/removal path here only marks a client `quitting` and sets
 * `quit_reason` -- the actual teardown (QUIT broadcast, hash removal, fd
 * close, free) happens once, at the end of a poll tick in net.c, so a
 * command handler can never leave another part of the loop holding a
 * dangling client_t* in the same iteration. */
#include "cmd.h"
#include <ctype.h>
#include "crypto.h"
#include "link.h"
#include "log.h"
#include "metadata.h"
#include "net.h"
#include "worker.h"

#include <openssl/crypto.h>

#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <time.h>

#define MAX_OPER_FAILS 3


/* Applies (or refuses) the OPER grant once the password is known good or
 * bad -- shared by the plaintext-password path (checked inline, cheap) and
 * cmd_finish_privileged_auth's AUTH_OPER case (checked on a worker). */
/* After a rehash: each local oper's privileges come from their [[operators]] block as it is now; one whose block is
 * gone or no longer allows their host is de-opered (-o and the oper-only modes), so removing a login takes effect
 * without a restart. Returns how many were de-opered. */
int cmd_opers_rehash(server_t *srv) {
    int n = 0;
    client_t *c, *tmp;
    HASH_ITER(hh, srv->users, c, tmp) {
        if (c->remote || !(c->umodes & UMODE_O) || !c->oper_name[0]) continue;
        if (c->oper_svc) { /* granted by services: it stays while this server still takes grants, minus what the hub denies now */
            if (srv->cfg.security.accept_services_opers) { c->oper_privs = c->oper_svc_privs & ~srv->oper_deny; continue; }
            cmd_deoper(srv, c, "this server no longer takes oper grants from services ([security] accept_services_opers)");
            n++;
            continue;
        }
        const cfg_operator_t *op = NULL;
        for (int i = 0; i < srv->cfg.n_operators && !op; i++)
            if (strcmp(srv->cfg.operators[i].name, c->oper_name) == 0) op = &srv->cfg.operators[i];
        int host_ok = 0;
        for (int j = 0; op && j < op->n_hosts && !host_ok; j++) host_ok = irc_host_mask_match(c->user, c->ip, op->hosts[j]);
        if (op && host_ok) { c->oper_privs = (op->privs ? op->privs : OPER_PRIV_ALL) & ~srv->oper_deny; continue; }
        cmd_deoper(srv, c, "your oper login was removed or changed in the server config");
        n++;
    }
    return n;
}

/* -o and the oper-only modes, to the user and the network. */
void cmd_deoper(server_t *srv, client_t *cl, const char *why) {
    char prefix[320], line[200], note[300];
    client_prefix(cl, prefix, sizeof prefix);
    cl->umodes &= ~(UMODE_O | UMODE_OPERONLY);
    cl->oper_name[0] = '\0';
    cl->oper_privs = 0;
    cl->oper_svc = 0;
    cl->oper_svc_privs = 0;
    irc_build(line, sizeof line, NULL, 0, prefix, "MODE", (const char *[]){cl->nick, "-o"}, 2, NULL);
    client_send(cl, line);
    netsync_user_modes(srv, cl);
    snprintf(note, sizeof note, "You are no longer an IRC operator: %s", why);
    notice_self(srv, cl, note);
}

/* The part of becoming an oper that both /OPER and services' SVSOPER share: privileges, +o and the oper-only modes, the
 * oper host, the notices. cl->oper_svc says which of the two it is. */
static void grant_oper(server_t *srv, client_t *cl, const char *op_name) {
    snprintf(cl->oper_name, sizeof cl->oper_name, "%s", op_name);
    cl->oper_privs = OPER_PRIV_ALL; /* a login without `privileges` keeps today's all-powerful behaviour */
    const char *om = srv->cfg.security.oper_modes;
    if (cl->oper_svc) cl->oper_privs = cl->oper_svc_privs; /* granted by services: exactly what it named */
    else
        for (int i = 0; i < srv->cfg.n_operators; i++) {
            const cfg_operator_t *op = &srv->cfg.operators[i];
            if (strcmp(op->name, op_name) != 0) continue;
            if (op->privs) cl->oper_privs = op->privs;
            if (op->modes[0]) om = op->modes;
        }
    cl->oper_privs &= ~srv->oper_deny; /* what the hub we link to takes off our opers */
    /* "+o" plus whichever configured modes weren't already on ("+" in om is a login's explicit "just o") */
    char added[32] = "+o";
    size_t na = 2;
    if (!(cl->umodes & UMODE_O)) cl->umodes |= UMODE_O; else na = 1;
    for (const char *p = om; *p && na + 1 < sizeof added; p++) {
        unsigned bit = client_umode_bit(*p);
        if (!bit || (cl->umodes & bit)) continue;
        cl->umodes |= bit;
        added[na++] = *p;
    }
    added[na] = '\0';

    char prefix[320];
    client_prefix(cl, prefix, sizeof prefix);

    if (srv->cfg.security.oper_host_masking) {
        char network[CFG_STR];
        irc_casefold(network, sizeof network, srv->cfg.server.network);
        for (char *p = network; *p; p++) if (*p == ' ') *p = '-';
        char masked[CFG_STR];
        if (config_format_cloak(srv->cfg.security.oper_host_format, "", network, "", masked, sizeof masked) == 0) {
            snprintf(cl->host, sizeof cl->host, "%s", masked);
            broadcast_chghost(srv, cl, prefix);
            client_prefix(cl, prefix, sizeof prefix);
        }
    }

    if (na > 1) {
        char line[200];
        const char *p2[] = {cl->nick, added};
        irc_build(line, sizeof line, NULL, 0, prefix, "MODE", p2, 2, NULL);
        client_send(cl, line);
    }
    client_reply(cl, N_YOUREOPER, NULL, 0, "You are now an IRC operator");
    netsync_user_modes(srv, cl);

    server_send_oper_motd(srv, cl);
    if (srv->cfg.security.oper_auto_join[0]) cmd_force_join(srv, cl, srv->cfg.security.oper_auto_join);
    log_info("oper", "%s OPER'd as %s", cl->nick, op_name);
    log_audit("OPER %s ok for %s!%s@%s", op_name, cl->nick, cl->user, cl->ip);

    char snote[128];
    snprintf(snote, sizeof snote, "%s is now an IRC operator (%s)", cl->nick, op_name);
    server_notify_opers(srv, snote);
}

static void finish_oper(server_t *srv, client_t *cl, const char *op_name, int pw_ok) {
    if (!pw_ok) {
        cl->oper_fails++;
        log_audit("OPER %s failed for %s!%s@%s: wrong password", op_name, cl->nick, cl->user, cl->ip);
        char snote[300];
        snprintf(snote, sizeof snote, "Failed OPER attempt by %s (%s@%s)", cl->nick, cl->user, cl->realhost[0] ? cl->realhost : cl->host);
        server_notify_opers(srv, snote);
        if (cl->oper_fails >= MAX_OPER_FAILS) {
            snprintf(cl->quit_reason, sizeof cl->quit_reason, "Too many failed OPER attempts");
            client_mark_quit(cl);
            log_warn("oper", "%s disconnected: too many failed OPER attempts", cl->nick);
            return;
        }
        client_reply(cl, N_PASSWDMISMATCH, NULL, 0, "Password incorrect");
        return;
    }

    cl->oper_fails = 0;
    cl->oper_svc = 0;
    grant_oper(srv, cl, op_name);
}

/* SVSOPER from services (cmd_reg.c's svc_command): `privs` is the OPER_PRIV names its [[opers]] entry gives the account the user
 * is logged in to, or "-" when it gives none (any more). Nothing happens when this server does not take grants from services,
 * or for a user who already is an oper through an [[operators]] block here. */
void cmd_svsoper(server_t *srv, client_t *cl, const char *account, const char *privs) {
    if (cl->remote) return;
    if (!privs[0] || !strcmp(privs, "-")) {
        if (cl->oper_svc) cmd_deoper(srv, cl, "services no longer lists your account as an operator");
        return;
    }
    if (!srv->cfg.security.accept_services_opers) return;
    if ((cl->umodes & UMODE_O) && !cl->oper_svc) return;
    unsigned bits = oper_priv_from_csv(privs);
    if (!bits) return;
    if (cl->oper_svc && cl->oper_svc_privs == bits && (cl->umodes & UMODE_O)) return; /* sent again after a services restart or a rehash */
    int fresh = !cl->oper_svc || !(cl->umodes & UMODE_O);
    cl->oper_svc = 1;
    cl->oper_svc_privs = bits;
    if (!fresh) { cl->oper_privs = bits & ~srv->oper_deny; return; } /* only the privileges changed */
    char name[sizeof cl->oper_name];
    snprintf(name, sizeof name, "services:%s", account);
    grant_oper(srv, cl, name);
}

void cmd_oper(server_t *srv, client_t *cl, irc_message_t *msg) {
    const char *name = msg->params[0];
    const char *password = msg->nparams > 1 ? msg->params[1] : NULL; /* NULL: only a certfp-only login goes without */

    if (cl->umodes & UMODE_O) {
        char m[200];
        snprintf(m, sizeof m, "You are already an IRC operator (%s). To log in as another one, first drop it with /MODE %s -o", cl->oper_name, cl->nick);
        notice_self(srv, cl, m);
        return;
    }
    if (cl->auth_pending) {
        client_reply(cl, N_NOOPERHOST, NULL, 0, "Another login is already in progress -- try again shortly");
        return;
    }

    for (int i = 0; i < srv->cfg.n_operators; i++) {
        cfg_operator_t *op = &srv->cfg.operators[i];
        if (strcasecmp(op->name, name) != 0) continue;

        int host_ok = 0;
        for (int j = 0; j < op->n_hosts; j++) {
            if (irc_host_mask_match(cl->user, cl->ip, op->hosts[j])) { host_ok = 1; break; }
        }
        if (!host_ok) break; /* wrong host: same "no O-lines" reply as wrong name, never leaks which */
        if (op->n_certfp > 0) { /* the login is tied to TLS client certificates: no matching one reads as no O-line, too */
            char fp[72] = "";
            int cert_ok = 0;
            if (client_cert_fingerprint(cl, fp, sizeof fp) == 0)
                for (int j = 0; j < op->n_certfp && !cert_ok; j++) cert_ok = strcasecmp(op->certfp[j], fp) == 0;
            if (!cert_ok) { log_audit("OPER %s refused for %s!%s@%s: no matching client certificate", op->name, cl->nick, cl->user, cl->ip); break; }
            if (!op->password[0] && !op->password_hash[0]) { /* the certificate is the credential */
                finish_oper(srv, cl, op->name, 1);
                return;
            }
        }
        if (!password) { client_reply(cl, N_NEEDMOREPARAMS, (const char *[]){"OPER"}, 1, "Not enough parameters"); return; }

        if (op->password_hash[0]) {
            /* scrypt verify is ~30ms -- run it on a worker so hammering
             * /OPER (or a legitimate login) never stalls the event loop.
             * finish_oper (above) applies the result once it's back. */
            job_t j; memset(&j, 0, sizeof j);
            j.type = JOB_SASL;
            j.purpose = AUTH_OPER;
            j.conn_id = cl->conn_id;
            snprintf(j.secret, sizeof j.secret, "%s", password);
            snprintf(j.hash, sizeof j.hash, "%s", op->password_hash);
            snprintf(cl->pending_account, sizeof cl->pending_account, "%s", op->name);
            cl->auth_pending = 1;
            cl->auth_started = time(NULL);
            j.gen = ++cl->auth_gen;
            if (worker_submit(&j) != 0) {
                cl->auth_pending = 0;
                client_reply(cl, N_NOOPERHOST, NULL, 0, "Server is busy -- try again shortly");
            }
            OPENSSL_cleanse(j.secret, sizeof j.secret);
            return;
        }

        finish_oper(srv, cl, op->name, crypto_secure_streq(password, op->password));
        return;
    }
    client_reply(cl, N_NOOPERHOST, NULL, 0, "No O-lines for your host");
    log_audit("OPER %s refused for %s!%s@%s: no O-line for that name or host", name, cl->nick, cl->user, cl->ip);
    char snote[300];
    snprintf(snote, sizeof snote, "Failed OPER attempt by %s (%s@%s)", cl->nick, cl->user, cl->realhost[0] ? cl->realhost : cl->host);
    server_notify_opers(srv, snote);
}

/* Optional extra password gate for /DIE and /RESTART, independent of the
 * /OPER password already required to reach them. No password configured ->
 * gate passes (being an oper is enough, matching classic ircds). Only the
 * plaintext case is checked here -- a configured hash routes through the
 * worker pool instead (see cmd_die/cmd_restart). */
static int check_extra_password(const char *plain, const char *given) {
    return plain[0] ? crypto_secure_streq(plain, given) : 1;
}

void cmd_kill(server_t *srv, client_t *cl, irc_message_t *msg) {
    const char *target_nick = msg->params[0];
    const char *reason = irc_reason(msg, 1);
    client_t *target = server_find_user(srv, target_nick);
    if (!target) { err_no_such_nick(cl, target_nick); return; }
    if (target->remote && !target->is_service) { /* someone else's user: their server disconnects them */
        if (netsync_scope_refuse(srv, cl, "KILL of a user on another server")) return;
        netsync_kill(srv, cl, target, reason);
        log_info("oper", "%s KILLed %s (on %s): %s", cl->nick, target->nick, netsync_server_name_of(srv, target), reason);
        char snote[400];
        snprintf(snote, sizeof snote, "Received KILL message for %s. From %s: %s", target->nick, cl->nick, reason);
        server_notify_opers(srv, snote);
        return;
    }
    if (target->fd < 0 && !target->detached_at) { /* (a detached always-on user is killable) */
        /* A service pseudo-client isn't in net.c's teardown sweep -- marking
         * it quitting would just silently mute it forever. SQUIT its link. */
        const char *p[] = {target->nick};
        client_reply(cl, N_CANTKILLSERVER, p, 1, "You may not kill a service -- SQUIT its link instead");
        return;
    }

    char prefix[320];
    client_prefix(cl, prefix, sizeof prefix);
    char killmsg[400];
    const char *pk[] = {target->nick};
    irc_build(killmsg, sizeof killmsg, NULL, 0, prefix, "KILL", pk, 1, reason);
    client_send(target, killmsg);

    snprintf(target->quit_reason, sizeof target->quit_reason, "Killed (%s (%s))", cl->nick, reason);
    client_mark_quit(target);
    log_info("oper", "%s KILLed %s: %s", cl->nick, target->nick, reason);

    char snote[400];
    snprintf(snote, sizeof snote, "Received KILL message for %s. From %s: %s", target->nick, cl->nick, reason);
    server_notify_opers(srv, snote);
}

void cmd_wallops(server_t *srv, client_t *cl, irc_message_t *msg) {
    const char *text = irc_join_params(msg, 0);
    if (!text[0]) { err_need_more_params(cl, msg->command); return; }
    char prefix[320];
    client_prefix(cl, prefix, sizeof prefix);
    char line[600];
    irc_build(line, sizeof line, NULL, 0, prefix, "WALLOPS", NULL, 0, text);
    client_t *u, *tmp;
    HASH_ITER(hh, srv->users, u, tmp) {
        if (u->umodes & UMODE_W) client_send(u, line);
    }
    netsync_wallops(srv, cl, "WALLOPS", text);
}

/* GLOBOPS: like WALLOPS but only operators receive it. */
void cmd_globops(server_t *srv, client_t *cl, irc_message_t *msg) {
    const char *text = irc_join_params(msg, 0);
    if (!text[0]) { err_need_more_params(cl, msg->command); return; }
    char prefix[320];
    client_prefix(cl, prefix, sizeof prefix);
    char line[600];
    irc_build(line, sizeof line, NULL, 0, prefix, "GLOBOPS", NULL, 0, text);
    client_t *u, *tmp;
    HASH_ITER(hh, srv->users, u, tmp) {
        if (u->umodes & UMODE_O) client_send(u, line);
    }
    netsync_wallops(srv, cl, "GLOBOPS", text);
}

/* GNOTICE: an announcement to every user on the network, as a server notice (WALLOPS only reaches +w, GLOBOPS opers). */
void cmd_gnotice(server_t *srv, client_t *cl, irc_message_t *msg) {
    if (netsync_scope_refuse(srv, cl, "GNOTICE")) return;
    if (!irc_join_params(msg, 0)[0]) { notice_self(srv, cl, "Usage: GNOTICE :<text>"); return; }
    char text[420];
    snprintf(text, sizeof text, "[Announcement] %s", msg->params[0]);
    netsync_global_notice(srv, text);
    char snote[600];
    snprintf(snote, sizeof snote, "%s sent a global notice: %s", cl->nick, msg->params[0]);
    log_info("oper", "%s", snote);
    server_notify_opers(srv, snote);
}

/* LOCOPS: like GLOBOPS but only operators on THIS server (a linked network keeps it local). */
void cmd_locops(server_t *srv, client_t *cl, irc_message_t *msg) {
    const char *text = irc_join_params(msg, 0);
    if (!text[0]) { err_need_more_params(cl, msg->command); return; }
    char prefix[320];
    client_prefix(cl, prefix, sizeof prefix);
    char line[600];
    irc_build(line, sizeof line, NULL, 0, prefix, "LOCOPS", NULL, 0, text);
    client_t *u, *tmp;
    HASH_ITER(hh, srv->users, u, tmp) {
        if ((u->umodes & UMODE_O) && u->fd >= 0) client_send(u, line);
    }
}

/* TESTLINE <nick | user@host | ip>: which active lines (K/G/Z/SHUN/ELINE) would hit that address. */
void cmd_testline(server_t *srv, client_t *cl, irc_message_t *msg) {
    server_kline_prune_expired(srv);
    const char *arg = msg->params[0];
    char ip[64] = "", user[USERLEN] = "", host[HOSTLEN] = "";
    int ident_confirmed = 0;
    client_t *t = server_find_user(srv, arg);
    if (t && t->registered) {
        snprintf(ip, sizeof ip, "%s", t->ip);
        snprintf(user, sizeof user, "%s", t->user);
        snprintf(host, sizeof host, "%s", t->realhost);
        ident_confirmed = t->ident_confirmed;
    } else if (strchr(arg, '@')) {
        const char *at = strrchr(arg, '@');
        snprintf(user, sizeof user, "%.*s", (int)(at - arg), arg);
        snprintf(host, sizeof host, "%s", at + 1);
        snprintf(ip, sizeof ip, "%s", at + 1); /* a bare IP after '@' is matched as an IP too */
    } else {
        snprintf(ip, sizeof ip, "%s", arg);
        snprintf(host, sizeof host, "%s", arg);
    }
    int hits = 0;
    for (kline_entry_t *k = srv->klines; k; k = k->next) {
        if (!server_line_mask_hits(k->mask, k->line_type[0] == 'S' || k->line_type[0] == 'E' ? "K" : k->line_type, ip, user, host, ident_confirmed)
            && !server_eline_hits_ip(k, ip)) continue;
        char m[500];
        snprintf(m, sizeof m, "%s-line %s (by %s): %s", k->line_type, k->mask, k->set_by, k->reason);
        notice_self(srv, cl, m);
        hits++;
    }
    if (!hits) notice_self(srv, cl, "No active line matches that address");
}

/* CLEARCHAN <#channel> KICK|KILL|GLINE [duration] [:reason]: everybody in it, for a channel full of bots. Opers and services stay.
 * GLINE is one line per address, for a day unless a duration is given. */
void cmd_clearchan(server_t *srv, client_t *cl, irc_message_t *msg) {
    channel_t *chan = server_find_channel(srv, msg->params[0]);
    const char *how = msg->params[1];
    int kick = strcasecmp(how, "KICK") == 0, gline = strcasecmp(how, "GLINE") == 0;
    if (!kick && !gline && strcasecmp(how, "KILL") != 0) { notice_self(srv, cl, "Usage: CLEARCHAN <#channel> KICK|KILL|GLINE [duration, with GLINE] [:reason]"); return; }
    if (!chan) { err_no_such_channel(cl, msg->params[0]); return; }
    if (gline && !OPER_CAN(cl, OPER_PRIV_KLINE)) { err_lacks_privilege(cl, OPER_PRIV_KLINE); return; }
    if (netsync_scope_refuse(srv, cl, "CLEARCHAN (it reaches users on every server)")) return;
    int argi = 2;
    char dur[32] = "1d", reason[300];
    if (gline && msg->nparams > 2 && irc_parse_duration(msg->params[2]) >= 0) snprintf(dur, sizeof dur, "%s", msg->params[argi++]);
    snprintf(reason, sizeof reason, "%s", msg->nparams > argi ? irc_join_params(msg, argi) : "Channel cleared");
    char name[CHAN_NAMELEN];
    snprintf(name, sizeof name, "%s", chan->name);

    /* who, by UID: a kill or a line can take several of them (and the channel) away at once */
    int n = 0, done = 0;
    char (*uids)[sizeof cl->uid] = calloc((size_t)HASH_COUNT(chan->members) + 1, sizeof *uids);
    if (!uids) return;
    member_t *m, *tmp;
    HASH_ITER(hh, chan->members, m, tmp)
        if (m->client != cl && !m->client->is_service && !(m->client->umodes & UMODE_O)) snprintf(uids[n++], sizeof *uids, "%s", m->client->uid);
    for (int i = 0; i < n; i++) {
        client_t *u = netsync_find_uid(srv, uids[i]);
        if (!u || u->quitting) continue; /* gone with the line on somebody else's address */
        if (kick) cmd_force_kick(srv, cl, chan, u, reason);
        else {
            irc_message_t one = {0};
            char nick[sizeof u->nick]; /* the kill frees u */
            snprintf(nick, sizeof nick, "%s", u->nick);
            one.params[one.nparams++] = nick;
            if (gline) one.params[one.nparams++] = dur;
            one.params[one.nparams++] = reason;
            char mask[80];
            snprintf(mask, sizeof mask, "*@%s", u->ip);
            if (!gline) cmd_kill(srv, cl, &one);
            else if (!server_kline_find(srv, mask, 'G')) cmd_gline(srv, cl, &one); /* else a clone on another server: its line is on the way there */
        }
        done++;
    }
    free(uids);
    if (kick) server_maybe_drop_channel(srv, chan);
    char t[500];
    snprintf(t, sizeof t, "%s used CLEARCHAN %s on %s (%d user%s): %s", cl->nick, kick ? "KICK" : gline ? "GLINE" : "KILL", name, done, done == 1 ? "" : "s", reason);
    log_info("oper", "%s", t);
    server_notify_opers(srv, t);
    snprintf(t, sizeof t, "%s: %d user%s %s", name, done, done == 1 ? "" : "s", kick ? "kicked" : gline ? "G-lined" : "killed");
    notice_self(srv, cl, t);
}

/* CLONES [min]: the addresses (an IPv6 /64 counts as one, as for the per-IP limits) with at least `min` users, on the whole network. */
typedef struct { char key[64]; int n; char nicks[300]; UT_hash_handle hh; } clone_t;
static int clone_more(clone_t *a, clone_t *b) { return b->n - a->n; }
void cmd_clones(server_t *srv, client_t *cl, irc_message_t *msg) {
    int min = msg->nparams ? atoi(msg->params[0]) : 2, shown = 0, found = 0;
    if (min < 2) { notice_self(srv, cl, "Usage: CLONES [<at least this many users, 2 or more>]"); return; }
    clone_t *all = NULL, *c, *ctmp;
    client_t *u, *tmp;
    HASH_ITER(hh, srv->users, u, tmp) {
        if (!u->registered || u->is_service || !u->ip[0]) continue;
        char key[64];
        server_ip_key(srv, u->ip, key, sizeof key);
        HASH_FIND_STR(all, key, c);
        if (!c) {
            if (!(c = calloc(1, sizeof *c))) break;
            snprintf(c->key, sizeof c->key, "%s", key);
            HASH_ADD_STR(all, key, c);
        }
        c->n++;
        size_t l = strlen(c->nicks);
        if (l + strlen(u->nick) + 6 < sizeof c->nicks) snprintf(c->nicks + l, sizeof c->nicks - l, "%s%s", l ? " " : "", u->nick);
        else if (l < 3 || strcmp(c->nicks + l - 3, "...") != 0) strcat(c->nicks, " ...");
    }
    HASH_SORT(all, clone_more);
    char m[500];
    HASH_ITER(hh, all, c, ctmp) {
        if (c->n >= min && ++found <= 50) {
            snprintf(m, sizeof m, "%4d  %s  %s", c->n, c->key, c->nicks);
            notice_self(srv, cl, m);
            shown++;
        }
        HASH_DEL(all, c);
        free(c);
    }
    snprintf(m, sizeof m, "%d address%s with %d or more users%s", found, found == 1 ? "" : "es", min, found > shown ? " (the first 50 shown: ask for a higher number)" : "");
    notice_self(srv, cl, m);
}

/* Sets `target`'s ident (the user part of nick!user@host), announced with IRCv3 CHGHOST like CHGHOST/SETHOST; `verb` names the command
 * in the confirmation and the oper notice. */
static void set_ident(server_t *srv, client_t *cl, client_t *target, const char *ident, const char *verb) {
    if (!irc_valid_user(ident, USERLEN - 1)) {
        char m[300]; snprintf(m, sizeof m, "Invalid ident: %.*s", irc_cut(ident, 200), ident);
        oper_notice(srv, cl, m);
        return;
    }
    char old_prefix[320];
    client_prefix(target, old_prefix, sizeof old_prefix);
    snprintf(target->user, sizeof target->user, "%s", ident);
    target->ident_confirmed = 1; /* an oper-set ident is authoritative -- no "~" self-provided marker */
    target->shun_gen = 0; /* the cached SHUN verdict was for the old user@host */
    broadcast_chghost(srv, target, old_prefix);
    char m[300]; snprintf(m, sizeof m, "%s's ident is now %s", target->nick, ident);
    oper_notice(srv, cl, m);
    char snote[400];
    snprintf(snote, sizeof snote, "%s used %s on %s -> %s", cl->nick, verb, target->nick, ident);
    log_info("oper", "%s", snote);
    server_notify_opers(srv, snote);
}

/* CHGIDENT <nick> <ident>: change a user's ident. */
void cmd_chgident(server_t *srv, client_t *cl, irc_message_t *msg) {
    client_t *target = server_find_user(srv, msg->params[0]);
    if (!target || !target->registered) { err_no_such_nick(cl, msg->params[0]); return; }
    if (target->remote) { netsync_encap(srv, cl, target, "CHGIDENT", msg->params + 1, msg->nparams - 1); return; }
    set_ident(srv, cl, target, msg->params[1], "CHGIDENT");
}

/* SETIDENT <ident>: an oper's own ident, as in UnrealIRCd and InspIRCd. */
void cmd_setident(server_t *srv, client_t *cl, irc_message_t *msg) { set_ident(srv, cl, cl, msg->params[0], "SETIDENT"); }

/* CHGNAME <nick> :<realname>: change a user's realname (gecos), as in UnrealIRCd and InspIRCd; shown with IRCv3 SETNAME. */
void cmd_chgname(server_t *srv, client_t *cl, irc_message_t *msg) {
    client_t *target = server_find_user(srv, msg->params[0]);
    if (!target || !target->registered) { err_no_such_nick(cl, msg->params[0]); return; }
    const char *name = irc_join_params(msg, 1);
    if (target->remote) { netsync_encap(srv, cl, target, "CHGNAME", msg->params + 1, 1); return; }
    if (!name[0]) { oper_notice(srv, cl, "The realname can't be empty"); return; }
    user_set_realname(srv, target, name);
    char m[500]; snprintf(m, sizeof m, "%s's realname is now %s", target->nick, target->realname);
    oper_notice(srv, cl, m);
    char snote[600];
    snprintf(snote, sizeof snote, "%s used CHGNAME on %s -> %s", cl->nick, target->nick, target->realname);
    log_info("oper", "%s", snote);
    server_notify_opers(srv, snote);
}

/* Changes `target`'s nick with the usual announcements, bypassing +N and reserved nicks.
 * Returns 0, or -1 if `newnick` is invalid or taken (nothing changed). */
int force_nick_change(server_t *srv, client_t *target, const char *newnick) {
    if (!irc_valid_nick(newnick, srv->cfg.security.max_nick_length)) return -1;
    if (strcmp(target->nick, newnick) == 0) return 0; /* nothing to announce */
    client_t *existing = server_find_user(srv, newnick);
    if (existing && existing != target) return -1;
    char cf[NICKLEN];
    irc_casefold(cf, sizeof cf, newnick);
    char prefix[320], line[400];
    client_prefix(target, prefix, sizeof prefix);
    irc_build(line, sizeof line, NULL, 0, prefix, "NICK", NULL, 0, newnick);
    client_send(target, line);
    server_send_common_channels(srv, target, line, 0);
    server_whowas_record(srv, target);
    server_monitor_notify(srv, target, 0);
    server_watch_notify(srv, target, 0);
    HASH_DEL(srv->users, target);
    snprintf(target->nick, sizeof target->nick, "%s", newnick);
    snprintf(target->casefold_nick, sizeof target->casefold_nick, "%s", cf);
    server_add_user(srv, target);
    server_monitor_notify(srv, target, 1);
    server_watch_notify(srv, target, 1);
    netsync_user_nick(srv, target);
    return 0;
}

/* SANICK <nick> <newnick>: force a nick change, bypassing +N and reserved nicks. */
void cmd_sanick(server_t *srv, client_t *cl, irc_message_t *msg) {
    client_t *target = server_find_user(srv, msg->params[0]);
    if (!target || !target->registered || target->is_service) { err_no_such_nick(cl, msg->params[0]); return; }
    if (target->remote) { netsync_encap(srv, cl, target, "SANICK", msg->params + 1, msg->nparams - 1); return; }
    const char *newnick = msg->params[1];
    char old_nick[NICKLEN];
    snprintf(old_nick, sizeof old_nick, "%s", target->nick);
    if (force_nick_change(srv, target, newnick) != 0) {
        const char *p[] = {newnick};
        client_reply(cl, irc_valid_nick(newnick, srv->cfg.security.max_nick_length) ? N_NICKNAMEINUSE : N_ERRONEUSNICKNAME, p, 1,
                     irc_valid_nick(newnick, srv->cfg.security.max_nick_length) ? "Nickname is already in use" : "Erroneous nickname");
        return;
    }
    char snote[400];
    snprintf(snote, sizeof snote, "%s used SANICK on %s -> %s", cl->nick, old_nick, newnick);
    log_info("oper", "%s", snote);
    server_notify_opers(srv, snote);
}

/* A NOTICE to the oper, wherever they are (a remote REHASH or CHGHOST answers over the link). */
void oper_notice(server_t *srv, client_t *cl, const char *text) {
    if (!cl->remote) { notice_self(srv, cl, text); return; }
    char line[600];
    irc_build(line, sizeof line, NULL, 0, srv->cfg.server.name, "NOTICE", (const char *[]){cl->nick}, 1, text);
    netsync_push(srv, cl, line);
}

/* REHASH [<server>|*]: this server, another one (it answers over the link), or every server. */
void cmd_rehash(server_t *srv, client_t *cl, irc_message_t *msg) {
    const char *target = !cl->remote && msg->nparams > 0 && msg->params[0][0] ? msg->params[0] : NULL;
    if (target && strcasecmp(target, srv->cfg.server.name) != 0 && netsync_scope_refuse(srv, cl, "REHASH of another server")) return;
    if (target) {
        int all = strcmp(target, "*") == 0, sent = 0;
        netserver_t *s, *tmp;
        HASH_ITER(hh, srv->servers, s, tmp) {
            if (s == srv->self_srv || !(all || strcasecmp(s->name, target) == 0)) continue;
            netsync_rquery(srv, cl, s, "REHASH", NULL, 0);
            char m[300];
            snprintf(m, sizeof m, "Rehash request sent to %s", s->name);
            notice_self(srv, cl, m);
            sent++;
        }
        if (!all && strcasecmp(target, srv->cfg.server.name) != 0) {
            if (!sent) client_reply(cl, N_NOSUCHSERVER, (const char *[]){target}, 1, "No such server");
            return;
        }
    }
    char err[256], who[NICKLEN + 140];
    snprintf(who, sizeof who, "%s%s%s", cl->nick, cl->remote ? " on " : "", cl->remote ? netsync_server_name_of(srv, cl) : "");
    if (server_rehash(srv, err, sizeof err) == 0) {
        const char *p[] = {srv->cfg.path};
        client_reply(cl, N_REHASHING, p, 1, "Rehashing");
        log_info("oper", "%s rehashed config from %s", who, srv->cfg.path);
        /* What was re-read and what changed, one NOTICE per line (as Unreal/InspIRCd report their rehash). */
        char m[400];
        for (char *line = srv->rehash_report, *nl; *line; line = nl + 1) {
            if (!(nl = strchr(line, '\n'))) break;
            snprintf(m, sizeof m, "*** Rehash%s%s: %.*s", cl->remote ? " " : "", cl->remote ? srv->cfg.server.name : "", (int)(nl - line), line);
            oper_notice(srv, cl, m);
        }
        server_rehash_announce(srv, who, 1, NULL);
    } else {
        char m[400];
        snprintf(m, sizeof m, "Rehash%s%s failed: %s", cl->remote ? " of " : "", cl->remote ? srv->cfg.server.name : "", err);
        oper_notice(srv, cl, m);
        log_warn("oper", "%s: rehash failed: %s", who, err);
        server_rehash_announce(srv, who, 0, err);
    }
}

/* Applies the DIE/RESTART action once the extra password (if any) is known
 * good or bad -- shared by the plaintext-password path (checked inline,
 * cheap) and cmd_finish_privileged_auth's AUTH_DIE/AUTH_RESTART cases
 * (checked on a worker). */
static void finish_die_or_restart(server_t *srv, client_t *cl, int is_restart, int pw_ok) {
    if (!pw_ok) {
        client_reply(cl, N_PASSWDMISMATCH, NULL, 0, "Password incorrect");
        return;
    }
    char snote[128];
    if (is_restart) {
        log_warn("oper", "%s issued RESTART -- server restarting", cl->nick);
        snprintf(snote, sizeof snote, "Server restarting (RESTART by %s)", cl->nick);
        srv->restart_requested = 1;
    } else {
        log_warn("oper", "%s issued DIE -- server shutting down", cl->nick);
        snprintf(snote, sizeof snote, "Server terminating (DIE by %s)", cl->nick);
    }
    server_notify_opers(srv, snote);
    srv->shutdown_requested = 1;
}

/* Submits `given` for a worker scrypt verify against `hash` -- shared by
 * cmd_die/cmd_restart when a hashed extra password is configured. */
static int submit_privileged_check(client_t *cl, const char *given, const char *hash, auth_purpose_t purpose) {
    job_t j; memset(&j, 0, sizeof j);
    j.type = JOB_SASL;
    j.purpose = purpose;
    j.conn_id = cl->conn_id;
    snprintf(j.secret, sizeof j.secret, "%s", given);
    snprintf(j.hash, sizeof j.hash, "%s", hash);
    cl->auth_pending = 1;
    cl->auth_started = time(NULL);
    j.gen = ++cl->auth_gen;
    int rc = worker_submit(&j);
    if (rc != 0) cl->auth_pending = 0;
    OPENSSL_cleanse(j.secret, sizeof j.secret);
    return rc;
}

void cmd_die(server_t *srv, client_t *cl, irc_message_t *msg) {
    const char *given = msg->nparams > 0 ? msg->params[0] : "";
    if (srv->cfg.security.die_password_hash[0]) {
        if (cl->auth_pending) {
            client_reply(cl, N_PASSWDMISMATCH, NULL, 0, "Another login is already in progress -- try again shortly");
            return;
        }
        if (submit_privileged_check(cl, given, srv->cfg.security.die_password_hash, AUTH_DIE) != 0)
            client_reply(cl, N_PASSWDMISMATCH, NULL, 0, "Server is busy -- try again shortly");
        return;
    }
    finish_die_or_restart(srv, cl, 0, check_extra_password(srv->cfg.security.die_password, given));
}

void cmd_restart(server_t *srv, client_t *cl, irc_message_t *msg) {
    const char *given = msg->nparams > 0 ? msg->params[0] : "";
    if (srv->cfg.security.restart_password_hash[0]) {
        if (cl->auth_pending) {
            client_reply(cl, N_PASSWDMISMATCH, NULL, 0, "Another login is already in progress -- try again shortly");
            return;
        }
        if (submit_privileged_check(cl, given, srv->cfg.security.restart_password_hash, AUTH_RESTART) != 0)
            client_reply(cl, N_PASSWDMISMATCH, NULL, 0, "Server is busy -- try again shortly");
        return;
    }
    finish_die_or_restart(srv, cl, 1, check_extra_password(srv->cfg.security.restart_password, given));
}

static void finish_vhost(server_t *srv, client_t *cl, int success); /* the host-masking section below */

/* net.c: apply a finished JOB_SASL for AUTH_OPER/AUTH_DIE/AUTH_RESTART/AUTH_VHOST --
 * see cmd.h's doc comment. AUTH_SASL/AUTH_REGISTER never reach here (net.c
 * routes those to cmd_finish_auth in cmd_reg.c instead). */
void cmd_finish_privileged_auth(server_t *srv, client_t *cl, int purpose, int success) {
    cl->auth_pending = 0;
    switch ((auth_purpose_t)purpose) {
        case AUTH_OPER:    finish_oper(srv, cl, cl->pending_account, success); break;
        case AUTH_DIE:     finish_die_or_restart(srv, cl, 0, success); break;
        case AUTH_RESTART: finish_die_or_restart(srv, cl, 1, success); break;
        case AUTH_VHOST:   finish_vhost(srv, cl, success); break;
        default: break;
    }
}

/* --- host masking: VHOST / CHGHOST / SETHOST -------------------------------- */

/* Opers, a matching allowed_hosts mask, or a logged-in account the block names: the vhosts /VHOST lists for this user. */
static int vhost_listed_for(client_t *cl, cfg_vhost_t *v) {
    if (cl->umodes & UMODE_O) return 1;
    for (int i = 0; i < v->n_allowed_hosts; i++)
        if (irc_host_mask_match(cl->user, cl->ip, v->allowed_hosts[i])) return 1;
    for (int i = 0; cl->account[0] && i < v->n_accounts; i++)
        if (strcasecmp(cl->account, v->accounts[i]) == 0) return 1;
    return 0;
}

/* ... and may use: that, or a vhost with a password and nobody named (anyone who knows it -- not listed to those who don't). */
static int may_use_vhost(client_t *cl, cfg_vhost_t *v) {
    return vhost_listed_for(cl, v) || ((v->password[0] || v->password_hash[0]) && !v->n_allowed_hosts && !v->n_accounts);
}

/* The user wears `v`: shown like a SETHOST, on every server. */
static void vhost_activate(server_t *srv, client_t *cl, const cfg_vhost_t *v) {
    char old_prefix[320];
    client_prefix(cl, old_prefix, sizeof old_prefix);
    snprintf(cl->host, sizeof cl->host, "%s", v->host);
    broadcast_chghost(srv, cl, old_prefix);
    char m[300]; snprintf(m, sizeof m, "vhost set to %s", v->host);
    notice_self(srv, cl, m);
    log_info("oper", "%s activated vhost %s", cl->nick, v->host);
    char snote[300]; snprintf(snote, sizeof snote, "%s activated vhost %s", cl->nick, v->host);
    server_notify_opers(srv, snote);
}

/* A worker finished the scrypt check of a hashed vhost password (cmd_finish_privileged_auth). pending_account holds "<index> <host>"
 * (the host cut short): a rehash in between may have moved or dropped the block, so it is found again before anything is applied. */
static void finish_vhost(server_t *srv, client_t *cl, int success) {
    int idx = atoi(cl->pending_account);
    const char *want = strchr(cl->pending_account, ' ');
    cfg_vhost_t *v = idx >= 0 && idx < srv->cfg.n_vhosts && want ? &srv->cfg.vhosts[idx] : NULL;
    if (!v || !v->password_hash[0] || strncasecmp(v->host, want + 1, strlen(want + 1)) != 0 || !may_use_vhost(cl, v)) {
        notice_self(srv, cl, "That vhost changed meanwhile -- try again");
        return;
    }
    if (!success) { auth_fail_record(cl->ip); notice_self(srv, cl, "Wrong password for that vhost"); return; }
    vhost_activate(srv, cl, v);
}

/* A host change for the local channel-mates of `cl` without the chghost cap, as UnrealIRCd shows it: the old address quits
 * ("Changing host"), once, then the new one joins each shared channel and the server gives back its rank, and its away. Otherwise
 * those clients never learn the change. Members kept from seeing `cl` (+D, +u) are left out, as for a real join. */
void chghost_fallback(server_t *srv, client_t *cl, const char *old_prefix) {
    char quit[400], prefix[320], away[600] = "";
    irc_build(quit, sizeof quit, NULL, 0, old_prefix, "QUIT", NULL, 0, "Changing host");
    client_prefix(cl, prefix, sizeof prefix);
    if (cl->away[0]) irc_build(away, sizeof away, NULL, 0, prefix, "AWAY", NULL, 0, cl->away);
    uint64_t gen = ++srv->fanout_gen;
    cl->fanout_mark = gen;
    for (chan_node_t *n = cl->channels; n; n = n->next) {
        channel_t *chan = n->chan;
        member_t *subject = channel_find_member(chan, cl), *m, *tmp;
        if (!subject) continue;
        char plain[400], ext[600], mode[600] = "";
        irc_build(plain, sizeof plain, NULL, 0, prefix, "JOIN", (const char *[]){chan->name}, 1, NULL);
        irc_build(ext, sizeof ext, NULL, 0, prefix, "JOIN", (const char *[]){chan->name, cl->account[0] ? cl->account : "*"}, 2, cl->realname);
        static const struct { int rank; char letter; } R[] = {{RANK_OWNER, 'q'}, {RANK_ADMIN, 'a'}, {RANK_OP, 'o'}, {RANK_HALFOP, 'h'}, {RANK_VOICE, 'v'}};
        char letters[8] = "+";
        const char *mp[8] = {chan->name, letters};
        int np = 2;
        for (size_t i = 0; i < sizeof R / sizeof R[0]; i++)
            if (subject->rank & R[i].rank) letters[np - 1] = R[i].letter, letters[np] = 0, mp[np++] = cl->nick;
        if (np > 2) irc_build(mode, sizeof mode, NULL, 0, srv->cfg.server.name, "MODE", mp, np, NULL);
        HASH_ITER(hh, chan->members, m, tmp) {
            client_t *c = m->client;
            /* fd < 0: a service bot, for which that QUIT means the user left (ChanServ would forget its IDENTIFY) */
            if (c == cl || c->remote || c->fd < 0 || (c->caps & CAP_CHGHOST) || !channel_member_visible(chan, subject, m)) continue;
            int first = c->fanout_mark != gen;
            if (first) c->fanout_mark = gen, client_send(c, quit);
            client_send(c, (c->caps & CAP_EXTENDED_JOIN) ? ext : plain);
            if (mode[0]) client_send(c, mode);
            if (first && away[0] && (c->caps & CAP_AWAY_NOTIFY)) client_send(c, away);
            if (first) metadata_send(c, cl);
        }
    }
}

/* IRCv3 chghost: delivered to `cl` itself and channel-mates that negotiated the cap; the others get chghost_fallback. */
void broadcast_chghost(server_t *srv, client_t *cl, const char *old_prefix) {
    char line[400];
    const char *p[] = {client_ident(cl), cl->host};
    irc_build(line, sizeof line, NULL, 0, old_prefix, "CHGHOST", p, 2, NULL);
    if (cl->caps & CAP_CHGHOST) client_send(cl, line);
    server_send_common_channels(srv, cl, line, CAP_CHGHOST);
    chghost_fallback(srv, cl, old_prefix);
    server_monitor_extend(srv, cl, line, CAP_CHGHOST);
    netsync_user_chghost(srv, cl);
}

/* SVSHOST from services (cmd_reg.c's svc_command): the host the user's account chose, or "-" for the usual one. Like SETHOST, shown
 * network-wide through the CHGHOST propagation; services repeat it at every login and after a restart, so a host that is already
 * right is left alone. */
void cmd_svshost(server_t *srv, client_t *cl, const char *host) {
    char old_prefix[320], old_host[sizeof cl->host];
    client_prefix(cl, old_prefix, sizeof old_prefix);
    snprintf(old_host, sizeof old_host, "%s", cl->host);
    if (strcmp(host, "-") == 0) net_reset_host(srv, cl);
    else if (irc_valid_vhost(host)) snprintf(cl->host, sizeof cl->host, "%s", host);
    else return;
    if (strcmp(old_host, cl->host) != 0) broadcast_chghost(srv, cl, old_prefix);
}

/* VHOST ADD|DEL <account> <host> / VHOST LIST <account>: an oper's edit of the vhosts an account may choose from. Services keep them
 * (one list for the whole network), so this only checks the privilege and the oper scope here and hands the request over -- from a
 * hub or a leaf alike. 1 = it was one of those forms (and is dealt with); a non-oper's "VHOST add" is just a vhost name. */
static int vhost_edit(server_t *srv, client_t *cl, irc_message_t *msg) {
    const char *sub = msg->params[0];
    int list = strcasecmp(sub, "LIST") == 0;
    if ((!list && strcasecmp(sub, "ADD") && strcasecmp(sub, "DEL")) || !(cl->umodes & UMODE_O)) return 0;
    if (!OPER_CAN(cl, OPER_PRIV_HOST)) { err_lacks_privilege(cl, OPER_PRIV_HOST); return 1; }
    if (msg->nparams < (list ? 2 : 3)) { notice_self(srv, cl, "Syntax: VHOST ADD|DEL <account> <host>, VHOST LIST <account>"); return 1; }
    if (netsync_scope_refuse(srv, cl, "VHOST")) return 1; /* the list is the whole network's, even to read */
    if (!services_agent(srv)) { notice_self(srv, cl, "Account services are unavailable right now"); return 1; }
    cmd_svc_vhost(srv, cl, sub, msg->params[1], list ? NULL : msg->params[2]);
    if (!list) {
        log_info("oper", "%s used VHOST %s %s %s", cl->nick, sub, msg->params[1], msg->params[2]);
        char snote[400]; snprintf(snote, sizeof snote, "%s used VHOST %s %s %s", cl->nick, sub, msg->params[1], msg->params[2]);
        server_notify_opers(srv, snote);
    }
    return 1;
}

/* Account vhosts (an oper granted them, services keep them) are NickServ's: a logged-in user's VHOST that isn't one of this server's own
 * [[vhosts]] goes there, as /msg NickServ VHOST ... */
static int vhost_to_nickserv(server_t *srv, client_t *cl, const char *args) {
    if (!cl->account[0] || !services_agent(srv)) return 0;
    char text[300];
    snprintf(text, sizeof text, "VHOST%s%s", args[0] ? " " : "", args);
    cmd_to_nickserv(srv, cl, text);
    return 1;
}

void cmd_vhost(server_t *srv, client_t *cl, irc_message_t *msg) {
    if (msg->nparams == 1 && strcasecmp(msg->params[0], "LIST") == 0) msg->nparams = 0; /* VHOST LIST alone = your own choices */
    if (msg->nparams >= 1 && vhost_edit(srv, cl, msg)) return;
    if (msg->nparams < 1) {
        char list[600] = "";
        for (int i = 0; i < srv->cfg.n_vhosts; i++) {
            if (!vhost_listed_for(cl, &srv->cfg.vhosts[i])) continue;
            if (list[0]) strncat(list, ", ", sizeof list - strlen(list) - 1);
            strncat(list, srv->cfg.vhosts[i].host, sizeof list - strlen(list) - 1);
            if ((srv->cfg.vhosts[i].password[0] || srv->cfg.vhosts[i].password_hash[0]) && !(cl->umodes & UMODE_O)) strncat(list, " (password)", sizeof list - strlen(list) - 1);
        }
        if (list[0]) notice_self(srv, cl, list);
        if (!vhost_to_nickserv(srv, cl, "") && !list[0]) notice_self(srv, cl, "No vhosts are available to you");
        return;
    }
    const char *requested = msg->params[0];
    if (strcasecmp(requested, "off") == 0 || strcasecmp(requested, "none") == 0) {
        char old_prefix[320];
        client_prefix(cl, old_prefix, sizeof old_prefix);
        net_reset_host(srv, cl);
        broadcast_chghost(srv, cl, old_prefix);
        char m[300]; snprintf(m, sizeof m, "vhost cleared; host is now %s", cl->host);
        notice_self(srv, cl, m);
        char snote[300]; snprintf(snote, sizeof snote, "%s cleared their vhost", cl->nick);
        server_notify_opers(srv, snote);
        vhost_to_nickserv(srv, cl, "OFF"); /* and an account vhost stops being applied at login */
        return;
    }
    cfg_vhost_t *match = NULL;
    for (int i = 0; i < srv->cfg.n_vhosts; i++)
        if (strcasecmp(srv->cfg.vhosts[i].host, requested) == 0) { match = &srv->cfg.vhosts[i]; break; }
    if (!match) {
        if (vhost_to_nickserv(srv, cl, requested)) return;
        char m[300]; snprintf(m, sizeof m, "No such vhost: %.*s", irc_cut(requested, 200), requested); notice_self(srv, cl, m);
        return;
    }
    if (!may_use_vhost(cl, match)) { notice_self(srv, cl, "You are not permitted to use that vhost"); return; }
    if ((match->password[0] || match->password_hash[0]) && !(cl->umodes & UMODE_O)) { /* opers need none; everyone else shares the failed-login budget of their address */
        if (msg->nparams < 2) { notice_self(srv, cl, "That vhost needs its password: VHOST <host> <password>"); return; }
        if (auth_fail_throttled(cl->ip)) { notice_self(srv, cl, "Too many failed attempts -- wait a minute"); return; }
        if (match->password_hash[0]) { /* scrypt takes ~30 ms: on a worker, like /OPER, so guessing never stalls the server */
            if (cl->auth_pending) { notice_self(srv, cl, "Another password check is in progress -- try again shortly"); return; }
            snprintf(cl->pending_account, sizeof cl->pending_account, "%d %.50s", (int)(match - srv->cfg.vhosts), match->host);
            if (submit_privileged_check(cl, msg->params[1], match->password_hash, AUTH_VHOST) != 0)
                notice_self(srv, cl, "Server is busy -- try again shortly");
            return; /* finish_vhost applies it */
        }
        if (!crypto_secure_streq(msg->params[1], match->password)) {
            auth_fail_record(cl->ip);
            notice_self(srv, cl, "Wrong password for that vhost");
            return;
        }
    }
    vhost_activate(srv, cl, match);
}

void cmd_chghost(server_t *srv, client_t *cl, irc_message_t *msg) {
    client_t *target = server_find_user(srv, msg->params[0]);
    if (!target || !target->registered) { err_no_such_nick(cl, msg->params[0]); return; }
    if (target->remote) { netsync_encap(srv, cl, target, "CHGHOST", msg->params + 1, msg->nparams - 1); return; }
    const char *new_host = msg->params[1];
    if (!irc_valid_vhost(new_host)) {
        char m[300]; snprintf(m, sizeof m, "Invalid hostname: %.*s", irc_cut(new_host, 200), new_host);
        oper_notice(srv, cl, m);
        return;
    }
    char old_prefix[320];
    client_prefix(target, old_prefix, sizeof old_prefix);
    snprintf(target->host, sizeof target->host, "%s", new_host);
    broadcast_chghost(srv, target, old_prefix);
    char m[300]; snprintf(m, sizeof m, "%s's host is now %s", target->nick, new_host);
    oper_notice(srv, cl, m);
    log_info("oper", "%s used CHGHOST on %s -> %s", cl->nick, target->nick, new_host);
    char snote[400]; snprintf(snote, sizeof snote, "%s used CHGHOST on %s -> %s", cl->nick, target->nick, new_host);
    server_notify_opers(srv, snote);
}

void cmd_sethost(server_t *srv, client_t *cl, irc_message_t *msg) {
    const char *requested = msg->params[0];
    char old_prefix[320];
    client_prefix(cl, old_prefix, sizeof old_prefix);
    if (strcasecmp(requested, "off") == 0 || strcasecmp(requested, "none") == 0) {
        net_reset_host(srv, cl);
        broadcast_chghost(srv, cl, old_prefix);
        char m[300]; snprintf(m, sizeof m, "host cleared; host is now %s", cl->host);
        notice_self(srv, cl, m);
        char snote[300]; snprintf(snote, sizeof snote, "%s cleared their SETHOST", cl->nick);
        server_notify_opers(srv, snote);
        return;
    }
    if (!irc_valid_vhost(requested)) {
        char m[300]; snprintf(m, sizeof m, "Invalid hostname: %.*s", irc_cut(requested, 200), requested);
        notice_self(srv, cl, m);
        return;
    }
    snprintf(cl->host, sizeof cl->host, "%s", requested);
    broadcast_chghost(srv, cl, old_prefix);
    char m[300]; snprintf(m, sizeof m, "host is now %s", requested);
    notice_self(srv, cl, m);
    log_info("oper", "%s set own host via SETHOST -> %s", cl->nick, requested);
    char snote[400]; snprintf(snote, sizeof snote, "%s set own host via SETHOST -> %s", cl->nick, requested);
    server_notify_opers(srv, snote);
}

/* --- K/G-lines --------------------------------------------------------------- */

/* "YYYY-MM-DD HH:MM:SS UTC", easier to read at a glance than a raw
 * epoch/duration when an oper is scanning a K/G-line list or add notice. */
static void format_expiry(time_t t, char *out, size_t outsz) {
    struct tm tmv;
    gmtime_r(&t, &tmv);
    strftime(out, outsz, "%Y-%m-%d %H:%M:%S UTC", &tmv);
}

static void line_common(server_t *srv, client_t *cl, irc_message_t *msg, const char *line_type) {
    server_kline_prune_expired(srv);
    if (msg->nparams < 1) {
        int any = 0, own = line_type[0] == 'S' || line_type[0] == 'E'; /* SHUN and ELINE list their own; KLINE, GLINE and ZLINE all there are */
        for (kline_entry_t *k = srv->klines; k; k = k->next) {
            if (own && k->line_type[0] != line_type[0]) continue;
            any = 1;
            char m[500];
            if (k->expires_at) {
                char exp[32];
                format_expiry(k->expires_at, exp, sizeof exp);
                snprintf(m, sizeof m, "%s-line %s%s (by %s, expires %s): %s",
                         k->line_type, k->mask, k->global ? " [global]" : "", k->set_by, exp, k->reason);
            } else snprintf(m, sizeof m, "%s-line %s%s (by %s, permanent): %s", k->line_type, k->mask, k->global ? " [global]" : "", k->set_by, k->reason);
            notice_self(srv, cl, m);
        }
        if (!any) notice_self(srv, cl, !own ? "No active lines" : line_type[0] == 'S' ? "No active SHUNs" : "No active ELINEs");
        return;
    }
    if ((line_type[0] == 'G' || line_type[0] == 'S') && netsync_scope_refuse(srv, cl, line_type[0] == 'G' ? "GLINE (a network-wide ban; use KLINE for this server)" : "SHUN (a network-wide shun)")) return;
    /* ZLINE GLOBAL / ELINE GLOBAL <mask> ...: held by every server (GZLINE/GELINE), lifted everywhere by UNZLINE/UNELINE */
    irc_message_t shifted;
    int global = 0;
    if ((line_type[0] == 'Z' || line_type[0] == 'E') && !strcasecmp(msg->params[0], "GLOBAL")) {
        if (msg->nparams < 2) { notice_self(srv, cl, line_type[0] == 'Z' ? "Usage: ZLINE GLOBAL <ip|cidr> [duration] [:reason]" : "Usage: ELINE GLOBAL <mask> [duration] [:reason]"); return; }
        if (netsync_scope_refuse(srv, cl, line_type[0] == 'Z' ? "ZLINE GLOBAL (a network-wide Z-line; leave out GLOBAL for this server)" : "ELINE GLOBAL (a network-wide exemption; leave out GLOBAL for this server)")) return;
        shifted = *msg;
        for (int i = 1; i < msg->nparams; i++) shifted.params[i - 1] = msg->params[i];
        shifted.nparams--;
        msg = &shifted;
        global = 1;
    }
    char maskbuf[256];
    snprintf(maskbuf, sizeof maskbuf, "%s", msg->params[0]);
    if (!strpbrk(maskbuf, "@.:*?/!")) { /* a nick, as UnrealIRCd and InspIRCd take it: that user's address (stored as it is it would match nobody) */
        client_t *t = server_find_user(srv, maskbuf);
        if (!t || !t->registered || t->is_service) { err_no_such_nick(cl, maskbuf); return; }
        snprintf(maskbuf, sizeof maskbuf, "*@%s", t->ip);
    }
    char *bang = strchr(maskbuf, '!');
    if (bang && line_type[0] != 'Z') { /* written as a channel ban is, "*!*@host": these go by user@host, and with a nick in it one would match nobody */
        if (strspn(maskbuf, "*") != (size_t)(bang - maskbuf)) {
            char m[200];
            snprintf(m, sizeof m, "%s %s-line goes by user@host: leave out the nick and the \"!\", or give only the nick of someone who is online", strchr("ES", line_type[0]) ? "An" : "A", line_type);
            notice_self(srv, cl, m);
            return;
        }
        memmove(maskbuf, bang + 1, strlen(bang + 1) + 1);
    }
    if (maskbuf[0] == '@' && strlen(maskbuf) < sizeof maskbuf - 1) { /* "@host": nobody's ident is empty */
        memmove(maskbuf + 1, maskbuf, strlen(maskbuf) + 1);
        maskbuf[0] = '*';
    }
    /* A Z-line is enforced at accept(), before any user/host exists, so it
     * can only ever be an IP glob -- reduce a user@host spelling to its host
     * part rather than storing a mask that could never match. K and G keep
     * the full mask (server_line_mask_hits matches it against user@host). */
    if (line_type[0] == 'Z') {
        char *zat = strrchr(maskbuf, '@');
        if (zat) memmove(maskbuf, zat + 1, strlen(zat + 1) + 1);
        /* a hostname or cloak could never match at accept(): say so instead of storing a dead line */
        if (maskbuf[strspn(maskbuf, "0123456789abcdefABCDEF.:*?/")]) {
            notice_self(srv, cl, "A Z-line takes an IP, IP glob or CIDR (it applies before any host is known): use a G-line or K-line for a hostname or cloak");
            return;
        }
    }
    /* Refuse a mask whose host component is a bare "*": that bans every
     * address on the network. Checked on the host part specifically, since
     * "*@*" and "*!*@*" are just longer spellings of the same thing. */
    char *hostpart = strrchr(maskbuf, '@');
    hostpart = hostpart ? hostpart + 1 : maskbuf;
    const char *slash = strchr(hostpart, '/');
    if (slash && !isdigit((unsigned char)slash[1])) slash = NULL; /* "users/alice" is a host, not a CIDR */
    if (!hostpart[0] || strcmp(hostpart, "*") == 0 || (slash && strtol(slash + 1, NULL, 10) == 0)) {
        notice_self(srv, cl, "Refusing to add a line matching every address (mask '*' or a /0)");
        return;
    }
    /* A literal IP (or a CIDR's network part) is stored the way client addresses are written -- canonical, and "0::1"
     * rather than "::1" -- so 2001:DB8:0::1 still matches the client shown as 2001:db8::1. */
    {
        char net[64], norm[64];
        size_t nl = slash ? (size_t)(slash - hostpart) : strlen(hostpart);
        if (nl < sizeof net) {
            snprintf(net, sizeof net, "%.*s", (int)nl, hostpart);
            int is_ip = irc_ip_normalize(net, norm, sizeof norm) == 0;
            if (is_ip && strcmp(net, norm) != 0) {
                char rest[64];
                snprintf(rest, sizeof rest, "%s", slash ? slash : "");
                snprintf(hostpart, sizeof maskbuf - (size_t)(hostpart - maskbuf), "%s%s", norm, rest);
            }
            if (is_ip && slash && !irc_ip_mask_match(hostpart, norm)) { /* 1.2.3.4/99: not even that address is in it */
                notice_self(srv, cl, "That is no address range: the number after the \"/\" goes up to 32, or 128 for IPv6");
                return;
            }
        }
    }
    long duration = 0;
    int argi = 1;
    if (argi < msg->nparams) {
        long d = irc_parse_duration(msg->params[argi]);
        if (d >= 0) { duration = d; argi++; }
    }
    const char *reason = irc_reason(msg, argi);
    server_kline_add(srv, maskbuf, reason, cl->nick, line_type, duration);
    long expires = duration > 0 ? (long)time(NULL) + duration : 0;
    if (line_type[0] == 'G') netsync_gline(srv, maskbuf, cl->nick, expires, reason); /* G and SHUN are network-wide */
    if (line_type[0] == 'S') netsync_shun(srv, maskbuf, cl->nick, expires, reason);
    kline_entry_t *k = server_kline_find(srv, maskbuf, line_type[0]);
    if (global) {
        if (k) { k->global = 1; srv->klines_dirty = 1; }
        netsync_global_line(srv, line_type[0], 0, maskbuf, cl->nick, expires, reason);
    }

    /* What the line now says: a mask that already had one keeps its reason and the later expiry (server_kline_add) */
    char m[400], exp[32] = "permanent";
    time_t until = k ? k->expires_at : (time_t)expires;
    if (until) { size_t l = (size_t)snprintf(exp, sizeof exp, "expires "); format_expiry(until, exp + l, sizeof exp - l); }
    snprintf(m, sizeof m, "%s-line added%s: %s (%s) [%s]", line_type, global ? " on every server" : "", maskbuf, k ? k->reason : reason, exp);
    notice_self(srv, cl, m);
    int is_ban = line_type[0] != 'S' && line_type[0] != 'E'; /* SHUN/ELINE disconnect nobody */
    if (is_ban && server_client_line_hits(maskbuf, line_type, cl))
        notice_self(srv, cl, "Warning: this mask matches your own address -- you won't be able to reconnect from it while it's active");

    /* enforce: disconnect anyone already connected who matches, except the
     * oper setting the line (even if their own address matches). */
    char reasonbuf[300];
    snprintf(reasonbuf, sizeof reasonbuf, "%s-Lined: %s", line_type, reason);
    int matched = is_ban ? server_kline_enforce(srv, maskbuf, line_type, reasonbuf, cl) : 0;
    if (matched) log_info("oper", "%s %sLINE disconnected %d client(s) matching %s", cl->nick, line_type, matched, maskbuf);
}

void cmd_kline(server_t *srv, client_t *cl, irc_message_t *msg) { line_common(srv, cl, msg, "K"); }
void cmd_gline(server_t *srv, client_t *cl, irc_message_t *msg) { line_common(srv, cl, msg, "G"); }
void cmd_zline(server_t *srv, client_t *cl, irc_message_t *msg) { line_common(srv, cl, msg, "Z"); }
/* SHUN: keep the connection but silently drop the user's messaging commands. ELINE: exempt a mask from K/G-lines; on a
 * whole address (IP, glob or CIDR) it also exempts it from Z-lines, the connect-flood throttle, the caps, the DNSBL and the scanner. */
void cmd_shun(server_t *srv, client_t *cl, irc_message_t *msg) { line_common(srv, cl, msg, "S"); }
void cmd_eline(server_t *srv, client_t *cl, irc_message_t *msg) { line_common(srv, cl, msg, "E"); }

/* The host of a mask that names no user: "*!*@x", "*@x" and "@x" all say x. */
static const char *bare_host(const char *mask) {
    const char *at = strrchr(mask, '@');
    return at && mask[strspn(mask, "*!")] == '@' ? at + 1 : mask;
}

/* The stored mask that `typed` means: that very one, else the same line written another way (a K-line set on *!*@x is stored as *@x). */
static const char *stored_mask(server_t *srv, const char *typed, char type) {
    static char out[256];
    snprintf(out, sizeof out, "%s", typed);
    for (int loose = 0; loose < 2; loose++) {
        for (kline_entry_t *k = srv->klines; k; k = k->next) {
            char t = k->line_type[0];
            if (type ? t != type : (t == 'S' || t == 'E')) continue;
            if (strcasecmp(loose ? bare_host(k->mask) : k->mask, loose ? bare_host(typed) : typed) != 0) continue;
            snprintf(out, sizeof out, "%s", k->mask);
            return out;
        }
    }
    return out;
}

static void unline_common(server_t *srv, client_t *cl, const char *mask) {
    if (server_kline_remove_typed(srv, mask, 0, cl->nick)) {
        char m[300]; snprintf(m, sizeof m, "Removed line: %s", mask);
        notice_self(srv, cl, m);
    } else {
        char m[300]; snprintf(m, sizeof m, "No such line: %s", mask);
        notice_self(srv, cl, m);
    }
}
static void unline_typed(server_t *srv, client_t *cl, const char *mask, char type) {
    char m[300];
    snprintf(m, sizeof m, server_kline_remove_typed(srv, mask, type, cl->nick) ? "Removed line: %s" : "No such line: %s", mask);
    notice_self(srv, cl, m);
}
void cmd_unshun(server_t *srv, client_t *cl, irc_message_t *msg) { if (netsync_scope_refuse(srv, cl, "UNSHUN")) return; const char *m = stored_mask(srv, msg->params[0], 'S'); unline_typed(srv, cl, m, 'S'); netsync_unshun(srv, m); }
/* UNZLINE/UNELINE: a line set with GLOBAL is lifted on every server, which needs the same reach as setting it. */
static int unline_global(server_t *srv, client_t *cl, const char *mask, char type) {
    kline_entry_t *k = server_kline_find(srv, mask, type);
    if (!k || !k->global) return 0;
    if (netsync_scope_refuse(srv, cl, type == 'Z' ? "UNZLINE of a global Z-line" : "UNELINE of a global ELINE")) return 1;
    char m[300];
    snprintf(m, sizeof m, "%s", k->mask); /* k is freed below */
    unline_typed(srv, cl, m, type);
    netsync_global_line(srv, type, 1, m, NULL, 0, NULL);
    return 1;
}
void cmd_uneline(server_t *srv, client_t *cl, irc_message_t *msg) { const char *m = stored_mask(srv, msg->params[0], 'E'); if (!unline_global(srv, cl, m, 'E')) unline_typed(srv, cl, m, 'E'); }
void cmd_unkline(server_t *srv, client_t *cl, irc_message_t *msg) { unline_common(srv, cl, stored_mask(srv, msg->params[0], 0)); }
void cmd_ungline(server_t *srv, client_t *cl, irc_message_t *msg) { if (netsync_scope_refuse(srv, cl, "UNGLINE")) return; const char *m = stored_mask(srv, msg->params[0], 'G'); unline_typed(srv, cl, m, 'G'); netsync_ungline(srv, m); }
void cmd_unzline(server_t *srv, client_t *cl, irc_message_t *msg) { if (!unline_global(srv, cl, stored_mask(srv, msg->params[0], 'Z'), 'Z')) unline_common(srv, cl, stored_mask(srv, msg->params[0], 0)); }

/* DEFCON [level [duration]]: see server_defcon. Local to this server; the level resets with a restart. */
static const char *const DEFCON_WHAT[] = {"", "lockdown: no new connections", "TLS and a login (SASL) are required to connect",
                                          "a login (SASL) is required to connect", "half the connect rate, two connections per address", "normal"};

/* Sets this server's DEFCON `level` (1..5) until `until` (0 = until lifted); `who` set it, `where` names the server a
 * DEFCON GLOBAL came from (NULL for one set here). */
void defcon_apply(server_t *srv, int level, time_t until, const char *who, const char *where) {
    srv->defcon_level = level == 5 ? 0 : level;
    srv->defcon_until = level < 5 ? until : 0;
    char snote[400];
    snprintf(snote, sizeof snote, "%s%s%s set DEFCON to %d (%s)%s%s", who, where ? " on " : "", where ? where : "", level, DEFCON_WHAT[level],
             where ? " on every server" : "", srv->defcon_until ? " for a limited time" : "");
    server_notify_opers(srv, snote);
    log_info("defcon", "%s set level %d%s%s", who, level, where ? " from " : "", where ? where : "");
}

void cmd_defcon(server_t *srv, client_t *cl, irc_message_t *msg) {
    const char *const *WHAT = DEFCON_WHAT;
    int now_level = server_defcon(srv);
    char m[300];
    if (msg->nparams < 1) {
        if (now_level < 5 && srv->defcon_until) {
            char exp[32];
            struct tm tmv;
            gmtime_r(&srv->defcon_until, &tmv);
            strftime(exp, sizeof exp, "%Y-%m-%d %H:%M:%S UTC", &tmv);
            snprintf(m, sizeof m, "DEFCON %d (%s), until %s", now_level, WHAT[now_level], exp);
        } else snprintf(m, sizeof m, "DEFCON %d (%s)", now_level, WHAT[now_level]);
        notice_self(srv, cl, m);
        return;
    }
    /* DEFCON GLOBAL <level> [duration]: every server that understands it (older ones ignore it) */
    int global = !strcasecmp(msg->params[0], "GLOBAL");
    int a = global;
    if (msg->nparams <= a) { notice_self(srv, cl, "Usage: DEFCON [GLOBAL] <5|4|3|2|1> [duration]"); return; }
    char *end;
    long level = strtol(msg->params[a], &end, 10);
    if (*end || level < 1 || level > 5) { notice_self(srv, cl, "Usage: DEFCON [GLOBAL] <5|4|3|2|1> [duration]"); return; }
    long dur = 0;
    if (msg->nparams > a + 1) {
        dur = irc_parse_duration(msg->params[a + 1]);
        if (dur <= 0) { notice_self(srv, cl, "DEFCON: the duration is like 30m or 2h"); return; }
    }
    if (global && netsync_scope_refuse(srv, cl, "DEFCON GLOBAL (every server's level; leave out GLOBAL for this server)")) return;
    time_t until = dur > 0 ? time(NULL) + dur : 0;
    defcon_apply(srv, (int)level, until, cl->nick, NULL);
    if (global) netsync_defcon(srv, (int)level, until, cl->nick);
    snprintf(m, sizeof m, "DEFCON %ld (%s)%s", level, WHAT[level], global ? " on every server" : "");
    notice_self(srv, cl, m);
}

/* --- SQUIT (closes any link, hub or leaf side) / CONNECT (leaf-mode manual
 * dial, see link.c's link_dial_peers). -------------------------------------- */

void cmd_squit(server_t *srv, client_t *cl, irc_message_t *msg) {
    const char *reason = msg->nparams > 1 ? irc_join_params(msg, 1) : "Requested";
    if (netsync_find_name(srv, msg->params[0])) { /* a server on the network, near or far */
        log_info("oper", "%s SQUIT %s: %s", cl->nick, msg->params[0], reason);
        netsync_squit_command(srv, cl, msg->params[0], reason);
        return;
    }
    for (link_conn_t *lc = srv->links; lc; lc = lc->next) { /* a plain (service) link */
        if (lc->closing || strcasecmp(lc->peer_name, msg->params[0]) != 0) continue;
        char m[300]; snprintf(m, sizeof m, "Closed link to %s (%s)", lc->peer_name, reason);
        notice_self(srv, cl, m);
        log_info("oper", "%s SQUIT %s: %s", cl->nick, lc->peer_name, reason);
        link_close(srv, lc);
        return;
    }
    char m[300]; snprintf(m, sizeof m, "No such link: %s", msg->params[0]);
    notice_self(srv, cl, m);
}

void cmd_connect(server_t *srv, client_t *cl, irc_message_t *msg) {
    if (!srv->cfg.links.enabled || strcmp(srv->cfg.links.mode, "hub") == 0) {
        notice_self(srv, cl, "This server is not configured to dial out (links.mode is leaf or both)");
        return;
    }
    const char *only = msg->nparams > 0 ? msg->params[0] : NULL;
    int n = link_dial_peers(srv, 1, only, cl->conn_id);
    if (!n) { notice_self(srv, cl, "Nothing to connect (already on the network, or no such dial-out peer)"); return; }
    char m[100];
    snprintf(m, sizeof m, "Connecting to %d peer(s)...", n); /* link_dial_collect tells how each one went */
    notice_self(srv, cl, m);
    log_info("oper", "%s CONNECT %s", cl->nick, only ? only : "(every peer)");
}
