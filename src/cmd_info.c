/* Informational commands: VERSION, TIME, MOTD, LUSERS, ADMIN, UPTIME, STATS,
 * TRACE, SERVLIST, SQUERY (STATS is cmd_stats.c). Ported from commands.py's cmd_version/etc. */
#include "cmd.h"
#include "link.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <time.h>

/* "VERSION <server>" (TIME, ADMIN, MOTD, INFO too) naming another server on the network: that server answers. */
static int asked_elsewhere(server_t *srv, client_t *cl, irc_message_t *msg) {
    if (msg->nparams < 1 || cl->remote) return 0;
    if (irc_glob_match(msg->params[0], srv->cfg.server.name)) return 0;
    netserver_t *s = netsync_find_name(srv, msg->params[0]);
    if (!s) { client_reply(cl, N_NOSUCHSERVER, (const char *[]){msg->params[0]}, 1, "No such server"); return 1; }
    if (s == srv->self_srv) return 0;
    netsync_rquery(srv, cl, s, msg->command, NULL, 0);
    return 1;
}

void cmd_version(server_t *srv, client_t *cl, irc_message_t *msg) {
    if (asked_elsewhere(srv, cl, msg)) return;
    /* ircu/solanum style: "351 <nick> <version>(<build>). <server> :<flags>",
     * then the 005 lines. The flags are the optional features switched on
     * here: A accounts/SASL (services online), D DNSBL, L server links, P proxy scanner (Protection bundle), S spam protection,
     * T TLS listener ("-" when none). */
    char swver[CFG_STR + 48];
    server_software_version(srv, swver, sizeof swver);
    size_t vl = strlen(swver);
    swver[vl] = '.'; swver[vl + 1] = '\0'; /* room reserved by the +48 above */
    char flags[8];
    int n = 0;
    if (services_agent(srv)) flags[n++] = 'A'; /* account services reachable */
    if (srv->cfg.protection.bl_enabled && srv->cfg.protection.n_blacklists) flags[n++] = 'D';
    if (srv->cfg.protection.scan_enabled) flags[n++] = 'P';
    if (srv->cfg.links.enabled) flags[n++] = 'L';
    if (srv->cfg.spam.enabled) flags[n++] = 'S';
    if (srv->cfg.tls.enabled) flags[n++] = 'T';
    if (!n) flags[n++] = '-';
    flags[n] = '\0';
    const char *p[] = {swver, srv->cfg.server.name};
    client_reply(cl, N_VERSION, p, 2, flags);
    server_send_isupport(srv, cl);
}

void cmd_time(server_t *srv, client_t *cl, irc_message_t *msg) {
    if (asked_elsewhere(srv, cl, msg)) return;
    time_t now = time(NULL);
    struct tm tmv;
    localtime_r(&now, &tmv);
    char buf[64];
    strftime(buf, sizeof buf, "%A %B %d %Y -- %H:%M:%S %Z", &tmv);
    const char *p[] = {srv->cfg.server.name};
    client_reply(cl, N_TIME, p, 1, buf);
}

void cmd_motd(server_t *srv, client_t *cl, irc_message_t *msg) { if (!asked_elsewhere(srv, cl, msg)) server_send_motd(srv, cl, 0); }
void cmd_rules(server_t *srv, client_t *cl, irc_message_t *msg) { (void)msg; server_send_rules(srv, cl); }
void cmd_opermotd(server_t *srv, client_t *cl, irc_message_t *msg) { (void)msg; server_send_oper_motd(srv, cl); }
void cmd_lusers(server_t *srv, client_t *cl, irc_message_t *msg) { (void)msg; server_send_lusers(srv, cl); }

void cmd_admin(server_t *srv, client_t *cl, irc_message_t *msg) {
    if (asked_elsewhere(srv, cl, msg)) return;
    char msgbuf[128];
    snprintf(msgbuf, sizeof msgbuf, "Administrative info about %s", srv->cfg.server.name);
    client_reply(cl, N_ADMINME, NULL, 0, msgbuf);
    client_reply(cl, N_ADMINLOC1, NULL, 0, srv->cfg.admin.location1[0] ? srv->cfg.admin.location1 : "Not configured");
    client_reply(cl, N_ADMINLOC2, NULL, 0, srv->cfg.admin.location2[0] ? srv->cfg.admin.location2 : "Not configured");
    client_reply(cl, N_ADMINEMAIL, NULL, 0, srv->cfg.admin.email[0] ? srv->cfg.admin.email : "Not configured");
}

void cmd_uptime_str(server_t *srv, char *out, size_t outsz) {
    long up = (long)difftime(time(NULL), srv->start_time);
    long d = up / 86400; up %= 86400;
    long h = up / 3600; up %= 3600;
    long m = up / 60; long s = up % 60;
    if (d > 0) snprintf(out, outsz, "Server Up %ld day%s %02ld:%02ld:%02ld", d, d == 1 ? "" : "s", h, m, s);
    else snprintf(out, outsz, "Server Up %02ld:%02ld:%02ld", h, m, s);
}

void cmd_uptime(server_t *srv, client_t *cl, irc_message_t *msg) {
    (void)msg;
    char buf[64];
    cmd_uptime_str(srv, buf, sizeof buf);
    client_reply(cl, N_STATSUPTIME, NULL, 0, buf);
}

/* 204/205 "Oper|User <class> <nick>" (RFC 2812), then the address and idle seconds as ircd-hybrid adds them. */
static void trace_client(server_t *srv, client_t *cl, client_t *c) {
    char uh[320], ip[80], idle[24];
    snprintf(uh, sizeof uh, "[%s@%s]", client_ident(c), c->realhost);
    snprintf(ip, sizeof ip, "[%s]", c->ip);
    snprintf(idle, sizeof idle, "%ld", (long)difftime(time(NULL), c->last_activity));
    int oper = (c->umodes & UMODE_O) != 0;
    const char *class = c->class_idx >= 0 && c->class_idx < srv->n_class_tab ? srv->class_tab[c->class_idx]->name : "default";
    client_reply(cl, oper ? N_TRACEOPERATOR : N_TRACEUSER, (const char *[]){oper ? "Oper" : "User", class, c->nick, uh, ip, idle}, 6, NULL);
}

/* TRACE [<nick>|<server>]: this server's connections, or the one named; another server (or its user) answers for itself.
 * Without auspex it is only ever your own connection. */
void cmd_trace(server_t *srv, client_t *cl, irc_message_t *msg) {
    const char *target = msg->nparams > 0 && msg->params[0][0] ? msg->params[0] : NULL;
    client_t *only = NULL;
    if (!OPER_CAN(cl, OPER_PRIV_AUSPEX)) only = cl;
    else if (target) {
        netserver_t *s = netsync_find_name(srv, target);
        if (!s && !(only = server_find_user(srv, target))) {
            client_reply(cl, N_NOSUCHSERVER, (const char *[]){target}, 1, "No such server");
            return;
        }
        if (only) s = only->nserver;
        if (s && s != srv->self_srv && !cl->remote) {
            if (netsync_scope_refuse(srv, cl, "TRACE of another server")) return;
            netsync_rquery(srv, cl, s, "TRACE", only ? (char *[]){only->nick} : NULL, only ? 1 : 0);
            return;
        }
    }
    if (only && !only->remote && !only->is_service) trace_client(srv, cl, only);
    if (!only) {
        for (client_t *c = srv->all_clients; c; c = c->all_next) if (c->registered) trace_client(srv, cl, c);
        for (link_conn_t *lc = srv->links; lc; lc = lc->next) { /* 206 "Serv <class> <n>S <n>C <server> <nick!user|*!*>@<host|server>" */
            if (!lc->authenticated) continue;
            int servers = 0, users = 0;
            netserver_t *s, *tmp;
            HASH_ITER(hh, srv->servers, s, tmp) if (s->route == lc) servers++, users += s->n_users; /* everything behind this link */
            char ns[16], nc[16], by[CFG_STR + 8];
            snprintf(ns, sizeof ns, "%dS", servers);
            snprintf(nc, sizeof nc, "%dC", users);
            snprintf(by, sizeof by, "*!*@%s", srv->cfg.server.name);
            client_reply(cl, N_TRACESERVER, (const char *[]){"Serv", "0", ns, nc, lc->peer_name, by}, 6, NULL);
        }
    }
    const char *pe[] = {srv->cfg.server.name, srv->cfg.server.version};
    client_reply(cl, N_TRACEEND, pe, 2, "End of TRACE");
}

void cmd_servlist(server_t *srv, client_t *cl, irc_message_t *msg) {
    const char *mask = msg->nparams > 0 ? msg->params[0] : "*";
    const char *type_mask = msg->nparams > 1 ? msg->params[1] : "*";
    char mcf[NICKLEN];
    irc_casefold(mcf, sizeof mcf, mask); /* loop-invariant */
    client_t *u, *tmp;
    HASH_ITER(hh, srv->users, u, tmp) {
        if (!u->is_service) continue;
        char cf[NICKLEN];
        irc_casefold(cf, sizeof cf, u->nick);
        if (!irc_glob_match(mcf, cf)) continue;
        const char *p[] = {u->nick, srv->cfg.server.name, type_mask, "0", "0"};
        client_reply(cl, N_SERVLIST, p, 5, u->realname);
    }
    const char *pe[] = {mask, type_mask};
    client_reply(cl, N_SERVLISTEND, pe, 2, "End of service listing");
}

void cmd_info(server_t *srv, client_t *cl, irc_message_t *msg) {
    if (asked_elsewhere(srv, cl, msg)) return;
    char line1[CFG_STR + 64];
    snprintf(line1, sizeof line1, "%s is powered by SekurIRCd %s.",
             srv->cfg.server.network, srv->cfg.server.version);
    client_reply(cl, N_INFO, NULL, 0, line1);
    client_reply(cl, N_INFO, NULL, 0, "A lightweight, secure IRC daemon.");
    client_reply(cl, N_ENDOFINFO, NULL, 0, "End of /INFO list.");
}

/* Per-command `/HELP <command>` detail: one syntax line plus a short
 * description, ported from commands.py's _COMMAND_HELP. */
typedef struct { const char *cmd; const char *lines[3]; } help_entry_t;

static const help_entry_t HELP_TABLE[] = {
    {"NICK", {"NICK <nickname>", "Change your nickname."}},
    {"USER", {"USER <user> <mode> <unused> :<realname>",
              "Sent once during registration, right after NICK -- not meant to be typed by hand."}},
    {"PASS", {"PASS [<account>:]<password>",
              "Sent before NICK/USER: logs you into that account (or the one named like your nick) -- for clients without SASL."}},
    {"JOIN", {"JOIN <channel>[,<channel2>...] [key[,key2...]]",
              "Join one or more channels, creating any that don't exist yet. JOIN 0 leaves every channel."}},
    {"PART", {"PART <channel>[,<channel2>...] [:reason]", "Leave one or more channels."}},
    {"PRIVMSG", {"PRIVMSG <target>[,<target>...] :<text>",
                 "Message nicks or channels (up to 4 targets). Prefix a channel target with ~/&/@/%/+ (STATUSMSG) to reach only that rank or higher."}},
    {"NOTICE", {"NOTICE <target>[,<target>...] :<text>", "Like PRIVMSG, but must never trigger an automated reply."}},
    {"REDACT", {"REDACT <target> <msgid> [:reason]",
                "Take back a message still in history: your own, or anyone's in a channel you operate. Clients with draft/message-redaction hide it."}},
    {"TOPIC", {"TOPIC <channel> [:<topic>]",
               "With no topic, shows the current one. An explicit empty topic (\"TOPIC #c :\") clears it."}},
    {"NAMES", {"NAMES <channel>", "List a channel's members."}},
    {"WHO", {"WHO <channel|nick|mask> [o][%<fields>[,<token>]]",
             "List matching users. A mask globs nick, user, host, server and realname (0 = everyone); 'o' keeps only opers; "
             "+i users show only if you share a channel. The %fields form (WHOX) selects columns: t c u i h s n f d l a r."}},
    {"WHOIS", {"WHOIS [<nick|server>] <nick>", "Show detailed information about a user. With two arguments the user's own server answers, so idle time shows for users on other servers too."}},
    {"WHOWAS", {"WHOWAS <nick> [count]",
                "Show who had a nick before they quit or changed it: user, host, account, server and when. Opers with auspex see the real address too."}},
    {"AWAY", {"AWAY [:<message>]", "Mark yourself away, or (no argument) clear it."}},
    {"SETNAME", {"SETNAME :<realname>", "Change your realname without reconnecting (IRCv3 setname)."}},
    {"METADATA", {"METADATA <*|nick|channel> GET|LIST|SET|CLEAR|SUB|UNSUB|SUBS|SYNC [avatar] [:<url>]",
                  "User avatars (IRCv3 metadata), when this server has them on. METADATA * SET avatar :https://... sets yours, without a URL "
                  "it is removed; METADATA <nick> GET avatar shows someone's. The server may take only some file types (.png, .jpg ...).",
                  "IRC operators (host privilege): METADATA <nick> CLEAR removes someone's avatar."}},
    {"MODE", {"MODE <channel|nick> [modestring [args...]]", "Query or change channel/user modes. What they mean: /HELP CHMODES (channels), /HELP UMODES (your own), /HELP EXTBANS (bans by account, for a time and so on)."}},
    {"OPER", {"OPER <name> <password>", "Become an IRC operator using a configured [[operators]] login."}},
    {"INVITE", {"INVITE <nick> <channel>", "Invite a user to a channel, bypassing +i once."}},
    {"KNOCK", {"KNOCK <channel>", "Ask channel ops for an invite to a +i/+k channel."}},
    {"LIST", {"LIST [<param1,param2,...>]",
              "List channels; each param is an exact name or an ELIST search condition (>n, <n, or a glob)."}},
    {"LINKS", {"LINKS [<mask>]", "Show the servers linked to this network, or those whose name matches a mask (*.example.org)."}},
    {"MAP", {"MAP", "Show the linked servers as a tree, each with its users and share of the network."}},
    {"KICK", {"KICK <channel> <nick> [:reason]", "Remove a member from a channel. Requires chanop, halfop, or server-oper."}},
    {"KILL", {"KILL <nick> [:reason]", "Disconnect a user from the network. Server-oper only."}},
    {"KLINE", {"KLINE [<mask> [<duration>] [:reason]]",
               "List, or add, a ban. <mask> may be the nick of someone online (their IP is banned), an IP glob (203.0.113.*), a CIDR range (203.0.113.0/24, "
               "2001:db8::/32 -- write an IPv6 one starting with ':' as 0::...), a host glob (*.example.com), "
               "or user@host. No argument lists all active lines. Server-oper only."}},
    {"GLINE", {"GLINE [<mask> [<duration>] [:reason]]", "Same as KLINE, but network-wide: every linked server applies it. Server-oper only."}},
    {"ZLINE", {"ZLINE [GLOBAL] [<mask> [<duration>] [:reason]]",
               "Like KLINE, but matched at connect time against the IP only -- it cannot see a "
               "hostname, and is what DNSBL/connect-flood bans use. GLOBAL puts it on every linked server. Server-oper only."}},
    {"UNKLINE", {"UNKLINE <mask>", "Remove a K-line. Server-oper only."}},
    {"UNGLINE", {"UNGLINE <mask>", "Remove a G-line. Server-oper only."}},
    {"UNZLINE", {"UNZLINE <mask>", "Remove a Z-line (a global one from every server). Server-oper only."}},
    {"GLOB", {"GLOB <pattern>", "Non-standard: glob-match nicknames server-wide."}},
    {"WALLOPS", {"WALLOPS :<text>", "Message every user with mode +w set. Server-oper only."}},
    {"SILENCE", {"SILENCE [(+|-)mask ...]", "Manage your ignore list for private messages; no argument lists it. A mask is a nick, user@host, an address or range (203.0.113.0/24) or nick!user@host."}},
    {"USERHOST", {"USERHOST <nick> [nick...]", "Show host/away/oper info for up to 5 nicks."}},
    {"GLOBOPS", {"GLOBOPS :<text>", "IRC operators only: message every online operator."}},
    {"GNOTICE", {"GNOTICE :<text>", "IRC operators only: an announcement to every user on every server, as a server notice."}},
    {"CHGIDENT", {"CHGIDENT <nick> <ident>", "IRC operators only: change a user's ident."}},
    {"SANICK", {"SANICK <nick> <newnick>", "IRC operators only: force a nick change."}},
    {"SHUN", {"SHUN [<mask> [duration] [reason]]", "IRC operators only: silently drop a connected user's messages (no disconnect), on every linked server; no argument lists the SHUNs. Needs UNSHUN to lift."}},
    {"ELINE", {"ELINE [GLOBAL] [<mask> [duration] [reason]]", "IRC operators only: exempt a mask from K/G-lines. On a whole address (IP, glob or CIDR such as 2001:db8::/64) it also exempts it from Z-lines, the connect-flood throttle, the per-IP connection cap, the DNSBL and the proxy scanner. GLOBAL puts it on every linked server; UNELINE lifts it everywhere. No argument lists the ELINEs."}},
    {"CLASS", {"CLASS [LIST] | ADD [GLOBAL] <name> <host,host,...> [max_clients=N] [max_per_ip=N] [sendq_max=N] [flood_max_msgs=N] [flood_window=S] | DEL <name>",
               "IRC operators only: connection classes, limits for some addresses (IP globs or CIDR ranges). GLOBAL publishes the class to every linked server, each of which applies it to its own connections. A class from the config file is changed there."}},
    {"DEFCON", {"DEFCON [GLOBAL] [<5|4|3|2|1> [duration]]", "IRC operators only: tighten this server (GLOBAL: every linked server) against an attack. 4 halves the connect rate and allows two connections per address; 3 also needs a login (SASL) to connect; 2 also needs TLS; 1 takes no new connections. 5 is normal; an ELINE'd address is never held to it. A duration (30m) puts the level back by itself. No argument shows the level."}},
    {"QLINE", {"QLINE [<nickmask> [duration] [reason]]", "IRC operators only: refuse nicknames matching a glob (evil*), on every linked server; no argument lists them. Users already on keep their nick. UNQLINE lifts one."}},
    {"RESV", {"RESV [<#channelmask> [duration] [reason]]", "IRC operators only: refuse JOINs to channel names matching a glob (#warez*), on every linked server; no argument lists them. UNRESV lifts one."}},
    {"XLINE", {"XLINE [<realnamemask> [duration] [reason]]", "IRC operators only: refuse connections whose realname matches a glob (an underscore stands for a space: buy_cheap_*), on every linked server; no argument lists them. UNXLINE lifts one."}},
    {"ACCEPT", {"ACCEPT [nick[,-nick,...]]", "Caller-ID (+g): allow/remove nicks that may message you; no argument lists them."}},
    {"LOCOPS", {"LOCOPS :<text>", "IRC operators only: message the operators on this server."}},
    {"OPERWALL", {"OPERWALL :<text>", "IRC operators only: same as GLOBOPS."}},
    {"TESTLINE", {"TESTLINE <nick|user@host|ip>", "IRC operators only: show which K/G/Z/SHUN/ELINE lines match that address."}},
    {"CLEARCHAN", {"CLEARCHAN <#channel> KICK|KILL|GLINE [duration] [:reason]",
                   "IRC operators only: everybody out of a channel (a flood of bots), on every linked server. Opers and services stay. "
                   "KICK: they can come back. KILL disconnects them. GLINE also bans each address, for a day unless you give a duration (needs the kline privilege)."}},
    {"CLONES", {"CLONES [<number>]", "IRC operators with auspex only: addresses with at least that many users on the network (2 if left out), and who they are. An IPv6 /64 counts as one address."}},
    {"RENAME", {"RENAME <old> <new> [:reason]", "Rename a channel you operate (not a registered one), keeping members, modes and topic."}},
    {"USERIP", {"USERIP <nick> [nick...]", "IRC operators only: like USERHOST but shows the real IP address."}},
    {"ISON", {"ISON <nick> [nick...]", "Check which of the given nicks are currently online."}},
    {"MONITOR", {"MONITOR + nick[,nick...] | - nick[,...] | C | L | S",
                 "IRCv3 efficient online/offline watch list -- the modern alternative to polling ISON."}},
    {"WATCH", {"WATCH +nick | -nick | C | l | L | S [...]",
               "Legacy pre-MONITOR watch list (one +/-nick or letter per argument): l lists who is online, L everyone, S counts, C clears. Prefer MONITOR."}},
    {"SPAMFILTER", {"SPAMFILTER [LIST] | ADD [GLOBAL] <targets> <block|warn|kill|zline|hide|shun|allow> <duration|-> <reason_with_underscores> <regex> | DEL <n>",
                    "Server-oper only: manage the [spam] regex content filters (targets: p c n N a q P t). GLOBAL: every linked server enforces it."}},
    {"PROTECT", {"PROTECT [SCAN <ipv4>]",
                 "Server-oper only: show the Protection bundle status (blacklists, proxy scanner, limits), or SCAN an address now."}},
    {"REHASH", {"REHASH [<server>|*]", "Reload the config file live: this server, another one, or every server (*). Opers on every server are told. Server-oper only."}},
    {"DIE", {"DIE [password]", "Shut the server down. Server-oper only."}},
    {"RESTART", {"RESTART [password]", "Shut the server down and restart it in place. Server-oper only."}},
    {"STATS", {"STATS [<letter> [<server>|<nick>]]", "Anyone: m commands, u uptime, p opers online, v servers, l <your nick>. Opers also: b c d e f g h i k l L o P q s t y z Z ?.",
               "STATS with no letter lists what you may ask. A server name, or a nick on another server, makes that server answer."}},
    {"LUSERS", {"LUSERS", "Re-send the user/server counts sent at registration."}},
    {"UPTIME", {"UPTIME", "Non-standard: show server uptime."}},
    {"ADMIN", {"ADMIN [<server>]", "Show administrative contact info from [admin] (of another linked server, if named)."}},
    {"VHOST", {"VHOST [<host> [<password>]|off]", "Non-standard: list the virtual hosts you may use, wear one (some need their password), or clear it (\"off\"). Yours are this server's [[vhosts]] and the ones your account was given (NickServ VHOST; to request or take one, see HS).",
               "Opers with the host privilege: VHOST ADD|DEL <account> <host> and VHOST LIST <account> give an account vhosts to choose from, on every server."}},
    {"CHGHOST", {"CHGHOST <nick> <new-host>",
                 "Non-standard, server-oper only: force-set another user's displayed host, on any server."}},
    {"SETHOST", {"SETHOST <host>|off", "Non-standard, server-oper only: set your own displayed host to any value, or clear it (\"off\")."}},
    {"CHGNAME", {"CHGNAME <nick> :<realname>", "Non-standard, server-oper only: change a user's realname (shown to clients with IRCv3 SETNAME)."}},
    {"SETIDENT", {"SETIDENT <ident>", "Non-standard, server-oper only: set your own ident (CHGIDENT for someone else's)."}},
    {"SAJOIN", {"SAJOIN <nick> <channel>[,<channel2>...]",
                "Non-standard, server-oper only: force a user, on any server, into one or more channels, bypassing +i/+k/+l/+b/+z."}},
    {"SAPART", {"SAPART <nick> <channel>[,<channel2>...] [:reason]",
                "Non-standard, server-oper only: force a user, on any server, out of one or more channels."}},
    {"SAMODE", {"SAMODE <channel> <modestring> [args...]",
                "Non-standard, server-oper only: force a channel-mode change, bypassing membership and op/halfop requirements."}},
    {"CONNECT", {"CONNECT <peer name>", "Server-oper only: establish a configured outbound server link on demand."}},
    {"SQUIT", {"SQUIT <peer name> [:reason]", "Server-oper only: drop a server link."}},
    {"TRACE", {"TRACE [<nick>|<server>]", "Server-oper: this server's clients (class, real address, idle seconds) and linked servers, one user, or another server's. Everyone else sees their own connection."}},
    {"SERVLIST", {"SERVLIST [<mask> [<type>]]", "List services pseudo-users (e.g. ChanServ) currently online."}},
    {"SQUERY", {"SQUERY <servicename> <text>", "Like PRIVMSG, but the target must be a services pseudo-user."}},
    {"REGISTER", {"REGISTER <account> <password> | REGISTER <account|*> <email|*> <password>",
                  "Create a self-service account and log in as it (the second form is IRCv3 "
                  "draft/account-registration; * means your nick). Also: /msg NickServ REGISTER <password> "
                  "and /msg NickServ IDENTIFY [account] <password>. Handled by NickServ in the network's "
                  "services -- unavailable while they are down."}},
    {"VERIFY", {"VERIFY <account> <code>",
                "Finish a registration that needs its email confirmed: the code was mailed to the address given to "
                "REGISTER. The account works, and you are logged in, once it matches. Also: /msg NickServ VERIFY <code>."}},
    {"HS", {"HS <command> [args...]",
            "Shorthand for /msg HostServ <command> (also HOSTSERV): vhosts. Users: REQUEST, CANCEL, OFFERLIST, TAKE, ON, OFF, LIST, DROP. "
            "Network staff: WAITING, ACTIVATE, REJECT, OFFER, UNOFFER, SET, DEL, LIST <pattern>. /HS HELP <command> explains each."}},
    {"BS", {"BS <command> [args...]",
            "Shorthand for /msg BotServ <command> (also BOTSERV): a bot in your registered channel, which takes !op, !kick, !topic and more there. "
            "Users: BOTLIST, ASSIGN, UNASSIGN, SAY, ACT, INFO, SET, KICK, BADWORDS. Network staff: BOT ADD|CHANGE|DEL|ALLOW|DENY. "
            "/BS HELP <command> explains each."}},
    {"NS", {"NS <command> [args...]",
            "Shorthand for /msg NickServ <command> (also NICKSERV); CS and CHANSERV do the same for ChanServ, MS and MEMOSERV for MemoServ "
            "(memos: messages left for a registered user who is offline -- /MS HELP).",
            "GS and GROUPSERV are for GroupServ (groups of accounts, e.g. !staff, usable in ChanServ access lists -- /GS HELP), HS and HOSTSERV for HostServ "
            "(vhosts: request one or take an offered one -- /HS HELP), BS and BOTSERV for BotServ (bots for your channel -- /BS HELP). "
            "/NS HELP lists the NickServ commands: REGISTER, IDENTIFY, GHOST, REGAIN, RESETPASS, GROUP, SET, DROP and more."}},
    {"AUTHENTICATE", {"AUTHENTICATE PLAIN|SCRAM-SHA-256|EXTERNAL",
                       "SASL login to an existing account -- normally sent by your client automatically "
                       "during connection setup, not typed by hand. EXTERNAL logs in via a TLS client "
                       "certificate bound with /msg NickServ CERT ADD, instead of a password."}},
    {"CERT", {"CERT ADD [fingerprint] | DEL [number|fingerprint] | INFO",
              "Shorthand for /msg NickServ CERT: bind (ADD), clear (DEL), or show (INFO) the TLS client certificate fingerprint "
              "SASL EXTERNAL logs your account in with. Requires being logged in and connected with a "
              "certificate (the server must ask for one: [tls] request_client_cert, on by default)."}},
    {"CAP", {"CAP LS|REQ|END|LIST", "IRCv3 capability negotiation -- normally handled by your client, not typed by hand."}},
    {"PING", {"PING <token>", "Request a PONG from the server."}},
    {"QUIT", {"QUIT [:reason]", "Disconnect from the server."}},
    {"VERSION", {"VERSION [<server>]", "Show the server's software version and build, its optional-feature flags (A accounts, D dnsbl, L links, P proxy scanner, S spam, T tls), and the 005 ISUPPORT tokens."}},
    {"TIME", {"TIME [<server>]", "Show the server's current time."}},
    {"INFO", {"INFO [<server>]", "Show general information about the server software."}},
    {"MOTD", {"MOTD [<server>]", "Show the message of the day."}},
    {"RULES", {"RULES", "Show the network rules."}},
    {"OPERMOTD", {"OPERMOTD", "Show the operator message of the day. Server-oper only."}},
    {"HELP", {"HELP [<command>|CHMODES|UMODES|EXTBANS]", "Show the general summary, detailed usage for one command, or what the modes mean. HELPOP is the same command, for clients that keep /HELP to themselves."}},
};

/* What the mode letters mean. Every letter in 004 and in EXTBAN= (server.c) has a line that starts with it: test_commands.py checks. */
static const char *const CHMODES_HELP[] = {
    "Channel modes -- /MODE #channel +<letters> [parameters]; - takes one off again.",
    "+n  no messages from outside the channel",
    "+t  only halfops and up change the topic",
    "+i  invite only",
    "+m  moderated: only voice and up may talk",
    "+k <key>  a key is needed to join",
    "+l <number>  at most that many users",
    "+p  private: hides the channel from everybody outside it",
    "+s  secret: hides the channel from everybody outside it",
    "+b <mask>  ban; no mask lists them. More than masks: /HELP EXTBANS",
    "+e <mask>  exception: a ban does not apply to these users",
    "+I <mask>  these users need no invite under +i",
    "+q <nick>  owner (~), above everybody else",
    "+a <nick>  admin (&)",
    "+o <nick>  op (@)",
    "+h <nick>  halfop (%)",
    "+v <nick>  voice (+): may talk under +m",
    "+c  refuses messages with colors, except from voice and up",
    "+S  takes colors out of messages",
    "+C  no CTCP to the channel, except from voice and up",
    "+T  no notices to the channel, except from voice and up",
    "+G  stars out this server's bad words",
    "+f <lines>:<seconds>  kicks whoever sends more lines than that. [10j#R5,30m,7t#b]:15 also limits joins, messages and more",
    "+j <joins>:<seconds>  refuses joins once there were that many",
    "+L <#channel>  whoever +l or +i keeps out goes to that channel",
    "+z  only users with a secure (TLS) connection may join",
    "+R  only users logged in to an account may join",
    "+M  only users logged in to an account, or with voice and up, may talk",
    "+O  only IRC operators may join",
    "+D  a join is shown once the user speaks or gets a rank",
    "+u  only halfops and up see the users without a rank",
    "+N  no nick changes, except by halfops and up",
    "+Q  no kicks, except by IRC operators",
    "+V  no invites, except by halfops and up",
    "+K  no KNOCK",
    "+P  permanent: the channel stays when it is empty. Only IRC operators set it",
    "+r  registered with ChanServ, which sets it",
    NULL};

static const char *const UMODES_HELP[] = {
    "User modes -- /MODE <your nick> +<letters>; - takes one off again.",
    "+i  invisible: left out of WHO and NAMES for people who share no channel with you",
    "+x  your host is cloaked; -x shows the real one",
    "+w  receive WALLOPS",
    "+s  receive server notices",
    "+d  deaf: no channel messages reach you, private ones do",
    "+D  private messages only from IRC operators",
    "+R  private messages only from users logged in to an account",
    "+Z  private messages only to and from users with a secure (TLS) connection",
    "+g  private messages only from nicks on your ACCEPT list (/HELP ACCEPT)",
    "+T  no CTCP",
    "+p  WHOIS hides your channels",
    "+I  WHOIS hides your idle time",
    "+B  marks you as a bot",
    "Set by the server:",
    "+o  IRC operator (/OPER)",
    "+r  logged in to an account",
    "+z  secure (TLS) connection",
    "IRC operators only:",
    "+H  hides that you are an operator",
    "+q  only IRC operators can kick you",
    "+W  tells you when somebody does a WHOIS on you",
    "+F  notices about connections on the other servers",
    NULL};

static const char *const EXTBANS_HELP[] = {
    "Extended bans go where a mask goes -- /MODE #channel +b ~a:alice. The long names work too.",
    "~a:<account>  ~account: users logged in to that account",
    "~r:<realname>  ~realname: by real name; * and ? match anything",
    "~j:<#channel>  ~channel: users who are in that channel",
    "~z  everybody with a secure (TLS) connection",
    "~S:<fingerprint>  ~certfp: by TLS client certificate",
    "These say what happens, and take a mask or one of the above:",
    "~m:<mask>  ~quiet: may join, but not talk",
    "~n:<mask>  ~nickchange: may not change nick; voice and up may",
    "~t:<minutes>:<mask>  ~time: the ban is lifted after that time",
    "~f:<#channel>:<mask>  ~forward: goes to that channel instead",
    "Example: /MODE #channel +b ~t:60:~m:~a:alice mutes the account alice for an hour.",
    NULL};

static const struct { const char *name; const char *const *lines; } HELP_TOPICS[] = {
    {"CHMODES", CHMODES_HELP}, {"EXTBANS", EXTBANS_HELP}, {"UMODES", UMODES_HELP},
};

static const char *const GENERAL_HELP[] = {
    "SekurIRCd commands: NICK USER JOIN PART QUIT PRIVMSG NOTICE TOPIC NAMES",
    "WHO WHOIS WHOWAS AWAY SETNAME MODE OPER INVITE KNOCK LIST LINKS MAP KICK",
    "KILL MONITOR WATCH SILENCE USERHOST ISON WALLOPS ADMIN LUSERS STATS VERSION",
    "TIME INFO MOTD RULES OPERMOTD REHASH VHOST CHGHOST SETHOST CHGIDENT SETIDENT CHGNAME",
    "SAJOIN SAPART SAMODE CONNECT SQUIT TRACE SERVLIST SQUERY REGISTER AUTHENTICATE CERT NS CS MS GS HS BS.",
    "Type /HELP <command> for that command's usage and parameters.",
    "Modes: /HELP CHMODES (channels), /HELP UMODES (your own), /HELP EXTBANS (special bans).",
};

/* 704, the lines (up to `max`, or a NULL), 706. */
static void send_help(client_t *cl, const char *topic, const char *const *lines, size_t max) {
    const char *p[] = {topic};
    client_reply(cl, N_HELPSTART, p, 1, "Help");
    for (size_t i = 0; i < max && lines[i]; i++) client_reply(cl, N_HELPTXT, p, 1, lines[i]);
    client_reply(cl, N_ENDOFHELP, p, 1, "End of /HELP");
}

/* HELP and HELPOP */
void cmd_help(server_t *srv, client_t *cl, irc_message_t *msg) {
    (void)srv;
    const char *asked = msg->nparams > 0 ? msg->params[0] : "*";
    if (*asked == '?') asked++; /* "HELPOP ?topic", as on UnrealIRCd */
    if (!*asked || strcmp(asked, "*") == 0) {
        send_help(cl, "*", GENERAL_HELP, sizeof GENERAL_HELP / sizeof GENERAL_HELP[0]);
        return;
    }

    /* names without an entry of their own: the services' shorthands are all in NS, UNQLINE is in QLINE and so on */
    static const char *const ALIAS[][2] = {{"NICKSERV", "NS"}, {"CS", "NS"}, {"CHANSERV", "NS"}, {"MS", "NS"}, {"MEMOSERV", "NS"}, {"GS", "NS"},
        {"GROUPSERV", "NS"}, {"HOSTSERV", "HS"}, {"BOTSERV", "BS"}, {"UNSHUN", "SHUN"}, {"UNELINE", "ELINE"}, {"UNQLINE", "QLINE"}, {"UNRESV", "RESV"}, {"UNXLINE", "XLINE"},
        {"HELPOP", "HELP"}, {"CHANMODES", "CHMODES"}};
    const char *topic = asked;
    for (size_t i = 0; i < sizeof ALIAS / sizeof ALIAS[0]; i++) if (strcasecmp(topic, ALIAS[i][0]) == 0) { topic = ALIAS[i][1]; break; }
    for (size_t i = 0; i < sizeof HELP_TOPICS / sizeof HELP_TOPICS[0]; i++)
        if (strcasecmp(HELP_TOPICS[i].name, topic) == 0) { send_help(cl, asked, HELP_TOPICS[i].lines, (size_t)-1); return; }
    for (size_t i = 0; i < sizeof HELP_TABLE / sizeof HELP_TABLE[0]; i++)
        if (strcasecmp(HELP_TABLE[i].cmd, topic) == 0) { send_help(cl, asked, HELP_TABLE[i].lines, sizeof HELP_TABLE[i].lines / sizeof HELP_TABLE[i].lines[0]); return; }
    client_reply(cl, N_HELPNOTFOUND, (const char *[]){asked}, 1, "No help available on this topic");
}

void cmd_squery(server_t *srv, client_t *cl, irc_message_t *msg) {
    client_t *target = server_find_user(srv, msg->params[0]);
    if (!target || !target->is_service) {
        const char *p[] = {msg->params[0]};
        client_reply(cl, N_NOSUCHNICK, p, 1, "No such service");
        return;
    }
    char textbuf[420];
    const char *text = irc_join_params(msg, 1);
    snprintf(textbuf, sizeof textbuf, "%.*s", irc_cut(text, (size_t)srv->cfg.messages.max_message_length), text);
    if (target->remote) { netsync_message(srv, cl, "PRIVMSG", target->nick, target, textbuf, NULL, 0); return; } /* services linked elsewhere */
    char prefix[320];
    client_prefix(cl, prefix, sizeof prefix);
    char line[500];
    const char *p2[] = {msg->params[0]};
    irc_build(line, sizeof line, NULL, 0, prefix, "PRIVMSG", p2, 1, textbuf);
    client_send(target, line);
}
