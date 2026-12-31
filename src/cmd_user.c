/* Messaging and lookups: PRIVMSG, NOTICE, WHOIS, WHO, WHOWAS, AWAY, SETNAME,
 * USERHOST, ISON, MONITOR, SILENCE, GLOB. Ported from commands.py. */
#include "cmd.h"
#include "metadata.h"
#include "net.h"
#include "history.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

/* True if `cl` is silencing `from` (any of cl->silence masks hits from's
 * nick!user@host) -- matches commands.py's Client.is_silencing. */
int client_is_silencing(client_t *cl, client_t *from) {
    for (int i = 0; i < cl->n_silence; i++)
        if (irc_mask_match(from->nick, from->user, from->host, cl->silence[i], from->ident_confirmed)) return 1;
    return 0;
}

/* IRCv3 account-tag: `rcpt` gets `acct_tagged` if it negotiated the cap and
 * the sender has an account to report, else the plain `line`. */
/* One rendering of a message per tag combination: [0] plain, [1] +account,
 * [2] +bot, [3] both. Only the ones the sender needs are built. */
#define LINE_SZ 1200

/* The '*' oper flag in WHO/WHOX/USERHOST/GLOB: honours +H (hidden oper) the
 * same way WHOIS does -- shown only to opers and to the user themself. */
static int visible_oper(const client_t *u, const client_t *viewer) {
    if (!(u->umodes & UMODE_O)) return 0;
    return !(u->umodes & UMODE_H) || u == viewer || OPER_CAN(viewer, OPER_PRIV_AUSPEX);
}

/* Tags a PRIVMSG/NOTICE/TAGMSG carries to a message-tags recipient: bot,
 * msgid, and the sender's client-only (+) tags. Rendered once per message,
 * not once per recipient. */
#define MAX_CLIENT_TAGS 8
typedef struct {
    char msgid[48];
    irc_tag_t ct[MAX_CLIENT_TAGS];
    int nct;
    int tagmsg; /* TAGMSG: only message-tags recipients get it */
} msg_extra_t;

static void build_lines(char lines[4][LINE_SZ], client_t *from, const char *prefix, const char *verb,
                        const char **p, const char *text, const msg_extra_t *x) {
    irc_build(lines[0], LINE_SZ, NULL, 0, prefix, verb, p, 1, text);
    int acct = from->account[0] != '\0', bot = (from->umodes & UMODE_B) != 0;
    irc_tag_t ta = {"account", from->account};
    irc_tag_t mt[1 + 1 + MAX_CLIENT_TAGS + 1]; /* [account,] bot, msgid, client tags */
    int n = 0;
    if (acct) mt[n++] = ta;
    if (bot) mt[n++] = (irc_tag_t){"bot", ""};
    mt[n++] = (irc_tag_t){"msgid", x->msgid};
    for (int i = 0; i < x->nct; i++) mt[n++] = x->ct[i];
    if (acct) irc_build(lines[1], LINE_SZ, &ta, 1, prefix, verb, p, 1, text);
    irc_build(lines[2], LINE_SZ, mt + (acct ? 1 : 0), n - (acct ? 1 : 0), prefix, verb, p, 1, text);
    if (acct) irc_build(lines[3], LINE_SZ, mt, n, prefix, verb, p, 1, text);
}

/* --- draft/multiline ----------------------------------------------------------
 * A client sends BATCH +ref draft/multiline <target>, PRIVMSG/NOTICE lines tagged @batch=ref (an optional
 * draft/multiline-concat tag glues a line onto the previous one), then BATCH -ref. The whole thing is checked
 * and delivered as ONE message: recipients with the cap get it as a batch, everyone else gets plain lines. */
#define ML_STR_(x) #x
#define ML_STR(x) ML_STR_(x)
typedef struct ml_state {
    char ref[32];
    char target[72];
    char verb[8];
    int n, bytes;
    int concat[ML_MAX_LINES];
    char text[ML_MAX_LINES][420];
} ml_state_t;

static const ml_state_t *g_ml; /* set around send_msg for a finished batch: deliver() then fans it out multiline-aware */

/* A batch from another server: its MLINE lines wait here (keyed by msgid: lines relayed from different links may
 * interleave) until its flattened PRIVMSG/NOTICE arrives and cmd_deliver_remote_message takes them. Bounded: the
 * oldest slot is reused, and lines whose message never came are dropped after ML_PENDING_TTL. */
#define ML_PENDING_MAX 32
#define ML_PENDING_TTL 30
static struct { ml_state_t ml; char msgid[48]; const client_t *from; time_t at; } g_mlp[ML_PENDING_MAX];

void cmd_ml_part(server_t *srv, client_t *from, const char *msgid, int concat, const char *text) {
    time_t now = time(NULL);
    int slot = -1, oldest = 0;
    for (int i = 0; i < ML_PENDING_MAX; i++) {
        if (g_mlp[i].msgid[0] && now - g_mlp[i].at > ML_PENDING_TTL) g_mlp[i].msgid[0] = '\0';
        if (g_mlp[i].msgid[0] && g_mlp[i].from == from && strcmp(g_mlp[i].msgid, msgid) == 0) { slot = i; break; }
        if (!g_mlp[oldest].msgid[0]) continue;
        if (!g_mlp[i].msgid[0] || g_mlp[i].at < g_mlp[oldest].at) oldest = i;
    }
    if (slot < 0) {
        slot = oldest;
        memset(&g_mlp[slot].ml, 0, sizeof g_mlp[slot].ml);
        snprintf(g_mlp[slot].msgid, sizeof g_mlp[slot].msgid, "%s", msgid);
        g_mlp[slot].from = from;
    }
    ml_state_t *ml = &g_mlp[slot].ml;
    g_mlp[slot].at = now;
    if (ml->n >= ML_MAX_LINES || (ml->n == 0 && concat)) return;
    snprintf(ml->text[ml->n], sizeof ml->text[0], "%.*s", irc_cut(text, (size_t)srv->cfg.messages.max_message_length), text);
    if (ml->bytes + (int)strlen(ml->text[ml->n]) > ML_MAX_BYTES) return;
    ml->bytes += (int)strlen(ml->text[ml->n]);
    ml->concat[ml->n++] = concat;
}

/* The waiting batch for this message, removed from the store (its storage stays valid until the next cmd_ml_part). */
static ml_state_t *ml_take(const client_t *from, const char *msgid) {
    for (int i = 0; i < ML_PENDING_MAX; i++)
        if (g_mlp[i].msgid[0] && g_mlp[i].from == from && strcmp(g_mlp[i].msgid, msgid) == 0) {
            g_mlp[i].msgid[0] = '\0';
            return g_mlp[i].ml.n ? &g_mlp[i].ml : NULL;
        }
    return NULL;
}

/* Our own finished batch: its lines go to the other servers ahead of the flattened message (see netsync_mline). */
static void ml_to_links(server_t *srv, client_t *cl, const char *target, client_t *remote_target, const char *msgid) {
    for (int i = 0; g_ml && i < g_ml->n; i++) netsync_mline(srv, cl, target, remote_target, msgid, g_ml->concat[i], g_ml->text[i]);
}
static void censor_text(const server_t *srv, char *text);

static void deliver_ml(client_t *rcpt, client_t *from, const msg_extra_t *x) {
    const ml_state_t *ml = g_ml;
    server_t *srv = from->srv;
    char prefix[320];
    client_prefix(from, prefix, sizeof prefix);
    const char *cn = ml->target + strspn(ml->target, "~&@%+"); /* @#chan is that channel too: its +S/+G apply */
    channel_t *chan = cn[0] == '#' ? server_find_channel(srv, cn) : NULL;
    int strip = chan && (chan->modes & CMODE_STRIPCOLOR), censor = chan && (chan->modes & CMODE_CENSOR);
    const char *tp[] = {ml->target};
    char line[1200], txt[420], tmp[420];
    if ((rcpt->caps & CAP_MULTILINE) && (rcpt->caps & CAP_BATCH)) {
        static unsigned long seq = 0;
        char bid[24], plus[28], minus[28];
        snprintf(bid, sizeof bid, "ml%lu", ++seq);
        snprintf(plus, sizeof plus, "+%s", bid);
        snprintf(minus, sizeof minus, "-%s", bid);
        irc_tag_t st[3];
        int nst = 0;
        if (from->account[0] && (rcpt->caps & CAP_ACCOUNT_TAG)) st[nst++] = (irc_tag_t){"account", from->account};
        st[nst++] = (irc_tag_t){"msgid", x->msgid};
        const char *bp[] = {plus, "draft/multiline", ml->target};
        irc_build(line, sizeof line, st, nst, prefix, "BATCH", bp, 3, NULL);
        client_send(rcpt, line);
        for (int i = 0; i < ml->n; i++) {
            snprintf(txt, sizeof txt, "%s", ml->text[i]);
            if (strip) { irc_strip_formatting(tmp, sizeof tmp, txt); snprintf(txt, sizeof txt, "%s", tmp); }
            if (censor) censor_text(srv, txt);
            irc_tag_t lt[2];
            int nlt = 0;
            lt[nlt++] = (irc_tag_t){"batch", bid};
            if (ml->concat[i]) lt[nlt++] = (irc_tag_t){"draft/multiline-concat", ""};
            irc_build(line, sizeof line, lt, nlt, prefix, ml->verb, tp, 1, txt);
            client_send(rcpt, line);
        }
        const char *ep[] = {minus};
        irc_build(line, sizeof line, NULL, 0, prefix, "BATCH", ep, 1, NULL);
        client_send(rcpt, line);
        return;
    }
    /* No multiline cap: concat fragments are glued into one line as long as it fits in a message, every other line is its own. */
    char cur[420] = "";
    int first = 1;
    for (int i = 0; i <= ml->n; i++) {
        int boundary = i == ml->n || !ml->concat[i] || strlen(cur) + strlen(ml->text[i]) > (size_t)srv->cfg.messages.max_message_length;
        if (boundary && (i > 0)) {
            snprintf(txt, sizeof txt, "%s", cur);
            if (strip) { irc_strip_formatting(tmp, sizeof tmp, txt); snprintf(txt, sizeof txt, "%s", tmp); }
            if (censor) censor_text(srv, txt);
            msg_extra_t xi = *x;
            if (!first) server_next_msgid(srv, xi.msgid, sizeof xi.msgid);
            first = 0;
            char one[4][LINE_SZ];
            build_lines(one, from, prefix, ml->verb, tp, txt, &xi);
            int m = (rcpt->caps & CAP_MESSAGE_TAGS) != 0;
            int k = ((from->account[0] && (rcpt->caps & CAP_ACCOUNT_TAG)) ? 1 : 0) | (m ? 2 : 0);
            client_send(rcpt, one[k]);
            cur[0] = '\0';
        }
        if (i < ml->n) {
            size_t l = strlen(cur);
            snprintf(cur + l, sizeof cur - l, "%s", ml->text[i]);
        }
    }
}

/* account tag needs account-tag; bot/msgid/client tags need message-tags. */
static void deliver(client_t *rcpt, client_t *from, char lines[4][LINE_SZ], const msg_extra_t *x) {
    if (g_ml) { deliver_ml(rcpt, from, x); return; }
    int m = (rcpt->caps & CAP_MESSAGE_TAGS) != 0;
    if (x->tagmsg && !m) return;
    int i = ((from->account[0] && (rcpt->caps & CAP_ACCOUNT_TAG)) ? 1 : 0) | (m ? 2 : 0);
    client_send(rcpt, lines[i]);
}

/* CTCP other than ACTION (/me) -- what +C (channel) and +d (user) block. */
static int is_blocked_ctcp(const char *text) {
    return text[0] == '\x01' && strncmp(text + 1, "ACTION", 6) != 0;
}

/* +c: any of the same bytes irc_strip_formatting removes. Unlike +S
 * (which silently strips and still delivers), +c rejects the message
 * outright -- same distinction real ircds draw between "block colour" and
 * "strip colour". */
static int has_formatting(const char *text) {
    for (const unsigned char *p = (const unsigned char *)text; *p; p++) {
        if (*p == 0x02 || *p == 0x0F || *p == 0x11 || *p == 0x16 || *p == 0x1D || *p == 0x1E || *p == 0x1F || *p == 0x03 || *p == 0x04)
            return 1;
    }
    return 0;
}

/* +f: remove `victim` from `chan` with a server-sourced KICK. */
static void flood_kick(server_t *srv, channel_t *chan, client_t *victim) {
    char line[400];
    const char *p[] = {chan->name, victim->nick};
    irc_build(line, sizeof line, NULL, 0, srv->cfg.server.name, "KICK", p, 2, "Channel flood (+f)");
    server_broadcast_channel(chan, line, NULL); /* the victim is still a member, so they see it too */
    netsync_chan_kick(srv, chan, NULL, victim, "Channel flood (+f)");
    channel_remove_member(chan, victim);
    server_detach_membership(victim, chan);
    server_maybe_drop_channel(srv, chan); /* chan may be freed -- don't touch it after this */
}

/* CLIENTTAGDENY ([messages] client_tag_deny): "a,b" blocks those tags, "*,-a,-b" blocks all but those. Names without '+'. */
static int client_tag_denied(const char *deny, const char *name) {
    if (!deny[0]) return 0;
    int all = 0;
    char list[CFG_STR];
    snprintf(list, sizeof list, "%s", deny);
    char *save = NULL;
    for (char *t = strtok_r(list, ",", &save); t; t = strtok_r(NULL, ",", &save)) {
        if (strcmp(t, "*") == 0) all = 1;
        else if (t[0] == '-' && strcmp(t + 1, name) == 0) return 0;
        else if (strcmp(t, name) == 0) return 1;
    }
    return all;
}

/* The sender's client-only tags (+key[=value]) that are safe to relay: bounded count/size, minus CLIENTTAGDENY, and a
 * +draft/channel-context only when it names a channel the sender is really on (it would otherwise let anyone make a
 * private message look like it came from inside a channel). */
static void collect_client_tags(const client_t *from, const irc_message_t *msg, msg_extra_t *x) {
    size_t total = 0;
    for (int i = 0; i < msg->ntags && x->nct < MAX_CLIENT_TAGS; i++) {
        const char *k = msg->tags[i].key, *v = msg->tags[i].val ? msg->tags[i].val : "";
        if (k[0] != '+' || !k[1] || strlen(k) > 64 || strlen(v) > 128) continue;
        if (client_tag_denied(from->srv->cfg.messages.client_tag_deny, k + 1)) continue;
        if (strcmp(k, "+draft/channel-context") == 0) {
            channel_t *ctx = server_find_channel(from->srv, v);
            if (!ctx || !channel_find_member(ctx, (client_t *)from)) continue;
        }
        int ok = 1;
        for (const char *c = k + 1; *c; c++)
            if (!(isalnum((unsigned char)*c) || *c == '-' || *c == '/' || *c == '.')) { ok = 0; break; }
        if (!ok || total + strlen(k) + strlen(v) + 2 > 400) continue;
        total += strlen(k) + strlen(v) + 2;
        x->ct[x->nct++] = msg->tags[i];
    }
}

/* strcasestr isn't in -std=c11/POSIX 2008, so a small portable one. */
static char *find_nocase(char *hay, const char *needle) {
    size_t nl = strlen(needle);
    for (; *hay; hay++) if (strncasecmp(hay, needle, nl) == 0) return hay;
    return NULL;
}

/* +G: star out every configured censor word (case-insensitive substring), in place. */
static void censor_text(const server_t *srv, char *text) {
    for (int i = 0; i < srv->cfg.messages.n_censor_words; i++) {
        const char *w = srv->cfg.messages.censor_words[i];
        size_t wl = strlen(w);
        if (wl == 0) continue;
        for (char *p = text; (p = find_nocase(p, w)) != NULL; p += wl) memset(p, '*', wl);
    }
}

/* msgid + the sender's client-only tags, as they travel between servers. */
static int wire_tags(const msg_extra_t *x, irc_tag_t *out) {
    int n = 0;
    out[n++] = (irc_tag_t){"msgid", x->msgid};
    for (int i = 0; i < x->nct; i++) out[n++] = x->ct[i];
    return n;
}

/* Where a refusal/notice for the SENDER goes: straight to a local sender, or over the link for one on another server. */
static void sender_reply(client_t *from, const char *code, const char **params, int np, const char *text) {
    if (!from->remote) { client_reply(from, code, params, np, text); return; }
    const char *all[IRC_MAX_PARAMS];
    int n = 0;
    all[n++] = from->nick;
    for (int i = 0; i < np && n < IRC_MAX_PARAMS; i++) all[n++] = params[i];
    char line[600];
    irc_build(line, sizeof line, NULL, 0, from->srv->cfg.server.name, code, all, n, text);
    netsync_push(from->srv, from, line);
}

/* The recipient-side checks for a private message to the LOCAL user `dst` (silence, +d/+R/+D/+g, away notice). Returns 1 if
 * it should be delivered. Used for local senders and for messages arriving from other servers alike. */
static int pm_target_ok(client_t *cl, client_t *dst, const char *textbuf, int is_notice) {
    if (client_is_silencing(dst, cl)) return 0; /* dropped without telling the sender */
    if ((dst->umodes & UMODE_D) && is_blocked_ctcp(textbuf)) return 0; /* +T: suppress CTCP */
    if (cl != dst && !cl->is_service && !dst->is_service) { /* +Z: private messages only between TLS users */
        const char *pe[] = {dst->nick};
        if ((dst->umodes & UMODE_SECUREONLY) && !(cl->umodes & UMODE_Z) && !OPER_CAN(cl, OPER_PRIV_OVERRIDE)) {
            if (!is_notice) sender_reply(cl, N_CANTSENDTOUSER, pe, 1, "You must be connected via SSL/TLS to message this user");
            return 0;
        }
        if ((cl->umodes & UMODE_SECUREONLY) && !(dst->umodes & UMODE_Z)) {
            if (!is_notice) sender_reply(cl, N_CANTSENDTOUSER, pe, 1, "Message not sent: recipient is not connected via SSL/TLS and you have +Z");
            return 0;
        }
    }
    if ((dst->umodes & UMODE_NOPM) && !OPER_CAN(cl, OPER_PRIV_OVERRIDE) && cl != dst) {
        const char *pe[] = {dst->nick};
        if (!is_notice) sender_reply(cl, N_NONONREG, pe, 1, "is not accepting private messages");
        return 0;
    }
    if ((dst->umodes & UMODE_REGONLY) && !cl->account[0] && !OPER_CAN(cl, OPER_PRIV_OVERRIDE) && cl != dst) {
        const char *pe[] = {dst->nick};
        if (!is_notice) sender_reply(cl, N_NONONREG, pe, 1, "is only accepting messages from registered users");
        return 0;
    }
    if ((dst->umodes & UMODE_G) && cl != dst && !OPER_CAN(cl, OPER_PRIV_OVERRIDE) && !cl->is_service) {
        char scf[NICKLEN];
        irc_casefold(scf, sizeof scf, cl->nick);
        int allowed = 0;
        for (int ai = 0; ai < dst->n_accept && !allowed; ai++) {
            if (dst->accept[ai].account[0]) allowed = cl->account[0] && strcasecmp(dst->accept[ai].account, cl->account) == 0;
            else if (dst->accept[ai].conn_id) allowed = dst->accept[ai].conn_id == cl->conn_id;
            else allowed = strcmp(dst->accept[ai].nick, scf) == 0; /* nobody was on that nick when it was added */
        }
        if (!allowed) {
            if (!is_notice) { /* caller-ID: tell both sides once in a while, deliver nothing */
                const char *pe[] = {dst->nick};
                sender_reply(cl, N_TARGUMODEG, pe, 1, "is in +g mode (server-side ignore).");
                time_t now = time(NULL);
                if (now - dst->last_cid_notice >= 60) {
                    dst->last_cid_notice = now;
                    char who[320];
                    client_prefix(cl, who, sizeof who);
                    const char *pw[] = {who};
                    client_reply(dst, N_UMODEGMSG, pw, 1, "is messaging you, and you are umode +g.");
                    sender_reply(cl, N_TARGNOTIFY, pe, 1, "has been informed that you messaged them.");
                }
            }
            return 0;
        }
    }
    if (!is_notice && dst->is_away) {
        const char *pa[] = {dst->nick};
        sender_reply(cl, N_AWAY, pa, 1, dst->away);
    }
    return 1;
}

/* Appends one delivered PRIVMSG/NOTICE to the CHATHISTORY conversation `key`, stamped now. */
static void record_history(server_t *srv, const char *key, const char *msgid, const char *sender, const char *account,
                           const char *verb, const char *target, const char *text) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    hist_entry_t h = {.ms = (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000, .msgid = msgid, .sender = sender,
                      .account = account, .verb = verb, .target = target, .text = text};
    history_add(srv, key, srv->cfg.messages.history_size, &h);
}

/* What history stores as the body: the text of a PRIVMSG/NOTICE, or for a TAGMSG (draft/event-playback) its client tags
 * as they go on the wire. NULL = don't store: a TAGMSG with nothing but +typing (that is gone the moment it is sent) or
 * with event history off. The returned buffer is static (single-threaded loop). */
/* A finished multiline batch as history keeps it (one entry, one msgid): its lines joined by '\n', a concat fragment
 * by '\r' -- neither can occur in IRC text. +S/+G applied as deliver_ml does. chathistory_send splits it again. */
static const char *ml_hist_text(const server_t *srv) {
    static char buf[ML_MAX_BYTES + ML_MAX_LINES + 1];
    const ml_state_t *ml = g_ml;
    channel_t *chan = ml->target[0] == '#' ? server_find_channel((server_t *)srv, ml->target) : NULL;
    int strip = chan && (chan->modes & CMODE_STRIPCOLOR), censor = chan && (chan->modes & CMODE_CENSOR);
    size_t len = 0;
    buf[0] = '\0';
    for (int i = 0; i < ml->n; i++) {
        char txt[420], tmp[420];
        snprintf(txt, sizeof txt, "%s", ml->text[i]);
        if (strip) { irc_strip_formatting(tmp, sizeof tmp, txt); snprintf(txt, sizeof txt, "%s", tmp); }
        if (censor) censor_text(srv, txt);
        len += (size_t)snprintf(buf + len, sizeof buf - len, "%s%s", i ? (ml->concat[i] ? "\r" : "\n") : "", txt);
        if (len >= sizeof buf) break;
    }
    return buf;
}

static const char *hist_body(const server_t *srv, const msg_extra_t *x, const char *text) {
    if (!x->tagmsg) return g_ml ? ml_hist_text(srv) : text;
    if (!srv->cfg.messages.history_events) return NULL;
    irc_tag_t t[MAX_CLIENT_TAGS];
    int n = 0;
    for (int i = 0; i < x->nct; i++) if (strcmp(x->ct[i].key, "+typing") != 0) t[n++] = x->ct[i];
    if (!n) return NULL;
    static char buf[600];
    irc_build(buf, sizeof buf, t, n, NULL, "X", NULL, 0, NULL); /* "@k=v;k2 X" */
    char *sp = strrchr(buf, ' ');
    if (sp) *sp = '\0';
    return buf + 1;
}

/* "@+#chan": several STATUSMSG prefixes mean the lowest rank among them. Rewritten in place to that one prefix, which
 * is all that delivery, other servers and clients understand. */
static void status_target(char *t) {
    size_t n = strspn(t, "~&@%+");
    if (n < 2 || t[n] != '#') return;
    for (const char *r = "+%@&~"; *r; r++) { /* lowest first */
        if (!memchr(t, *r, n)) continue;
        t[0] = *r;
        memmove(t + 1, t + n, strlen(t + n) + 1);
        return;
    }
}

static void send_msg(server_t *srv, client_t *cl, irc_message_t *msg, const char *verb, int is_notice) {
    status_target(msg->params[0]);
    const char *target = msg->params[0];
    int is_tagmsg = strcmp(verb, "TAGMSG") == 0;
    msg_extra_t x = {.tagmsg = is_tagmsg};
    server_next_msgid(srv, x.msgid, sizeof x.msgid);
    collect_client_tags(cl, msg, &x);
    if (is_tagmsg) {
        /* IRCv3 message-tags: TAGMSG is only meaningful from a client that negotiated it, and without any
         * relayable (+) tag there is nothing to send. */
        if (!(cl->caps & CAP_MESSAGE_TAGS) || x.nct == 0) return;
    } else if (msg->nparams < 2 || !msg->params[1][0]) {
        if (!is_notice) client_reply(cl, N_NOTEXTTOSEND, NULL, 0, "No text to send");
        return;
    }
    /* Flood guard is enforced once, per-line, in net.c before dispatch --
     * same choke-point architecture as server._read_loop in the Python
     * daemon (see CLAUDE.md's "Security invariants to preserve"). */
    char textbuf[420];
    if (is_tagmsg) textbuf[0] = '\0';
    else snprintf(textbuf, sizeof textbuf, "%.*s", irc_cut(msg->params[msg->nparams - 1], (size_t)srv->cfg.messages.max_message_length), msg->params[msg->nparams - 1]);

    int spam;
    if (is_tagmsg) { /* what its tags say, minus a plain typing indicator */
        char said[420] = "";
        int only_typing = 1;
        for (int i = 0; i < x.nct; i++) {
            const char *k = x.ct[i].key, *v = x.ct[i].val ? x.ct[i].val : "";
            if (strcmp(k, "+typing") == 0 && (!strcmp(v, "active") || !strcmp(v, "paused") || !strcmp(v, "done"))) continue;
            only_typing = 0;
            size_t l = strlen(said);
            snprintf(said + l, sizeof said - l, "%s%s", l ? " " : "", v);
        }
        spam = only_typing ? 0 : spam_check_message(srv, cl, target, said, 1);
    } else spam = spam_check_message(srv, cl, target, textbuf, is_notice);

    char prefix[320];
    client_prefix(cl, prefix, sizeof prefix);
    char lines[4][LINE_SZ];
    if (spam) {
        /* hide/shun: echo-message clients see their line come back, so the spammer can't tell it went nowhere */
        if (spam == 2 && (cl->caps & CAP_ECHO_MESSAGE)) {
            const char *ep[] = {target};
            build_lines(lines, cl, prefix, verb, ep, textbuf, &x);
            deliver(cl, cl, lines, &x);
        }
        return;
    }

    /* STATUSMSG (ISUPPORT STATUSMSG=~&@%+): "~#chan"/"&#chan"/"@#chan"/"%#chan"/"+#chan"
     * delivers only to members holding at least that rank. */
    char status_prefix = '\0';
    const char *chan_target = target;
    if ((target[0] == '~' || target[0] == '&' || target[0] == '@' || target[0] == '%' || target[0] == '+') && target[1] == '#') {
        status_prefix = target[0];
        chan_target = target + 1;
    }
    const char *p[] = {target};
    int delivered = 0;

    if (chan_target[0] == '#') {
        channel_t *chan = server_find_channel(srv, chan_target);
        if (!chan) {
            if (!is_notice) err_no_such_channel(cl, chan_target);
            return;
        }
        member_t *m = channel_find_member(chan, cl);
        int privileged = (m && (m->rank & (RANK_OP | RANK_HALFOP | RANK_VOICE))) || OPER_CAN(cl, OPER_PRIV_OVERRIDE);

        if ((chan->modes & CMODE_NOCTCP) && is_blocked_ctcp(textbuf) && !privileged) {
            if (!is_notice) { const char *pe[] = {target}; client_reply(cl, N_CANNOTSENDTOCHAN, pe, 1, "Cannot send to channel (+C)"); }
            return;
        }
        if (is_notice && (chan->modes & CMODE_NONOTICE) && !privileged) return;

        if (!m && (chan->modes & CMODE_N) && !OPER_CAN(cl, OPER_PRIV_OVERRIDE)) {
            if (!is_notice) { const char *pe[] = {target}; client_reply(cl, N_CANNOTSENDTOCHAN, pe, 1, "Cannot send to channel"); }
            return;
        }
        if ((chan->modes & CMODE_M) && !privileged) {
            if (!is_notice) { const char *pe[] = {target}; client_reply(cl, N_CANNOTSENDTOCHAN, pe, 1, "Cannot send to channel (+m)"); }
            return;
        }
        if ((chan->modes & CMODE_MODREG) && !privileged && !cl->account[0]) {
            if (!is_notice) { const char *pe[] = {target}; client_reply(cl, N_CANNOTSENDTOCHAN, pe, 1, "Cannot send to channel (+M, registered users only)"); }
            return;
        }
        if ((chan->modes & CMODE_NOCOLOR) && !privileged && has_formatting(textbuf)) {
            if (!is_notice) { const char *pe[] = {target}; client_reply(cl, N_CANNOTSENDTOCHAN, pe, 1, "Cannot send to channel (+c, no colour/formatting)"); }
            return;
        }
        int is_banned = 0, is_quieted = 0;
        ban_extra_t bx = {cl->realname, (cl->umodes & UMODE_Z) != 0, cl};
        channel_set_ban_extra(&bx);
        if (chan->bans.n > 0)
            channel_ban_state(chan, m, cl->nick, cl->user, cl->host, cl->realhost, cl->ip, cl->account, cl->ident_confirmed,
                              &is_banned, &is_quieted);
        if (!privileged && is_banned) { /* voice and up talk through a ban, as everywhere */
            if (!is_notice) { const char *pe[] = {target}; client_reply(cl, N_CANNOTSENDTOCHAN, pe, 1, "Cannot send to channel (+b)"); }
            return;
        }
        if (!privileged && is_quieted) {
            if (!is_notice) { const char *pe[] = {target}; client_reply(cl, N_CANNOTSENDTOCHAN, pe, 1, "Cannot send to channel (quieted)"); }
            return;
        }
        if ((chan->modes & CMODE_FLOOD) && chan->flood_lines > 0 && m && !privileged && !is_tagmsg) { /* typing indicators are not lines of text */
            time_t now = time(NULL);
            if (now < m->fl_start || now - m->fl_start >= chan->flood_secs) { m->fl_start = now; m->fl_count = 0; }
            if (++m->fl_count > chan->flood_lines) { /* +f: kick the flooder; ops/halfops/voice/opers are exempt */
                if (chan->fp && chan->fp->action[5] == 'b') { /* +f [..t#b]: kick-ban */
                    char mask[300];
                    snprintf(mask, sizeof mask, "*!*@%s", cl->host);
                    if (masklist_add(&chan->bans, mask) == 0) server_chan_mode(srv, chan, "+b", mask);
                }
                flood_kick(srv, chan, cl);
                return;
            }
        }
        if (chan->fp && chan->fp->limit[6] && m && !privileged && !is_tagmsg) { /* +f [..r]: the same line over and over */
            unsigned h = 2166136261u;
            for (const unsigned char *q = (const unsigned char *)textbuf; *q; q++) h = (h ^ *q) * 16777619u;
            time_t now = time(NULL);
            if (h != m->rp_hash || now < m->rp_start || now - m->rp_start >= chan->flood_secs) { m->rp_hash = h; m->rp_count = 0; m->rp_start = now; }
            if (++m->rp_count > chan->fp->limit[6]) {
                char act = chan->fp->action[6];
                if (act == 'd') { /* drop it, quietly to the channel */
                    if (!is_notice) { const char *pe[] = {target}; client_reply(cl, N_CANNOTSENDTOCHAN, pe, 1, "Cannot send to channel (+f, repeated message)"); }
                    return;
                }
                if (act == 'b') {
                    char mask[300];
                    snprintf(mask, sizeof mask, "*!*@%s", cl->host);
                    if (masklist_add(&chan->bans, mask) == 0) server_chan_mode(srv, chan, "+b", mask);
                }
                flood_kick(srv, chan, cl);
                return;
            }
        }
        if (chan->fp && !privileged && !is_tagmsg && !cl->remote) { /* +f [..]: channel-wide CTCP and message counts */
            if (is_blocked_ctcp(textbuf) ? channel_flood_event(srv, chan, 'c') : channel_flood_event(srv, chan, 'm')) return;
        }
        char stripbuf[420];
        const char *outtext = textbuf;
        if (chan->modes & CMODE_STRIPCOLOR) { irc_strip_formatting(stripbuf, sizeof stripbuf, textbuf); outtext = stripbuf; }

        char censored[420];
        if ((chan->modes & CMODE_CENSOR) && !is_tagmsg) {
            snprintf(censored, sizeof censored, "%s", outtext);
            censor_text(srv, censored);
            outtext = censored;
        }
        if (m && m->hidden) channel_reveal_member(chan, m); /* +D: speaking reveals you */
        if (!is_notice) cl->last_msg = time(NULL);
        build_lines(lines, cl, prefix, verb, p, is_tagmsg ? NULL : outtext, &x);

        member_t *mm, *tmp;
        if (status_prefix) {
            /* "at least that rank": ~ owner(5) & admin(4) @ op(3) % halfop(2) + voice(1) -- channel_rank_level's scale */
            int min_level = (status_prefix == '~') ? 5 : (status_prefix == '&') ? 4 : (status_prefix == '@') ? 3 : (status_prefix == '%') ? 2 : 1;
            HASH_ITER(hh, chan->members, mm, tmp) {
                if (mm->client == cl || (mm->client->umodes & UMODE_DEAF)) continue;
                if ((chan->modes & CMODE_AUDITORIUM) && m && !channel_member_visible(chan, m, mm)) continue;
                if (channel_rank_level(mm->rank) >= min_level) deliver(mm->client, cl, lines, &x);
            }
            ml_to_links(srv, cl, target, NULL, x.msgid);
            { irc_tag_t wt[1 + MAX_CLIENT_TAGS]; int nwt = wire_tags(&x, wt); netsync_message(srv, cl, verb, target, NULL, is_tagmsg ? NULL : outtext, wt, nwt); }
            if (cl->caps & CAP_ECHO_MESSAGE) deliver(cl, cl, lines, &x); /* echo-message clients (The Lounge, gamja, Kiwi) only show what comes back */
            return;
        }

        HASH_ITER(hh, chan->members, mm, tmp) {
            if (mm->client == cl || (mm->client->umodes & UMODE_DEAF)) continue; /* +d: deaf to channel messages */
            /* +u: an unranked member's words reach only members who can see them (ranked members) */
            if ((chan->modes & CMODE_AUDITORIUM) && m && !channel_member_visible(chan, m, mm)) continue;
            deliver(mm->client, cl, lines, &x);
        }
        ml_to_links(srv, cl, target, NULL, x.msgid);
        { irc_tag_t wt[1 + MAX_CLIENT_TAGS]; int nwt = wire_tags(&x, wt); netsync_message(srv, cl, verb, target, NULL, is_tagmsg ? NULL : outtext, wt, nwt); }
        const char *hb = srv->cfg.messages.history_size > 0 ? hist_body(srv, &x, outtext) : NULL;
        if (hb) {
            char hkey[160];
            history_key_channel(hkey, sizeof hkey, chan->name);
            record_history(srv, hkey, x.msgid, prefix, cl->account, verb, chan->name, hb);
        }
        delivered = 1;
    } else {
        client_t *dst = server_find_user(srv, target);
        /* A connection that only sent NICK (not USER/welcome yet) holds its
         * nick in srv->users for up to REGISTRATION_TIMEOUT -- it isn't a
         * real, reachable user yet, so treat it as "no such nick" rather
         * than letting messages queue into a socket that may never even
         * finish registering (or reconnect and hold a different identity
         * under the same nick). */
        if (dst && !dst->registered) dst = NULL;
        if (!dst) {
            if (!is_notice) { err_no_such_nick(cl, target); services_offline_hint(srv, cl, target); }
            return;
        }
        if (!dst->remote && !pm_target_ok(cl, dst, textbuf, is_notice)) return;
        if (!is_notice) cl->last_msg = time(NULL);
        build_lines(lines, cl, prefix, verb, p, is_tagmsg ? NULL : textbuf, &x);
        if (dst->remote) { /* on another server: it runs the recipient-side checks and delivers */
            irc_tag_t wt[1 + MAX_CLIENT_TAGS];
            int nwt = wire_tags(&x, wt);
            ml_to_links(srv, cl, target, dst, x.msgid);
            netsync_message(srv, cl, verb, target, dst, is_tagmsg ? NULL : textbuf, wt, nwt);
        } else {
            deliver(dst, cl, lines, &x);
        }
        delivered = 1;
        /* Private-message history, only between two logged-in accounts (so each side can ask for it by account). */
        const char *hb = srv->cfg.messages.history_size > 0 ? hist_body(srv, &x, textbuf) : NULL;
        if (hb && srv->cfg.messages.history_dm && cl->account[0] && dst->account[0] && cl != dst) {
            char hkey[160];
            history_key_dm(hkey, sizeof hkey, cl->account, dst->account);
            record_history(srv, hkey, x.msgid, prefix, cl->account, verb, dst->nick, hb);
        }
    }
    /* IRCv3 echo-message: the sender gets its own message back too, once
     * delivery actually happened. */
    if (delivered && (cl->caps & CAP_ECHO_MESSAGE)) deliver(cl, cl, lines, &x);
}

static void batch_fail(server_t *srv, client_t *cl, const char *code, const char *ref, const char *desc) {
    char line[1024]; /* `ref` is the client's, of any length: irc_build leaves out a parameter that does not fit, and all that follows */
    const char *p[] = {"BATCH", code, ref};
    irc_build(line, sizeof line, NULL, 0, srv->cfg.server.name, "FAIL", p, 3, desc);
    client_send(cl, line);
}

/* A PRIVMSG/NOTICE carrying @batch=<ref> of the client's open multiline batch is collected, not sent.
 * Returns 1 if it was consumed. */
static int ml_collect(server_t *srv, client_t *cl, irc_message_t *msg, const char *verb) {
    const char *ref = NULL;
    int concat = 0;
    for (int i = 0; i < msg->ntags; i++) {
        if (strcmp(msg->tags[i].key, "batch") == 0) ref = msg->tags[i].val;
        else if (strcmp(msg->tags[i].key, "draft/multiline-concat") == 0) concat = 1;
    }
    if (!ref) return 0;
    ml_state_t *ml = cl->ml;
    if (!ml || strcmp(ml->ref, ref) != 0) { batch_fail(srv, cl, "INVALID_REFTAG", ref, "No such open batch"); return 1; }
    char tcf[72], mcf[72];
    irc_casefold(tcf, sizeof tcf, ml->target);
    irc_casefold(mcf, sizeof mcf, msg->nparams > 0 ? msg->params[0] : "");
    const char *text = msg->nparams > 1 ? msg->params[msg->nparams - 1] : "";
    if (strcmp(tcf, mcf) != 0) { batch_fail(srv, cl, "MULTILINE_INVALID_TARGET", ml->target, "Line target differs from the batch target"); goto cancel; }
    if (ml->n == 0) snprintf(ml->verb, sizeof ml->verb, "%s", verb);
    else if (strcmp(ml->verb, verb) != 0) { batch_fail(srv, cl, "MULTILINE_INVALID", ml->ref, "Mixed PRIVMSG and NOTICE in one batch"); goto cancel; }
    if (ml->n >= ML_MAX_LINES) { batch_fail(srv, cl, "MULTILINE_MAX_LINES", ML_STR(ML_MAX_LINES), "Too many lines"); goto cancel; }
    if (ml->n == 0 && concat) { batch_fail(srv, cl, "MULTILINE_INVALID", ml->ref, "The first line cannot be a concat"); goto cancel; }
    if (!concat && text[0] == '\0') { batch_fail(srv, cl, "MULTILINE_INVALID", ml->ref, "Blank lines are not allowed"); goto cancel; }
    if (ml->bytes + (int)strlen(text) > ML_MAX_BYTES) { batch_fail(srv, cl, "MULTILINE_MAX_BYTES", ML_STR(ML_MAX_BYTES), "Batch too large"); goto cancel; }
    snprintf(ml->text[ml->n], sizeof ml->text[0], "%.*s", irc_cut(text, (size_t)srv->cfg.messages.max_message_length), text);
    ml->concat[ml->n] = concat;
    ml->bytes += (int)strlen(ml->text[ml->n]);
    ml->n++;
    return 1;
cancel:
    free(cl->ml);
    cl->ml = NULL;
    return 1;
}

/* PRIVMSG/NOTICE a,b,#c :text -- each target is its own send (own msgid, spam/flood checks per recipient).
 * Repeats are dropped; past MSG_MAX_TARGETS the rest get 407. Keep in step with TARGMAX in server.c. */
#define MSG_MAX_TARGETS 4
static void send_msg_targets(server_t *srv, client_t *cl, irc_message_t *msg, const char *verb, int is_notice) {
    if (!strchr(msg->params[0], ',')) { send_msg(srv, cl, msg, verb, is_notice); return; }
    char list[512], seen[MSG_MAX_TARGETS][CHAN_NAMELEN];
    snprintf(list, sizeof list, "%s", msg->params[0]);
    int n = 0;
    char *save = NULL;
    for (char *tok = strtok_r(list, ",", &save); tok && !cl->quitting; tok = strtok_r(NULL, ",", &save)) {
        char cf[CHAN_NAMELEN];
        irc_casefold(cf, sizeof cf, tok);
        int dup = 0;
        for (int i = 0; i < n && !dup; i++) dup = strcmp(seen[i], cf) == 0;
        if (dup) continue;
        if (n == MSG_MAX_TARGETS) {
            if (!is_notice) { const char *p[] = {tok}; client_reply(cl, N_TOOMANYTARGETS, p, 1, "Too many recipients"); }
            break;
        }
        if (n > 0 && !net_flood_charge(srv, cl, verb)) break; /* a,b,c,d costs what four lines would */
        memcpy(seen[n++], cf, sizeof cf);
        irc_message_t one = *msg;
        one.params[0] = tok;
        send_msg(srv, cl, &one, verb, is_notice);
    }
}

static void send_or_collect(server_t *srv, client_t *cl, irc_message_t *msg, const char *verb, int is_notice) {
    if (msg->nparams > 2) irc_join_params(msg, 1); /* "PRIVMSG bob two words" */
    if (!ml_collect(srv, cl, msg, verb)) send_msg_targets(srv, cl, msg, verb, is_notice);
}
void cmd_privmsg(server_t *srv, client_t *cl, irc_message_t *msg) { send_or_collect(srv, cl, msg, "PRIVMSG", 0); }
void cmd_notice(server_t *srv, client_t *cl, irc_message_t *msg) { send_or_collect(srv, cl, msg, "NOTICE", 1); }

/* BATCH +ref draft/multiline <target>  ...  BATCH -ref */
void cmd_batch(server_t *srv, client_t *cl, irc_message_t *msg) {
    const char *r = msg->params[0];
    if (!(cl->caps & CAP_MULTILINE) || !(cl->caps & CAP_BATCH)) { batch_fail(srv, cl, "INVALID", r, "Negotiate batch and draft/multiline first"); return; }
    if (r[0] == '+') {
        if (msg->nparams < 3 || strcasecmp(msg->params[1], "draft/multiline") != 0) { batch_fail(srv, cl, "UNKNOWN_TYPE", r + 1, "Only draft/multiline batches are accepted"); return; }
        if (cl->ml) { batch_fail(srv, cl, "TOO_MANY", r + 1, "Finish the open batch first"); return; }
        if (strlen(r + 1) >= sizeof cl->ml->ref || strlen(msg->params[2]) >= sizeof cl->ml->target) { batch_fail(srv, cl, "INVALID", r + 1, "Reference or target too long"); return; }
        cl->ml = calloc(1, sizeof *cl->ml);
        if (!cl->ml) return;
        cl->flood_ml = 1;
        snprintf(cl->ml->ref, sizeof cl->ml->ref, "%s", r + 1);
        snprintf(cl->ml->target, sizeof cl->ml->target, "%s", msg->params[2]);
        return;
    }
    if (r[0] != '-' || !cl->ml || strcmp(cl->ml->ref, r + 1) != 0) { batch_fail(srv, cl, "INVALID_REFTAG", r + (r[0] == '-'), "No such open batch"); return; }
    ml_state_t *ml = cl->ml;
    cl->ml = NULL; /* ours to free below, whatever happens */
    int all_concat = 1;
    for (int i = 0; i < ml->n; i++) if (!ml->concat[i]) all_concat = 0;
    if (ml->n == 0 || all_concat) { batch_fail(srv, cl, "MULTILINE_INVALID", ml->ref, "Empty batch"); free(ml); return; }
    /* One synthetic message for the ordinary send path: all the usual checks (+n/+m/bans/flood/spam/...) run once on the
     * joined text, then deliver() fans the batch out through g_ml. */
    char full[ML_MAX_BYTES + ML_MAX_LINES + 1] = "", joined[420];
    for (int i = 0; i < ml->n; i++) {
        if (i && !ml->concat[i]) strncat(full, " ", sizeof full - strlen(full) - 1);
        strncat(full, ml->text[i], sizeof full - strlen(full) - 1);
    }
    snprintf(joined, sizeof joined, "%.*s", irc_cut(full, sizeof joined - 1), full);
    /* past what the synthetic line holds: the spam filters still see all of it (send_msg checks only `joined`) */
    if (strlen(full) >= sizeof joined && spam_check_message(srv, cl, ml->target, full, strcmp(ml->verb, "NOTICE") == 0)) { free(ml); return; }
    irc_message_t synth;
    memset(&synth, 0, sizeof synth);
    synth.command = (char *)ml->verb;
    synth.params[0] = ml->target;
    synth.params[1] = joined;
    synth.nparams = 2;
    g_ml = ml;
    send_msg(srv, cl, &synth, ml->verb, strcmp(ml->verb, "NOTICE") == 0);
    g_ml = NULL;
    free(ml);
}
void cmd_tagmsg(server_t *srv, client_t *cl, irc_message_t *msg) { send_msg(srv, cl, msg, "TAGMSG", 1); }

/* NS/NICKSERV/CS/CHANSERV/BS/BOTSERV... <text>: PRIVMSG to that service, as UnrealIRCd's services aliases: only ever to the
 * service itself, not to a user who has its nick while it is away (this is how passwords are sent), and not echoed. The client
 * sent no PRIVMSG, and an echo of one opened a private chat in The Lounge, with the password in it, where the notices then went. */
void cmd_service_alias(server_t *srv, client_t *cl, irc_message_t *msg) {
    char text[512] = "";
    for (int i = 0; i < msg->nparams; i++) {
        if (i) strncat(text, " ", sizeof text - strlen(text) - 1);
        strncat(text, msg->params[i], sizeof text - strlen(text) - 1);
    }
    irc_message_t m = *msg;
    const char c0 = msg->command[0];
    m.params[0] = (char *)(c0 == 'N' ? "NickServ" : c0 == 'M' ? "MemoServ" : c0 == 'G' ? "GroupServ" : c0 == 'H' ? "HostServ" : c0 == 'B' ? "BotServ" : "ChanServ");
    m.params[1] = text;
    m.nparams = 2;
    client_t *svc = server_find_user(srv, m.params[0]);
    if (!svc || !svc->is_service) {
        client_reply(cl, N_SERVICESDOWN, (const char *[]){m.params[0]}, 1, "Services are currently down. Please try again later.");
        return;
    }
    unsigned echo = cl->caps & CAP_ECHO_MESSAGE;
    cl->caps &= ~CAP_ECHO_MESSAGE;
    send_msg(srv, cl, &m, "PRIVMSG", 0);
    cl->caps |= echo;
}

static void whois_one(server_t *srv, client_t *cl, const char *nick) {
    client_t *target = server_find_user(srv, nick);
    if (target && !target->registered) target = NULL; /* not yet USER/welcomed -- see send_msg's dst check */
    if (!target) {
        err_no_such_nick(cl, nick);
        const char *pe[] = {nick};
        client_reply(cl, N_ENDOFWHOIS, pe, 1, "End of /WHOIS list.");
        return;
    }
    const char *p1[] = {target->nick, client_ident(target), target->host, "*"};
    client_reply(cl, N_WHOISUSER, p1, 4, target->realname);
    if ((target->umodes & UMODE_WHOISNOTE) && target != cl) { /* +W: tell the oper (on whichever server) */
        char note[400], line[520];
        snprintf(note, sizeof note, "*** Notice -- %s (%s@%s) did a /WHOIS on you", cl->nick, client_ident(cl), cl->host);
        irc_build(line, sizeof line, NULL, 0, srv->cfg.server.name, "NOTICE", (const char *[]){target->nick}, 1, note);
        if (target->remote) netsync_push(srv, target, line); else client_send(target, line);
    }

    const char *p2[] = {target->nick, netsync_server_name_shown(srv, cl, target)};
    client_reply(cl, N_WHOISSERVER, p2, 2, target->remote && target->nserver && !(srv->cfg.privacy.hide_server_name[0] && !(cl->umodes & UMODE_O)) ? target->nserver->desc : srv->cfg.server.network);

    int self_or_oper = (cl == target) || OPER_CAN(cl, OPER_PRIV_AUSPEX);
    if (target->is_service) {
        const char *p3[] = {target->nick};
        client_reply(cl, N_WHOISOPERATOR, p3, 1, "is a Network Service");
    } else if ((target->umodes & UMODE_O) && (!(target->umodes & UMODE_H) || self_or_oper)) {
        const char *p3[] = {target->nick};
        client_reply(cl, N_WHOISOPERATOR, p3, 1, "is an IRC operator");
    }
    if (target->umodes & UMODE_B) {
        const char *p3b[] = {target->nick};
        char m[200];
        snprintf(m, sizeof m, "is a Bot on %s", srv->cfg.server.network);
        client_reply(cl, N_WHOISBOT, p3b, 1, m);
    }
    if (target->umodes & UMODE_Z) {
        const char *p3z[] = {target->nick};
        client_reply(cl, N_WHOISSECURE, p3z, 1, "is using a secure connection");
    }
    if (target->certfp[0]) { /* the fingerprint is a stable identifier (same across nicks, IPs, networks): the user and auspex opers only */
        const char *pcf[] = {target->nick};
        char m[160];
        if (self_or_oper) snprintf(m, sizeof m, "has client certificate fingerprint %s", target->certfp);
        else snprintf(m, sizeof m, "is using a TLS client certificate");
        client_reply(cl, N_WHOISCERTFP, pcf, 1, m);
    }
    if (target->account[0]) {
        const char *p3a[] = {target->nick, target->account};
        client_reply(cl, N_WHOISACCOUNT, p3a, 2, "is logged in as");
    }
    if (target->is_away) {
        const char *pa[] = {target->nick};
        client_reply(cl, N_AWAY, pa, 1, target->away);
    }
    if ((strcmp(target->host, target->realhost) != 0 || strcmp(target->realhost, target->ip) != 0) && (OPER_CAN(cl, OPER_PRIV_AUSPEX) || cl == target)) {
        char m[400]; /* UnrealIRCd's wording: clients (The Lounge, KiwiIRC) parse "user@host ip" out of it and drop anything else */
        snprintf(m, sizeof m, "is connecting from %s@%s %s", client_ident(target), target->realhost, target->ip);
        const char *p3h[] = {target->nick};
        client_reply(cl, N_WHOISHOST, p3h, 1, m);
    }

    char chanbuf[1024] = "";
    size_t cp = 0;
    if (!(target->umodes & UMODE_P) || self_or_oper) {
        for (chan_node_t *n = target->channels; n; n = n->next) {
            if (channel_hidden_from(n->chan, cl)) continue;
            member_t *m = channel_find_member(n->chan, target);
            char rankch[8];
            channel_rank_prefix(m ? m->rank : 0, 0, rankch);
            char entry[80];
            snprintf(entry, sizeof entry, "%s%s%s", cp ? " " : "", rankch, n->chan->name);
            size_t el = strlen(entry);
            if (cp + el < sizeof chanbuf) { memcpy(chanbuf + cp, entry, el); cp += el; chanbuf[cp] = '\0'; }
        }
    }
    if (cp > 0) {
        const char *p4[] = {target->nick};
        client_reply(cl, N_WHOISCHANNELS, p4, 1, chanbuf);
    }

    if (!target->remote && ((!(target->umodes & UMODE_HIDEIDLE) && !srv->cfg.privacy.hide_idle) || self_or_oper)) { /* idle time lives on the user's own server */
        long idle = (long)difftime(time(NULL), target->last_msg);
        char idlebuf[32], signonbuf[32];
        snprintf(idlebuf, sizeof idlebuf, "%ld", idle);
        snprintf(signonbuf, sizeof signonbuf, "%ld", (long)target->signon_time);
        const char *p5[] = {target->nick, idlebuf, signonbuf};
        client_reply(cl, N_WHOISIDLE, p5, 3, "seconds idle, signon time");
    }

    const char *pe[] = {target->nick};
    client_reply(cl, N_ENDOFWHOIS, pe, 1, "End of /WHOIS list.");
}

void cmd_whois(server_t *srv, client_t *cl, irc_message_t *msg) {
    if (msg->nparams >= 2 && !cl->remote && !OPER_NO_AUSPEX(cl)) { /* "WHOIS <nick|server> <nick>": the user's own server answers (idle time) */
        client_t *t = server_find_user(srv, msg->params[1]);
        if (t && t->remote && !t->is_service && t->registered) {
            netsync_rquery(srv, cl, t->nserver, "WHOIS", &msg->params[1], 1);
            return;
        }
    }
    char list[600];
    snprintf(list, sizeof list, "%s", msg->params[msg->nparams - 1]);
    char *save = NULL;
    char *tok = strtok_r(list, ",", &save);
    if (!tok) client_reply(cl, N_NONICKNAMEGIVEN, NULL, 0, "No nickname given");
    while (tok) { whois_one(srv, cl, tok); tok = strtok_r(NULL, ",", &save); }
}

static void who_rank_flags(int rank, int multi, char *out) { channel_rank_prefix(rank, multi, out); }

/* Servers between the asker's and `u`'s (not while [privacy] hides which one they are on). */
static int who_hops(client_t *cl, client_t *u) {
    if (cl->srv->cfg.privacy.hide_server_name[0] && !(cl->umodes & UMODE_O)) return 0;
    return u->nserver ? u->nserver->hop : 0;
}

/* WHOX (ISUPPORT WHOX) field value for one letter -- matches commands.py's
 * _whox_value. `chan` is NULL for a bare-nick WHO with no channel context. */
static const char *whox_value(char letter, client_t *u, channel_t *chan, client_t *cl,
                               const char *token, char *scratch, size_t scratchsz) {
    switch (letter) {
    case 't': return token;
    case 'c': return chan ? chan->name : "*";
    case 'u': return client_ident(u);
    case 'i': return (OPER_CAN(cl, OPER_PRIV_AUSPEX) || u == cl) ? u->ip : "255.255.255.255";
    case 'h': return u->host;
    case 's': return netsync_server_name_shown(cl->srv, cl, u);
    case 'n': return u->nick;
    case 'f': {
        int multi = cl->caps & CAP_MULTI_PREFIX;
        member_t *m = chan ? channel_find_member(chan, u) : NULL;
        char rankch[8];
        who_rank_flags(m ? m->rank : 0, multi, rankch);
        snprintf(scratch, scratchsz, "%s%s%s%s", u->is_away ? "G" : "H", visible_oper(u, cl) ? "*" : "", (u->umodes & UMODE_B) ? "B" : "", rankch);
        return scratch;
    }
    case 'd': snprintf(scratch, scratchsz, "%d", who_hops(cl, u)); return scratch;
    case 'o': return "0"; /* oplevel: not tracked */
    case 'l': { /* idle lives on the user's own server; +I hides it as in WHOIS */
        if (u->remote || ((u->umodes & UMODE_HIDEIDLE) && u != cl && !OPER_CAN(cl, OPER_PRIV_AUSPEX))) return "0";
        snprintf(scratch, scratchsz, "%ld", (long)difftime(time(NULL), u->last_msg));
        return scratch;
    }
    case 'a': return u->account[0] ? u->account : "0";
    default: return "";
    }
}

static void send_whox_reply(client_t *cl, const char *fields, const char *token,
                             client_t *u, channel_t *chan) {
    const char *p[16];
    char scratch[16][32];
    int nscratch = 0, np = 0;
    const char *trailing = NULL;
    p[np++] = cl->nick;
    /* WHOX replies always carry the fields in this fixed order, whatever
     * order the client listed them in the request. */
    for (const char *f = "tcuihsnfdlaor"; *f && np < 16 && nscratch < 16; f++) {
        if (!strchr(fields, *f)) continue;
        if (*f == 'r') { trailing = u->realname; continue; }
        p[np++] = whox_value(*f, u, chan, cl, token, scratch[nscratch], sizeof scratch[nscratch]);
        nscratch++;
    }
    client_reply(cl, N_WHOSPCRPL, p + 1, np - 1, trailing);
}

static void send_who_classic(client_t *cl, client_t *u, channel_t *chan, int multi) {
    char rankch[8];
    member_t *m = chan ? channel_find_member(chan, u) : NULL;
    who_rank_flags(m ? m->rank : 0, multi, rankch);
    char flags[10];
    snprintf(flags, sizeof flags, "%s%s%s%s", u->is_away ? "G" : "H", visible_oper(u, cl) ? "*" : "", (u->umodes & UMODE_B) ? "B" : "", rankch);
    const char *p[] = {chan ? chan->name : "*", client_ident(u), u->host, netsync_server_name_shown(cl->srv, cl, u), u->nick, flags};
    char trailing[600];
    snprintf(trailing, sizeof trailing, "%d %s", who_hops(cl, u), u->realname);
    client_reply(cl, N_WHOREPLY, p, 6, trailing);
}

static int shares_channel(const client_t *a, const client_t *b) {
    for (const chan_node_t *x = a->channels; x; x = x->next)
        for (const chan_node_t *y = b->channels; y; y = y->next)
            if (x->chan == y->chan) return 1;
    return 0;
}

/* +i: hidden from anyone who isn't the user, an oper, or sharing a channel with them. */
int cmd_invisible_to(const client_t *u, const client_t *viewer) {
    return (u->umodes & UMODE_I) && u != viewer && !OPER_CAN(viewer, OPER_PRIV_AUSPEX) && !shares_channel(u, viewer);
}

/* The channel a WHO reply shows for `u`: the first one the asker may see, else NULL ("*"). */
static channel_t *who_channel_for(client_t *u, client_t *cl) {
    for (chan_node_t *n = u->channels; n; n = n->next)
        if (!channel_hidden_from(n->chan, cl)) return n->chan;
    return NULL;
}

/* WHO <mask>: a glob over nick, user, host, server and realname ("0" / "*" = everyone visible); opers also match the
 * real host and IP. */
static int who_mask_hit(server_t *srv, client_t *cl, client_t *u, const char *mask) {
    if (!strcmp(mask, "0") || !strcmp(mask, "*")) return 1;
    if (irc_glob_match(mask, u->nick) || irc_glob_match(mask, u->user) || irc_glob_match(mask, u->host) ||
        irc_glob_match(mask, netsync_server_name_of(srv, u)) || irc_glob_match(mask, u->realname)) return 1;
    char full[400];
    client_prefix(u, full, sizeof full);
    if (irc_glob_match(mask, full)) return 1;
    return OPER_CAN(cl, OPER_PRIV_AUSPEX) && (irc_glob_match(mask, u->realhost) || irc_ip_mask_match(mask, u->ip));
}

void cmd_who(server_t *srv, client_t *cl, irc_message_t *msg) {
    if (msg->nparams < 1 || !msg->params[0][0]) {
        const char *p[] = {"WHO"};
        client_reply(cl, N_NEEDMOREPARAMS, p, 1, "Not enough parameters");
        return;
    }
    const char *target = msg->params[0];
    int multi = cl->caps & CAP_MULTI_PREFIX;

    /* Second parameter: "[flags][%fields[,token]]" -- flag 'o' keeps only opers, %... is WHOX. */
    const char *whox_fields = NULL;
    char whox_token[64] = "";
    char fieldbuf[32];
    const char *pct = msg->nparams > 1 ? strchr(msg->params[1], '%') : NULL;
    int opers_only = msg->nparams > 1 && memchr(msg->params[1], 'o', pct ? (size_t)(pct - msg->params[1]) : strlen(msg->params[1])) != NULL;
    if (pct) {
        char *comma = strchr(pct + 1, ',');
        if (comma) {
            size_t flen = (size_t)(comma - (pct + 1));
            if (flen >= sizeof fieldbuf) flen = sizeof fieldbuf - 1;
            memcpy(fieldbuf, pct + 1, flen);
            fieldbuf[flen] = '\0';
            whox_fields = fieldbuf;
            snprintf(whox_token, sizeof whox_token, "%s", comma + 1);
        } else {
            whox_fields = pct + 1;
        }
    }

    if (target[0] == '#' || target[0] == '&') {
        channel_t *chan = server_find_channel(srv, target);
        if (!chan || channel_hidden_from(chan, cl)) { /* the same answer: a secret channel must not stand out */
            const char *pe[] = {target};
            client_reply(cl, N_ENDOFWHO, pe, 1, "End of /WHO list.");
            return;
        }
        member_t *m, *tmp;
        member_t *viewer = channel_find_member(chan, cl);
        HASH_ITER(hh, chan->members, m, tmp) {
            if (!channel_member_visible(chan, m, viewer)) continue; /* +D hidden / +u audience */
            if (!viewer && cmd_invisible_to(m->client, cl)) continue; /* outsiders don't see +i members */
            if (opers_only && !visible_oper(m->client, cl)) continue;
            if (whox_fields) send_whox_reply(cl, whox_fields, whox_token, m->client, chan);
            else send_who_classic(cl, m->client, chan, multi);
        }
    } else {
        client_t *u = server_find_user(srv, target);
        if (u && !u->registered) u = NULL;
        if (u) { /* an exact nick: that user, +i or not (as WHOIS would show) */
            if (!opers_only || visible_oper(u, cl)) {
                if (whox_fields) send_whox_reply(cl, whox_fields, whox_token, u, who_channel_for(u, cl));
                else send_who_classic(cl, u, who_channel_for(u, cl), multi);
            }
        } else { /* otherwise a mask over everyone the asker may see -- one reply per user */
            client_t *it, *tmp;
            int hits = 0;
            HASH_ITER(hh, srv->users, it, tmp) {
                if (!it->registered || cmd_invisible_to(it, cl) || (opers_only && !visible_oper(it, cl))) continue;
                if (!who_mask_hit(srv, cl, it, target)) continue;
                hits++;
                if (whox_fields) send_whox_reply(cl, whox_fields, whox_token, it, who_channel_for(it, cl));
                else send_who_classic(cl, it, who_channel_for(it, cl), multi);
            }
            if (!hits && !strpbrk(target, "*?") && strcmp(target, "0") != 0) { /* looked like a nick: say so, as before */
                const char *p[] = {target};
                client_reply(cl, N_NOSUCHNICK, p, 1, "No such nick/channel");
            }
        }
    }
    const char *pe[] = {target};
    client_reply(cl, N_ENDOFWHO, pe, 1, "End of /WHO list.");
}

/* IRCv3 away-notify: tell channel-mates that negotiated it, at most once
 * each even if `cl` shares several channels with them. */
static void broadcast_away(server_t *srv, client_t *cl) {
    char prefix[320];
    client_prefix(cl, prefix, sizeof prefix);
    char line[500];
    irc_build(line, sizeof line, NULL, 0, prefix, "AWAY", NULL, 0, cl->is_away ? cl->away : NULL);
    server_send_common_channels(srv, cl, line, CAP_AWAY_NOTIFY);
    server_monitor_extend(srv, cl, line, CAP_AWAY_NOTIFY);
}

void cmd_away_changed(server_t *srv, client_t *cl) {
    broadcast_away(srv, cl);
    netsync_user_away(srv, cl);
}

void cmd_away(server_t *srv, client_t *cl, irc_message_t *msg) {
    if (msg->nparams > 1) irc_join_params(msg, 0);
    if (!cl->registered) { /* draft/pre-away: set the status quietly before registration finishes */
        if (!(cl->caps & CAP_PRE_AWAY)) { err_not_registered(cl); return; }
        if (msg->nparams < 1 || msg->params[0][0] == '\0' || strcmp(msg->params[0], "*") == 0) { cl->is_away = 0; cl->away[0] = '\0'; }
        else { cl->is_away = 1; snprintf(cl->away, sizeof cl->away, "%.*s", irc_cut(msg->params[msg->nparams - 1], (size_t)srv->cfg.limits.away_length), msg->params[msg->nparams - 1]); }
        return;
    }
    if (msg->nparams < 1 || msg->params[0][0] == '\0') {
        cl->is_away = 0;
        cl->away[0] = '\0';
        client_reply(cl, N_UNAWAY, NULL, 0, "You are no longer marked as being away");
    } else {
        if (spam_check_text(srv, cl, SPAM_T_AWAY, msg->params[msg->nparams - 1])) return;
        cl->is_away = 1;
        snprintf(cl->away, sizeof cl->away, "%.*s", irc_cut(msg->params[msg->nparams - 1], (size_t)srv->cfg.limits.away_length), msg->params[msg->nparams - 1]);
        client_reply(cl, N_NOWAWAY, NULL, 0, "You have been marked as being away");
    }
    broadcast_away(srv, cl);
    netsync_user_away(srv, cl);
}

void cmd_whowas(server_t *srv, client_t *cl, irc_message_t *msg) {
    const char *nick = msg->params[0];
    int count = (msg->nparams > 1 && isdigit((unsigned char)msg->params[1][0])) ? atoi(msg->params[1]) : -1;
    int shown = 0;
    /* newest first, matching upstream's reversed(server.whowas) */
    for (int i = 0; i < srv->whowas_count; i++) {
        int idx = ((srv->whowas_head - 1 - i) % srv->cfg.limits.whowas_entries + srv->cfg.limits.whowas_entries) % srv->cfg.limits.whowas_entries;
        whowas_entry_t *w = &srv->whowas[idx];
        if (strcasecmp(w->nick, nick) != 0) continue;
        const char *p[] = {w->nick, w->user, w->host, "*"};
        client_reply(cl, N_WHOWASUSER, p, 4, w->realname);
        /* the address behind a cloak, vhost or hostname is for auspex opers, as in WHOIS */
        if (w->ip[0] && (OPER_CAN(cl, OPER_PRIV_AUSPEX) || !strcmp(w->host, w->ip)))
            client_reply(cl, N_WHOISACTUALLY, (const char *[]){w->nick, w->ip}, 2, "actually using host");
        if (w->account[0]) client_reply(cl, N_WHOISACCOUNT, (const char *[]){w->nick, w->account}, 2, "was logged in as");
        const char *hidden = srv->cfg.privacy.hide_server_name;
        char when[64];
        struct tm tmv;
        gmtime_r(&w->when, &tmv);
        strftime(when, sizeof when, "%a %b %d %H:%M:%S %Y UTC", &tmv);
        client_reply(cl, N_WHOISSERVER, (const char *[]){w->nick, hidden[0] && !(cl->umodes & UMODE_O) ? hidden : w->server}, 2, when);
        shown++;
        if (count > 0 && shown >= count) break;
    }
    if (!shown) {
        const char *p[] = {nick};
        client_reply(cl, N_WASNOSUCHNICK, p, 1, "There was no such nickname");
    }
    const char *pe[] = {nick};
    client_reply(cl, N_ENDOFWHOWAS, pe, 1, "End of WHOWAS");
}

void cmd_setname(server_t *srv, client_t *cl, irc_message_t *msg) {
    irc_join_params(msg, 0);
    if (!msg->params[0][0]) { err_need_more_params(cl, "SETNAME"); return; }
    if (strlen(msg->params[0]) > SETNAME_MAX) { /* IRCv3 setname: refuse rather than cut it short */
        if (cl->caps & CAP_STANDARD_REPLIES) {
            char line[500];
            const char *p[] = {"SETNAME", "INVALID_REALNAME"};
            irc_build(line, sizeof line, NULL, 0, srv->cfg.server.name, "FAIL", p, 2, "Your realname is too long");
            client_send(cl, line);
        } else {
            char note[96];
            snprintf(note, sizeof note, "Your realname is too long (the limit is %d)", SETNAME_MAX);
            notice_self(srv, cl, note);
        }
        return;
    }
    user_set_realname(srv, cl, msg->params[0]);
}

/* A local user's realname, announced with IRCv3 SETNAME to them, their channel-mates and the network. SETNAME and CHGNAME. */
void user_set_realname(server_t *srv, client_t *cl, const char *name) {
    snprintf(cl->realname, sizeof cl->realname, "%.*s", irc_cut(name, SETNAME_MAX), name);

    char prefix[320];
    client_prefix(cl, prefix, sizeof prefix);
    char line[500];
    irc_build(line, sizeof line, NULL, 0, prefix, "SETNAME", NULL, 0, cl->realname);

    if (cl->caps & CAP_SETNAME) client_send(cl, line);
    server_send_common_channels(srv, cl, line, CAP_SETNAME);
    server_monitor_extend(srv, cl, line, CAP_SETNAME);
    netsync_user_setname(srv, cl);
}

/* Registered user by nick -- a connection that has only sent NICK must not
 * show up as online (PRIVMSG/WHOIS already filter these out). */
static client_t *find_registered(server_t *srv, const char *nick) {
    client_t *u = server_find_user(srv, nick);
    return (u && u->registered) ? u : NULL;
}

/* Calls fn for every space-separated nick across all parameters, so both
 * "ISON a b c" and "ISON :a b c" work. */
static void each_nick(irc_message_t *msg, int max, void (*fn)(const char *nick, void *ctx), void *ctx) {
    int n = 0;
    for (int i = 0; i < msg->nparams; i++) {
        char buf[600];
        snprintf(buf, sizeof buf, "%s", msg->params[i]);
        char *save = NULL;
        for (char *t = strtok_r(buf, " ", &save); t; t = strtok_r(NULL, " ", &save)) {
            if (max && n >= max) return;
            n++;
            fn(t, ctx);
        }
    }
}

typedef struct { server_t *srv; client_t *cl; char out[500]; } nick_scan_t;

static void userhost_one(const char *nick, void *ctx) {
    nick_scan_t *sc = ctx;
    client_t *u = find_registered(sc->srv, nick);
    if (!u) return;
    char entry[300];
    snprintf(entry, sizeof entry, "%s%s%s=%c%s@%s", sc->out[0] ? " " : "", u->nick,
             visible_oper(u, sc->cl) ? "*" : "", u->is_away ? '-' : '+', client_ident(u), u->host);
    strncat(sc->out, entry, sizeof sc->out - strlen(sc->out) - 1);
}

void cmd_userhost(server_t *srv, client_t *cl, irc_message_t *msg) {
    nick_scan_t sc = {.srv = srv, .cl = cl};
    each_nick(msg, 5, userhost_one, &sc);
    client_reply(cl, N_USERHOST, NULL, 0, sc.out);
}

/* USERIP (oper-only): like USERHOST but with the real IP -- for abuse handling. */
static void userip_one(const char *nick, void *ctx) {
    nick_scan_t *sc = ctx;
    client_t *u = find_registered(sc->srv, nick);
    if (!u) return;
    char entry[300];
    snprintf(entry, sizeof entry, "%s%s%s=%c%s@%s", sc->out[0] ? " " : "", u->nick,
             (u->umodes & UMODE_O) ? "*" : "", u->is_away ? '-' : '+', client_ident(u), u->ip);
    strncat(sc->out, entry, sizeof sc->out - strlen(sc->out) - 1);
}

void cmd_userip(server_t *srv, client_t *cl, irc_message_t *msg) {
    nick_scan_t sc = {.srv = srv, .cl = cl};
    each_nick(msg, 5, userip_one, &sc);
    client_reply(cl, N_USERIP, NULL, 0, sc.out);
}

static void ison_one(const char *nick, void *ctx) {
    nick_scan_t *sc = ctx;
    if (!find_registered(sc->srv, nick)) return;
    if (sc->out[0]) strncat(sc->out, " ", sizeof sc->out - strlen(sc->out) - 1);
    strncat(sc->out, nick, sizeof sc->out - strlen(sc->out) - 1);
}

void cmd_ison(server_t *srv, client_t *cl, irc_message_t *msg) {
    nick_scan_t sc = {.srv = srv, .cl = cl};
    each_nick(msg, 0, ison_one, &sc);
    client_reply(cl, N_ISON, NULL, 0, sc.out);
}


/* Appends `item` to a comma-separated MONITOR reply, first sending what's there if it would push the line past 512. */
static void mon_append(client_t *cl, const char *code, char *buf, size_t bufsz, const char *item) {
    size_t l = strlen(buf), il = strlen(item);
    if (l && l + 1 + il > 400) { client_reply(cl, code, NULL, 0, buf); buf[0] = '\0'; l = 0; }
    snprintf(buf + l, bufsz - l, "%s%s", l ? "," : "", item);
}

static void monitor_discard(client_t *cl, const char *cf) {
    for (int i = 0; i < cl->n_monitor; i++) {
        if (strcmp(cl->monitor[i], cf) == 0) {
            server_watch_index_del(cl->srv, 0, cl, cf);
            memmove(cl->monitor[i], cl->monitor[i + 1], (size_t)(cl->n_monitor - i - 1) * sizeof cl->monitor[0]);
            cl->n_monitor--;
            return;
        }
    }
}

static void monitor_impl(server_t *srv, client_t *cl, irc_message_t *msg) {
    char sub[8];
    snprintf(sub, sizeof sub, "%s", msg->params[0]);
    for (char *c = sub; *c; c++) *c = (char)toupper((unsigned char)*c);

    if (strcmp(sub, "+") == 0 || strcmp(sub, "-") == 0) {
        if (msg->nparams < 2) { err_need_more_params(cl, "MONITOR"); return; }
        char targets[600];
        snprintf(targets, sizeof targets, "%s", msg->params[1]);
        char *save = NULL;
        if (strcmp(sub, "-") == 0) {
            for (char *t = strtok_r(targets, ",", &save); t; t = strtok_r(NULL, ",", &save)) {
                char cf[NICKLEN]; irc_casefold(cf, sizeof cf, t);
                monitor_discard(cl, cf);
            }
            return;
        }
        char online[600] = "", offline[600] = "";
        for (char *t = strtok_r(targets, ",", &save); t; t = strtok_r(NULL, ",", &save)) {
            if (cl->n_monitor >= srv->cfg.limits.monitor_entries) {
                char nbuf[8]; snprintf(nbuf, sizeof nbuf, "%d", srv->cfg.limits.monitor_entries);
                const char *p[] = {nbuf, t};
                client_reply(cl, N_MONLISTFULL, p, 2, "Monitor list is full");
                break;
            }
            char cf[NICKLEN]; irc_casefold(cf, sizeof cf, t);
            int dup = 0;
            for (int i = 0; i < cl->n_monitor; i++) if (strcmp(cl->monitor[i], cf) == 0) { dup = 1; break; }
            if (!dup) {
                char (*nl)[NICKLEN] = client_list_grow(cl->monitor, cl->n_monitor, sizeof *nl);
                if (nl) {
                    cl->monitor = nl;
                    snprintf(cl->monitor[cl->n_monitor], NICKLEN, "%s", cf);
                    cl->n_monitor++;
                    server_watch_index_add(srv, 0, cl, cf);
                }
            }
            client_t *u = find_registered(srv, t);
            if (u) { char pfx[320]; client_prefix(u, pfx, sizeof pfx); mon_append(cl, N_MONONLINE, online, sizeof online, pfx); metadata_send(cl, u); }
            else mon_append(cl, N_MONOFFLINE, offline, sizeof offline, t);
        }
        if (online[0]) client_reply(cl, N_MONONLINE, NULL, 0, online);
        if (offline[0]) client_reply(cl, N_MONOFFLINE, NULL, 0, offline);
    } else if (strcmp(sub, "C") == 0) {
        for (int i = 0; i < cl->n_monitor; i++) server_watch_index_del(srv, 0, cl, cl->monitor[i]);
        cl->n_monitor = 0;
    } else if (strcmp(sub, "L") == 0) {
        if (cl->n_monitor > 0) {
            char out[600] = "";
            for (int i = 0; i < cl->n_monitor; i++) mon_append(cl, N_MONLIST, out, sizeof out, cl->monitor[i]);
            client_reply(cl, N_MONLIST, NULL, 0, out);
        }
        client_reply(cl, N_ENDOFMONLIST, NULL, 0, "End of MONITOR list");
    } else if (strcmp(sub, "S") == 0) {
        char online[600] = "", offline[600] = "";
        for (int i = 0; i < cl->n_monitor; i++) {
            client_t *u = find_registered(srv, cl->monitor[i]);
            if (u) { char pfx[320]; client_prefix(u, pfx, sizeof pfx); mon_append(cl, N_MONONLINE, online, sizeof online, pfx); }
            else mon_append(cl, N_MONOFFLINE, offline, sizeof offline, cl->monitor[i]);
        }
        if (online[0]) client_reply(cl, N_MONONLINE, NULL, 0, online);
        if (offline[0]) client_reply(cl, N_MONOFFLINE, NULL, 0, offline);
    }
}

#define MAX_WATCH 128

static void watch_discard(client_t *cl, const char *cf) {
    for (int i = 0; i < cl->n_watch; i++) {
        if (strcmp(cl->watch[i], cf) == 0) {
            server_watch_index_del(cl->srv, 1, cl, cf);
            memmove(cl->watch[i], cl->watch[i + 1], (size_t)(cl->n_watch - i - 1) * sizeof cl->watch[0]);
            cl->n_watch--;
            return;
        }
    }
}

/* Legacy pre-MONITOR watch list: unlike MONITOR's single comma-separated
 * argument, each WATCH parameter is its own +nick/-nick token (or a bare
 * C/L/S letter), and a single command line may mix several of these. */
static void watch_impl(server_t *srv, client_t *cl, irc_message_t *msg) {
    for (int pi = 0; pi < msg->nparams; pi++) {
        const char *tok = msg->params[pi];
        if (tok[0] == '+' || tok[0] == '-') {
            char cf[NICKLEN]; irc_casefold(cf, sizeof cf, tok + 1);
            if (!cf[0]) continue;
            if (tok[0] == '-') {
                watch_discard(cl, cf);
                const char *p[] = {tok + 1, "*", "*", "0"};
                client_reply(cl, N_WATCHOFF, p, 4, "stopped watching");
                continue;
            }
            int dup = 0;
            for (int i = 0; i < cl->n_watch; i++) if (strcmp(cl->watch[i], cf) == 0) { dup = 1; break; }
            if (!dup) {
                if (cl->n_watch >= MAX_WATCH) continue;
                char (*nl)[NICKLEN] = client_list_grow(cl->watch, cl->n_watch, sizeof *nl);
                if (!nl) continue;
                cl->watch = nl;
                snprintf(cl->watch[cl->n_watch], NICKLEN, "%s", cf);
                cl->n_watch++;
                server_watch_index_add(srv, 1, cl, cf);
            }
            client_t *u = find_registered(srv, tok + 1);
            char timebuf[32];
            if (u) {
                snprintf(timebuf, sizeof timebuf, "%ld", (long)u->signon_time);
                const char *p[] = {u->nick, client_ident(u), u->host, timebuf};
                client_reply(cl, N_NOWON, p, 4, "is online");
            } else {
                snprintf(timebuf, sizeof timebuf, "%ld", 0L);
                const char *p[] = {tok + 1, "*", "*", timebuf};
                client_reply(cl, N_NOWOFF, p, 4, "is offline");
            }
        } else if (strcasecmp(tok, "C") == 0) {
            for (int i = 0; i < cl->n_watch; i++) server_watch_index_del(srv, 1, cl, cl->watch[i]);
            cl->n_watch = 0;
        } else if (strcasecmp(tok, "L") == 0) {
            for (int i = 0; i < cl->n_watch; i++) { /* "l": who is online; "L": everyone */
                client_t *u = find_registered(srv, cl->watch[i]);
                char timebuf[32];
                if (u) {
                    snprintf(timebuf, sizeof timebuf, "%ld", (long)u->signon_time);
                    const char *p[] = {u->nick, client_ident(u), u->host, timebuf};
                    client_reply(cl, N_NOWON, p, 4, "is online");
                } else if (tok[0] == 'L') {
                    const char *p[] = {cl->watch[i], "*", "*", "0"};
                    client_reply(cl, N_NOWOFF, p, 4, "is offline");
                }
            }
            client_reply(cl, N_ENDOFWATCHLIST, NULL, 0, tok[0] == 'L' ? "End of WATCH L" : "End of WATCH l");
        } else if (strcasecmp(tok, "S") == 0) {
            char msgbuf[64]; snprintf(msgbuf, sizeof msgbuf, "You have %d and are on %d WATCH entries", cl->n_watch, server_watch_index_count(srv, cl->casefold_nick));
            client_reply(cl, N_WATCHSTAT, NULL, 0, msgbuf);
            char names[420] = "";
            for (int i = 0; i < cl->n_watch; i++) {
                size_t l = strlen(names);
                if (l && l + 1 + strlen(cl->watch[i]) > 400) { client_reply(cl, N_WATCHLIST, NULL, 0, names); l = 0; }
                snprintf(names + l, sizeof names - l, "%s%s", l ? " " : "", cl->watch[i]);
            }
            if (names[0]) client_reply(cl, N_WATCHLIST, NULL, 0, names);
            client_reply(cl, N_ENDOFWATCHLIST, NULL, 0, "End of WATCH S");
        }
    }
}

/* "SILENCE +mask" back to the client: what was really added or removed, as ircu and UnrealIRCd confirm it. */
static void silence_echo(client_t *cl, char sign, const char *mask) {
    char prefix[320], arg[260], line[620];
    client_prefix(cl, prefix, sizeof prefix);
    snprintf(arg, sizeof arg, "%c%s", sign, mask);
    irc_build(line, sizeof line, NULL, 0, prefix, "SILENCE", NULL, 0, arg);
    client_send(cl, line);
}

void cmd_silence(server_t *srv, client_t *cl, irc_message_t *msg) {
    if (msg->nparams < 1) {
        for (int i = 0; i < cl->n_silence; i++) {
            const char *p[] = {cl->silence[i]};
            client_reply(cl, N_SILELIST, p, 1, NULL);
        }
        client_reply(cl, N_ENDOFSILELIST, NULL, 0, "End of SILENCE list");
        return;
    }
    for (int i = 0; i < msg->nparams; i++) {
        const char *entry = msg->params[i], *typed = entry + (entry[0] == '+' || entry[0] == '-');
        char mask[256];
        if (typed[0]) channel_normalize_mask(typed, mask, sizeof mask); /* bob, bob@host or an address, as in a ban */
        else mask[0] = '\0';
        if (entry[0] == '-') {
            for (int j = 0; j < cl->n_silence; j++) {
                if (strcasecmp(cl->silence[j], mask) == 0) {
                    memmove(cl->silence[j], cl->silence[j + 1], (size_t)(cl->n_silence - j - 1) * sizeof cl->silence[0]);
                    cl->n_silence--;
                    silence_echo(cl, '-', mask);
                    break;
                }
            }
        } else {
            int dup = !mask[0];
            for (int j = 0; j < cl->n_silence && !dup; j++) dup = strcasecmp(cl->silence[j], mask) == 0;
            if (dup) continue;
            if (cl->n_silence >= srv->cfg.limits.silence_entries) {
                client_reply(cl, N_SILELISTFULL, (const char *[]){mask}, 1, "Your silence list is full");
                continue;
            }
            char (*nl)[256] = client_list_grow(cl->silence, cl->n_silence, sizeof *nl);
            if (!nl) continue;
            cl->silence = nl;
            snprintf(cl->silence[cl->n_silence], sizeof cl->silence[0], "%s", mask);
            cl->n_silence++;
            silence_echo(cl, '+', mask);
        }
    }
    cl->silence = client_list_idle(cl->silence, cl->n_silence);
}

void cmd_glob(server_t *srv, client_t *cl, irc_message_t *msg) {
    char pattern[NICKLEN];
    irc_casefold(pattern, sizeof pattern, msg->params[0]);
    client_t *u, *tmp;
    HASH_ITER(hh, srv->users, u, tmp) {
        if (!u->registered) continue;
        char cf[NICKLEN]; irc_casefold(cf, sizeof cf, u->nick);
        if (!irc_glob_match(pattern, cf)) continue;
        if (cmd_invisible_to(u, cl)) continue;
        char flags[8];
        snprintf(flags, sizeof flags, "%s%s%s", u->is_away ? "G" : "H", visible_oper(u, cl) ? "*" : "", (u->umodes & UMODE_B) ? "B" : "");
        const char *p[] = {"*", client_ident(u), u->host, netsync_server_name_shown(srv, cl, u), u->nick, flags};
        char trailing[600];
        snprintf(trailing, sizeof trailing, "%d %s", who_hops(cl, u), u->realname);
        client_reply(cl, N_WHOREPLY, p, 6, trailing);
    }
    const char *pe[] = {msg->params[0]};
    client_reply(cl, N_ENDOFWHO, pe, 1, "End of /GLOB list.");
}

/* --- CHATHISTORY (draft/chathistory) -------------------------------------- */

static void chathistory_fail(server_t *srv, client_t *cl, const char *code, const char *ctx, const char *desc) {
    char line[1024];
    const char *p[] = {"CHATHISTORY", code, ctx};
    irc_build(line, sizeof line, NULL, 0, srv->cfg.server.name, "FAIL", p, 3, desc);
    client_send(cl, line);
}

/* Positions of a reference in a conversation (the entries this client may see, oldest first): `before` = index of the
 * first entry not strictly older than it, `after` = index of the first entry strictly newer. "msgid=X" pins both to
 * that entry; "timestamp=T" counts by time. Returns 0 on a malformed/unknown reference. */
static int history_ref(const hist_entry_t *const *v, int n, const char *ref, int *before, int *after) {
    if (strncmp(ref, "msgid=", 6) == 0) {
        for (int i = 0; i < n; i++) {
            if (strcmp(v[i]->msgid, ref + 6) == 0) { *before = i; *after = i + 1; return 1; }
        }
        return 0;
    }
    if (strncmp(ref, "timestamp=", 10) == 0) {
        long long ms = irc_parse_iso8601_ms(ref + 10);
        if (ms < 0) return 0;
        int bi = 0, ai = 0;
        for (int i = 0; i < n; i++) {
            long long e = v[i]->ms;
            if (e < ms) bi++;
            if (e <= ms) ai++;
        }
        *before = bi; *after = ai;
        return 1;
    }
    return 0;
}

static int hist_is_message(const hist_entry_t *e) { return !strcmp(e->verb, "PRIVMSG") || !strcmp(e->verb, "NOTICE"); }

#define CHATHISTORY_MAX 100

/* Sends "BATCH +id <type> [arg]" and returns the batch id (static, valid until the next call). */
const char *batch_open(server_t *srv, client_t *cl, const char *type, const char *arg) {
    static unsigned long seq = 0;
    static char bid[24];
    char start[40], line[300];
    snprintf(bid, sizeof bid, "ch%lu", ++seq);
    snprintf(start, sizeof start, "+%s", bid);
    const char *bp[] = {start, type, arg};
    irc_build(line, sizeof line, NULL, 0, srv->cfg.server.name, "BATCH", bp, arg ? 3 : 2, NULL);
    client_send(cl, line);
    return bid;
}

void batch_close(server_t *srv, client_t *cl, const char *bid) {
    char end[40], line[200];
    snprintf(end, sizeof end, "-%s", bid);
    const char *ep[] = {end};
    irc_build(line, sizeof line, NULL, 0, srv->cfg.server.name, "BATCH", ep, 1, NULL);
    client_send(cl, line);
}

/* One stored multiline message (lines split by '\n', concat fragments by '\r'), inside the chathistory batch: a nested
 * draft/multiline batch for clients that have it, else each line as its own message (concat fragments glued, as
 * deliver_ml does live); only the first carries the msgid. `tags` are the entry's batch/time/msgid/account tags. */
static void replay_multiline(server_t *srv, client_t *cl, const hist_entry_t *e, const irc_tag_t *tags, int nt, const char *target) {
    const char *tp[] = {target};
    char line[1100], frag[420];
    if ((cl->caps & CAP_MULTILINE) && (cl->caps & CAP_BATCH)) {
        static unsigned long seq = 0;
        char bid[24], plus[28], minus[28];
        snprintf(bid, sizeof bid, "hml%lu", ++seq);
        snprintf(plus, sizeof plus, "+%s", bid);
        snprintf(minus, sizeof minus, "-%s", bid);
        const char *bp[] = {plus, "draft/multiline", target};
        irc_build(line, sizeof line, tags, nt, e->sender, "BATCH", bp, 3, NULL);
        client_send(cl, line);
        for (const char *p = e->text, *sep = "\n"; ; ) {
            size_t l = strcspn(p, "\n\r");
            snprintf(frag, sizeof frag, "%.*s", (int)l, p);
            irc_tag_t lt[3] = {{"batch", bid}, {"draft/multiline-concat", ""}};
            irc_build(line, sizeof line, lt, *sep == '\r' ? 2 : 1, e->sender, e->verb, tp, 1, frag);
            client_send(cl, line);
            if (!p[l]) break;
            sep = p + l, p += l + 1;
        }
        const char *ep[] = {minus};
        irc_build(line, sizeof line, NULL, 0, e->sender, "BATCH", ep, 1, NULL);
        client_send(cl, line);
        return;
    }
    irc_tag_t rest[4];
    int nr = 0;
    for (int i = 0; i < nt; i++) if (strcmp(tags[i].key, "msgid")) rest[nr++] = tags[i];
    int first = 1;
    for (const char *p = e->text; ; ) {
        char txt[420]; /* one message, as deliver_ml sends it live: up to the next new line, fragments glued while they fit */
        size_t n = 0, l;
        for (;; p += l + 1) {
            l = strcspn(p, "\n\r");
            if (n && n + l > (size_t)srv->cfg.messages.max_message_length) break;
            n += (size_t)snprintf(txt + n, sizeof txt - n, "%.*s", (int)l, p);
            if (p[l] != '\r') { p += l; break; }
        }
        irc_build(line, sizeof line, first ? tags : rest, first ? nt : nr, e->sender, e->verb, tp, 1, txt);
        client_send(cl, line);
        first = 0;
        if (!*p) break;
        if (*p == '\n') p++;
    }
}

/* When the account `cl` is logged in to was registered (services say it with the login), in ms; 0 = not known. Private messages from
 * before that belong to an earlier account of the same name, dropped or renamed: nobody who takes the name gets to read them. */
static long long account_since_ms(const client_t *cl) {
    return strcasecmp(cl->acct_created_for, cl->account) == 0 ? (long long)cl->acct_created * 1000 : 0;
}

/* CHATHISTORY TARGETS <ts> <ts> <limit>: conversations (channels you are in, DM partners) with their newest message
 * time inside the window, newest first. */
static void chathistory_targets(server_t *srv, client_t *cl, irc_message_t *msg) {
    long long t1 = msg->nparams > 1 && strncmp(msg->params[1], "timestamp=", 10) == 0 ? irc_parse_iso8601_ms(msg->params[1] + 10) : -1;
    long long t2 = msg->nparams > 2 && strncmp(msg->params[2], "timestamp=", 10) == 0 ? irc_parse_iso8601_ms(msg->params[2] + 10) : -1;
    int limit = msg->nparams > 3 ? atoi(msg->params[3]) : 0;
    if (t1 < 0 || t2 < 0 || limit < 1) { chathistory_fail(srv, cl, "INVALID_PARAMS", "TARGETS", "Invalid timestamps or limit"); return; }
    if (limit > CHATHISTORY_MAX) limit = CHATHISTORY_MAX;
    long long lo = t1 < t2 ? t1 : t2, hi = t1 < t2 ? t2 : t1;
    typedef struct { char name[72]; long long ms; } tgt_t;
    tgt_t found[CHATHISTORY_MAX * 2];
    int nf = 0;
    for (chan_node_t *n = cl->channels; n && nf < CHATHISTORY_MAX * 2; n = n->next) {
        char key[160];
        history_key_channel(key, sizeof key, n->chan->name);
        hist_buf_t *b = history_get(srv, key);
        if (b && b->n && b->last_ms >= lo && b->last_ms <= hi) { snprintf(found[nf].name, sizeof found[nf].name, "%s", n->chan->name); found[nf++].ms = b->last_ms; }
    }
    if (cl->account[0]) {
        char mine[72];
        irc_casefold(mine, sizeof mine, cl->account);
        long long since = account_since_ms(cl);
        hist_buf_t *b, *tmp;
        HASH_ITER(hh, srv->history, b, tmp) {
            if (!history_key_is_dm(b->key) || !b->n || b->last_ms < lo || b->last_ms > hi || nf >= CHATHISTORY_MAX * 2 || b->last_ms < since) continue;
            char k[160], *a = k + 1, *sep;
            snprintf(k, sizeof k, "%s", b->key);
            sep = strchr(a, '\x01');
            if (!sep) continue;
            *sep = '\0';
            const char *other = strcmp(a, mine) == 0 ? sep + 1 : strcmp(sep + 1, mine) == 0 ? a : NULL;
            if (!other) continue;
            snprintf(found[nf].name, sizeof found[nf].name, "%s", other);
            found[nf++].ms = b->last_ms;
        }
    }
    for (int i = 0; i < nf; i++) /* newest first */
        for (int j = i + 1; j < nf; j++)
            if (found[j].ms > found[i].ms) { tgt_t t = found[i]; found[i] = found[j]; found[j] = t; }
    const char *bid = batch_open(srv, cl, "draft/chathistory-targets", NULL);
    for (int i = 0; i < nf && i < limit; i++) {
        char ts[40], line[300], val[48];
        irc_iso8601_from_ms(ts, sizeof ts, found[i].ms);
        snprintf(val, sizeof val, "timestamp=%s", ts);
        irc_tag_t bt = {"batch", bid};
        const char *p[] = {"TARGETS", found[i].name, val};
        irc_build(line, sizeof line, &bt, 1, srv->cfg.server.name, "CHATHISTORY", p, 3, NULL);
        client_send(cl, line);
    }
    batch_close(srv, cl, bid);
}

void cmd_chathistory(server_t *srv, client_t *cl, irc_message_t *msg) {
    if (srv->cfg.messages.history_size <= 0) { chathistory_fail(srv, cl, "INVALID", "*", "Chat history is off on this server"); return; }
    if (!(cl->caps & CAP_CHATHISTORY) || !(cl->caps & CAP_BATCH)) { chathistory_fail(srv, cl, "INVALID", "*", "Negotiate batch and draft/chathistory first"); return; }
    const char *sub = msg->params[0];
    if (strcasecmp(sub, "TARGETS") == 0) { chathistory_targets(srv, cl, msg); return; }
    int nneed = strcasecmp(sub, "BETWEEN") == 0 ? 5 : 4; /* sub target ref [ref2] limit */
    if (msg->nparams < nneed) { chathistory_fail(srv, cl, "INVALID_PARAMS", sub, "Missing parameters"); return; }
    const char *target = msg->params[1];

    /* Which conversation? A channel you are in (or any, as an oper), or a private chat with another account. */
    char key[160];
    const hist_buf_t *b = NULL;
    const char *shown = target;
    if (target[0] == '#') {
        channel_t *chan = server_find_channel(srv, target);
        if (!chan || !(channel_find_member(chan, cl) || OPER_CAN(cl, OPER_PRIV_AUSPEX))) {
            chathistory_fail(srv, cl, "INVALID_TARGET", target, "Messages could not be retrieved"); /* same answer for "no such" and "not on it" */
            return;
        }
        history_key_channel(key, sizeof key, chan->name);
        shown = chan->name;
    } else {
        if (!cl->account[0] || !srv->cfg.messages.history_dm) { chathistory_fail(srv, cl, "INVALID_TARGET", target, "Messages could not be retrieved"); return; }
        client_t *other = server_find_user(srv, target);
        /* offline: the target is taken as an account name (accounts live in services; an unknown one just has no history) */
        const char *oacct = (other && other->registered && other->account[0]) ? other->account : target;
        history_key_dm(key, sizeof key, cl->account, oacct);
    }
    b = history_get(srv, key);
    static const hist_buf_t empty = {0};
    if (!b) b = &empty;

    int limit = atoi(msg->params[nneed - 1]);
    if (limit < 1) { chathistory_fail(srv, cl, "INVALID_PARAMS", sub, "Invalid limit"); return; }
    if (limit > CHATHISTORY_MAX) limit = CHATHISTORY_MAX;
    /* draft/event-playback: without it, only PRIVMSG/NOTICE exist as far as this client is concerned (paging included) */
    const hist_entry_t *view[HIST_MAX_SIZE];
    int n = 0, playback = (cl->caps & CAP_EVENT_PLAYBACK) != 0;
    long long since = target[0] == '#' ? 0 : account_since_ms(cl);
    for (int i = 0; i < b->n && n < HIST_MAX_SIZE; i++) {
        const hist_entry_t *e = hist_buf_at(b, i);
        if (e->ms < since) continue;
        if (playback || hist_is_message(e)) view[n++] = e;
    }
    int lo = 0, hi = n;
    int b1 = 0, a1 = 0, b2 = 0, a2 = 0;
    const char *ref = msg->params[2];
    int is_star = strcmp(ref, "*") == 0;
    if (strcasecmp(sub, "LATEST") == 0) {
        if (!is_star && !history_ref(view, n, ref, &b1, &a1)) { chathistory_fail(srv, cl, "INVALID_PARAMS", ref, "Invalid reference"); return; }
        lo = is_star ? 0 : a1;
        if (n - lo > limit) lo = n - limit;
    } else if (strcasecmp(sub, "BEFORE") == 0) {
        if (!history_ref(view, n, ref, &b1, &a1)) { chathistory_fail(srv, cl, "INVALID_PARAMS", ref, "Invalid reference"); return; }
        hi = b1; lo = hi - limit < 0 ? 0 : hi - limit;
    } else if (strcasecmp(sub, "AFTER") == 0) {
        if (!history_ref(view, n, ref, &b1, &a1)) { chathistory_fail(srv, cl, "INVALID_PARAMS", ref, "Invalid reference"); return; }
        lo = a1; hi = lo + limit > n ? n : lo + limit;
    } else if (strcasecmp(sub, "AROUND") == 0) {
        if (!history_ref(view, n, ref, &b1, &a1)) { chathistory_fail(srv, cl, "INVALID_PARAMS", ref, "Invalid reference"); return; }
        int half = limit / 2;
        lo = b1 - half < 0 ? 0 : b1 - half;
        hi = b1 + (limit - half) > n ? n : b1 + (limit - half);
    } else if (strcasecmp(sub, "BETWEEN") == 0) {
        if (!history_ref(view, n, ref, &b1, &a1) || !history_ref(view, n, msg->params[3], &b2, &a2)) {
            chathistory_fail(srv, cl, "INVALID_PARAMS", sub, "Invalid reference"); return;
        }
        if (b1 > b2) { int t = a1; a1 = a2; a2 = t; t = b1; b1 = b2; b2 = t; } /* either order */
        lo = a1; hi = b2;
        if (hi - lo > limit) hi = lo + limit;
    } else {
        chathistory_fail(srv, cl, "INVALID_PARAMS", sub, "Unknown subcommand");
        return;
    }
    if (hi < lo) hi = lo;

    const char *bid = batch_open(srv, cl, "chathistory", shown);
    char line[1100];
    for (int i = lo; i < hi; i++) {
        const hist_entry_t *e = view[i];
        char ts[40];
        irc_iso8601_from_ms(ts, sizeof ts, e->ms);
        irc_tag_t tags[4];
        int nt = 0;
        tags[nt++] = (irc_tag_t){"batch", bid};
        tags[nt++] = (irc_tag_t){"time", ts};
        tags[nt++] = (irc_tag_t){"msgid", e->msgid};
        if (e->account[0] && (cl->caps & CAP_ACCOUNT_TAG)) tags[nt++] = (irc_tag_t){"account", e->account};
        const char *mp[] = {target[0] == '#' ? shown : e->target};
        if (hist_is_message(e) && strpbrk(e->text, "\n\r")) { /* a multiline batch: see ml_hist_text */
            replay_multiline(srv, cl, e, tags, nt, mp[0]);
            continue;
        } else if (hist_is_message(e)) {
            irc_build(line, sizeof line, tags, nt, e->sender, e->verb, mp, 1, e->text);
        } else if (!strcmp(e->verb, "TAGMSG")) { /* text holds its client tags, already escaped: spliced into the tag section */
            if (!(cl->caps & CAP_MESSAGE_TAGS)) continue;
            char base[700];
            irc_build(base, sizeof base, tags, nt, e->sender, "TAGMSG", mp, 1, NULL);
            char *sp = strchr(base, ' ');
            if (!sp) continue;
            snprintf(line, sizeof line, "%.*s;%s%s", (int)(sp - base), base, e->text, sp);
        } else { /* JOIN/PART/QUIT/KICK/MODE/TOPIC/NICK: text holds the event's parameters as they were sent */
            char base[700];
            irc_build(base, sizeof base, tags, nt, e->sender, e->verb, NULL, 0, NULL);
            snprintf(line, sizeof line, "%s%s%s", base, e->text[0] ? " " : "", e->text);
        }
        client_send(cl, line);
    }
    batch_close(srv, cl, bid);
}

/* srv->n_watchers counts clients with a non-empty MONITOR/WATCH list, so
 * server_monitor_notify/server_watch_notify can return at once (they otherwise
 * walk every connection on every connect, quit and nick change). */
static void refresh_watcher_flag(server_t *srv, client_t *cl) {
    int now = cl->n_monitor > 0 || cl->n_watch > 0;
    if (now != cl->is_watcher) { srv->n_watchers += now ? 1 : -1; cl->is_watcher = now; }
}

void cmd_monitor(server_t *srv, client_t *cl, irc_message_t *msg) {
    monitor_impl(srv, cl, msg);
    cl->monitor = client_list_idle(cl->monitor, cl->n_monitor);
    refresh_watcher_flag(srv, cl);
}
void cmd_watch(server_t *srv, client_t *cl, irc_message_t *msg) {
    watch_impl(srv, cl, msg);
    cl->watch = client_list_idle(cl->watch, cl->n_watch);
    refresh_watcher_flag(srv, cl);
}

/* ACCEPT [nick[,nick...]] -- caller-ID (+g) allow list. "-nick" removes, "*" or no argument lists. */
void cmd_accept(server_t *srv, client_t *cl, irc_message_t *msg) {
    char list[400];
    snprintf(list, sizeof list, "%s", msg->nparams > 0 ? msg->params[0] : "*");
    for (int i = 0; i < cl->n_accept; i++) { /* an entry is the person (client.h): it goes by the nick they have now */
        client_t *who = cl->accept[i].conn_id ? server_find_by_conn_id(srv, cl->accept[i].conn_id) : NULL;
        if (who) irc_casefold(cl->accept[i].nick, NICKLEN, who->nick);
    }
    char *save = NULL;
    for (char *tok = strtok_r(list, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
        if (strcmp(tok, "*") == 0) {
            for (int i = 0; i < cl->n_accept; i++) {
                const char *p[] = {cl->accept[i].nick};
                client_reply(cl, N_ACCEPTLIST, p, 1, NULL);
            }
            client_reply(cl, N_ENDOFACCEPT, NULL, 0, "End of /ACCEPT list");
            continue;
        }
        int del = tok[0] == '-';
        const char *nick = del ? tok + 1 : tok;
        if (!irc_valid_nick(nick, NICKLEN - 1)) { const char *p[] = {nick}; client_reply(cl, N_ERRONEUSNICKNAME, p, 1, "Erroneous nickname"); continue; }
        char cf[NICKLEN];
        irc_casefold(cf, sizeof cf, nick);
        int at = -1;
        for (int i = 0; i < cl->n_accept; i++) if (strcmp(cl->accept[i].nick, cf) == 0) { at = i; break; }
        if (del) {
            if (at < 0) { client_reply(cl, N_ACCEPTNOT, (const char *[]){nick}, 1, "is not on your accept list"); continue; }
            memmove(&cl->accept[at], &cl->accept[at + 1], (size_t)(cl->n_accept - at - 1) * sizeof cl->accept[0]);
            cl->n_accept--;
        } else {
            if (at >= 0) { client_reply(cl, N_ACCEPTEXIST, (const char *[]){nick}, 1, "is already on your accept list"); continue; }
            if (cl->n_accept >= MAX_ACCEPT) { client_reply(cl, N_ACCEPTFULL, NULL, 0, "Accept list is full"); continue; }
            struct accept_entry *na = client_list_grow(cl->accept, cl->n_accept, sizeof *na);
            if (!na) { client_reply(cl, N_ACCEPTFULL, NULL, 0, "Accept list is full"); continue; }
            cl->accept = na;
            /* Bind to the person currently using the nick (see client.h), not just the string. */
            client_t *who = server_find_user(srv, nick);
            int k = cl->n_accept++;
            snprintf(cl->accept[k].nick, NICKLEN, "%s", cf);
            cl->accept[k].account[0] = '\0';
            cl->accept[k].conn_id = 0;
            if (who && who->registered && !who->is_service) {
                if (who->account[0]) snprintf(cl->accept[k].account, sizeof cl->accept[k].account, "%s", who->account);
                else cl->accept[k].conn_id = who->conn_id;
            }
        }
    }
    cl->accept = client_list_idle(cl->accept, cl->n_accept);
}

/* --- MARKREAD (draft/read-marker) --------------------------------------------- */

static void send_marker(client_t *to, const char *target, long long ms) {
    char line[300], val[80], ts[40];
    if (ms > 0) { irc_iso8601_from_ms(ts, sizeof ts, ms); snprintf(val, sizeof val, "timestamp=%s", ts); }
    else snprintf(val, sizeof val, "timestamp=*");
    const char *p[] = {target, val};
    irc_build(line, sizeof line, NULL, 0, to->srv->cfg.server.name, "MARKREAD", p, 2, NULL);
    client_send(to, line);
}

/* MARKREAD <target> [timestamp=<ISO>]: query or advance your read position in a channel/DM; every session of the
 * same account that negotiated the cap is told, so clients stay in sync. */
void cmd_markread(server_t *srv, client_t *cl, irc_message_t *msg) {
    char line[1024];
    const char *target = msg->params[0];
    if (!(cl->caps & CAP_READ_MARKER)) {
        const char *p[] = {"MARKREAD", "INVALID", target};
        irc_build(line, sizeof line, NULL, 0, srv->cfg.server.name, "FAIL", p, 3, "Negotiate draft/read-marker first");
        client_send(cl, line);
        return;
    }
    if (!cl->account[0]) {
        const char *p[] = {"MARKREAD", "ACCOUNT_REQUIRED", target};
        irc_build(line, sizeof line, NULL, 0, srv->cfg.server.name, "FAIL", p, 3, "You must be logged in to use read markers");
        client_send(cl, line);
        return;
    }
    int is_chan = target[0] == '#';
    channel_t *chan = is_chan ? server_find_channel(srv, target) : NULL;
    if (is_chan ? (!chan || !channel_find_member(chan, cl)) : !irc_valid_nick(target, NICKLEN - 1)) {
        const char *p[] = {"MARKREAD", "INVALID_PARAMS", target};
        irc_build(line, sizeof line, NULL, 0, srv->cfg.server.name, "FAIL", p, 3, "Invalid target");
        client_send(cl, line);
        return;
    }
    if (msg->nparams < 2) { send_marker(cl, is_chan ? chan->name : target, server_marker_get(srv, cl->account, target)); return; }
    long long ms = strncmp(msg->params[1], "timestamp=", 10) == 0 ? irc_parse_iso8601_ms(msg->params[1] + 10) : -1;
    if (ms < 0) {
        const char *p[] = {"MARKREAD", "INVALID_PARAMS", msg->params[1]};
        irc_build(line, sizeof line, NULL, 0, srv->cfg.server.name, "FAIL", p, 3, "Invalid timestamp");
        client_send(cl, line);
        return;
    }
    long long stored = server_marker_set(srv, cl->account, target, ms);
    for (client_t *c = srv->all_clients; c; c = c->all_next)
        if (c->fd >= 0 && !c->quitting && (c->caps & CAP_READ_MARKER) && c->account[0] && strcasecmp(c->account, cl->account) == 0)
            send_marker(c, is_chan ? chan->name : target, stored);
}

/* --- REDACT (draft/message-redaction) ----------------------------------------------------------------------------- */

static void redact_fail(server_t *srv, client_t *cl, const char *code, const char *target, const char *msgid, const char *desc) {
    char line[1024];
    const char *p[] = {"REDACT", code, target, msgid};
    irc_build(line, sizeof line, NULL, 0, srv->cfg.server.name, "FAIL", p, msgid ? 4 : 3, desc);
    client_send(cl, line);
}

void cmd_apply_redact(server_t *srv, client_t *from, channel_t *chan, client_t *dst, const char *msgid, const char *reason) {
    char key[160], prefix[320], line[700];
    if (chan) history_key_channel(key, sizeof key, chan->name);
    else if (from->account[0] && dst->account[0]) history_key_dm(key, sizeof key, from->account, dst->account);
    else key[0] = '\0';
    if (key[0]) history_remove_msgid(srv, key, msgid);
    client_prefix(from, prefix, sizeof prefix);
    const char *p[] = {chan ? chan->name : dst->nick, msgid};
    irc_build(line, sizeof line, NULL, 0, prefix, "REDACT", p, 2, reason);
    if (chan) {
        member_t *m, *tmp;
        HASH_ITER(hh, chan->members, m, tmp)
            if (!m->client->remote && (m->client->caps & CAP_MESSAGE_REDACTION)) client_send(m->client, line);
        if (!from->remote && (from->caps & CAP_MESSAGE_REDACTION) && !channel_find_member(chan, from)) client_send(from, line);
        return;
    }
    if (!dst->remote && (dst->caps & CAP_MESSAGE_REDACTION)) client_send(dst, line);
    if (!from->remote && from != dst && (from->caps & CAP_MESSAGE_REDACTION)) client_send(from, line);
}

/* REDACT <target> <msgid> [:reason]: take back a message still in CHATHISTORY. Your own (same account, or same
 * nick!user@host when not logged in); in a channel, chanops (and opers) may redact anyone's. Clients with the cap drop
 * it from view; history forgets it for everyone. Messages outside history can't be checked, so they can't be redacted. */
void cmd_redact(server_t *srv, client_t *cl, irc_message_t *msg) {
    const char *target = msg->params[0], *msgid = msg->params[1];
    const char *reason = msg->nparams > 2 ? irc_join_params(msg, 2) : NULL;
    char key[160];
    channel_t *chan = NULL;
    client_t *dst = NULL;
    if (target[0] == '#') {
        chan = server_find_channel(srv, target);
        if (!chan) { redact_fail(srv, cl, "INVALID_TARGET", target, NULL, "No such channel"); return; }
        history_key_channel(key, sizeof key, chan->name);
    } else {
        dst = server_find_user(srv, target);
        if (!dst || !dst->registered) { redact_fail(srv, cl, "INVALID_TARGET", target, NULL, "No such nick"); return; }
        if (!cl->account[0] || !dst->account[0]) { redact_fail(srv, cl, "UNKNOWN_MSGID", target, msgid, "Private messages are only kept between logged-in accounts"); return; }
        history_key_dm(key, sizeof key, cl->account, dst->account);
    }
    const hist_entry_t *e = srv->cfg.messages.history_size > 0 ? history_find_msgid(srv, key, msgid) : NULL;
    if (!e) { redact_fail(srv, cl, "UNKNOWN_MSGID", target, msgid, "No such message (or it is too old)"); return; }
    char prefix[320];
    client_prefix(cl, prefix, sizeof prefix);
    int own = (e->account[0] && cl->account[0] && strcasecmp(e->account, cl->account) == 0) || strcmp(e->sender, prefix) == 0;
    if (!own) {
        member_t *m = chan ? channel_find_member(chan, cl) : NULL;
        int may = chan && (OPER_CAN(cl, OPER_PRIV_OVERRIDE) || (m && channel_rank_level(m->rank) >= 3));
        if (!may) { redact_fail(srv, cl, "REDACT_FORBIDDEN", target, msgid, "You may only redact your own messages"); return; }
    }
    char id[80];
    snprintf(id, sizeof id, "%s", msgid); /* e points into the entry about to be freed */
    cmd_apply_redact(srv, cl, chan, dst, id, reason);
    netsync_redact(srv, cl, chan ? chan->name : NULL, dst, id, reason);
}

/* A message from a user on another server, for our local users: PM to a local user (UID target) or a channel (maybe
 * @#chan). The origin server already ran the sender-side checks and any +S/+G text rewriting; we run the recipient-side
 * ones (PM) and fan it out to OUR members only. */
static void deliver_remote(server_t *srv, client_t *from, const char *verb, const char *target, const char *text,
                           const irc_message_t *tagsrc, msg_extra_t x);

void cmd_deliver_remote_message(server_t *srv, client_t *from, const char *verb, const char *target, const char *text,
                                const irc_message_t *tagsrc) {
    msg_extra_t x = {.tagmsg = strcmp(verb, "TAGMSG") == 0};
    server_next_msgid(srv, x.msgid, sizeof x.msgid);
    for (int i = 0; tagsrc && i < tagsrc->ntags; i++)
        if (strcmp(tagsrc->tags[i].key, "msgid") == 0) snprintf(x.msgid, sizeof x.msgid, "%s", tagsrc->tags[i].val);
    /* its MLINE lines came first: deliver and keep it as the multiline batch it was (deliver_ml, ml_hist_text) */
    ml_state_t *ml = x.tagmsg ? NULL : ml_take(from, x.msgid);
    if (ml) {
        client_t *dst = strlen(target) == UID_LEN && !strchr(target, '#') ? netsync_find_uid(srv, target) : NULL;
        snprintf(ml->target, sizeof ml->target, "%s", dst ? dst->nick : target);
        snprintf(ml->verb, sizeof ml->verb, "%s", verb);
        g_ml = ml;
    }
    deliver_remote(srv, from, verb, target, text, tagsrc, x);
    g_ml = NULL;
}

static void deliver_remote(server_t *srv, client_t *from, const char *verb, const char *target, const char *text,
                           const irc_message_t *tagsrc, msg_extra_t x) {
    int is_tagmsg = x.tagmsg;
    int is_notice = is_tagmsg || strcmp(verb, "NOTICE") == 0;
    if (tagsrc) collect_client_tags(from, tagsrc, &x);
    char prefix[320];
    client_prefix(from, prefix, sizeof prefix);
    char lines[4][LINE_SZ];

    if (strlen(target) == UID_LEN && !strchr(target, '#')) { /* a private message to one of ours */
        client_t *dst = netsync_find_uid(srv, target);
        if (!dst || dst->remote || !dst->registered) return;
        if (!pm_target_ok(from, dst, text, is_notice)) return;
        const char *p[] = {dst->nick};
        build_lines(lines, from, prefix, verb, p, is_tagmsg ? NULL : text, &x);
        deliver(dst, from, lines, &x);
        const char *hb = srv->cfg.messages.history_size > 0 ? hist_body(srv, &x, text) : NULL;
        if (hb && srv->cfg.messages.history_dm && from->account[0] && dst->account[0]) {
            char hkey[160];
            history_key_dm(hkey, sizeof hkey, from->account, dst->account);
            record_history(srv, hkey, x.msgid, prefix, from->account, verb, dst->nick, hb);
        }
        return;
    }

    char status_prefix = '\0';
    const char *chan_target = target;
    if ((target[0] == '~' || target[0] == '&' || target[0] == '@' || target[0] == '%' || target[0] == '+') && target[1] == '#') {
        status_prefix = target[0];
        chan_target = target + 1;
    }
    channel_t *chan = server_find_channel(srv, chan_target);
    if (!chan) return;
    member_t *m = channel_find_member(chan, from);
    if (m && m->hidden) channel_reveal_member(chan, m); /* +D: speaking reveals them here too */
    const char *p[] = {target};
    build_lines(lines, from, prefix, verb, p, is_tagmsg ? NULL : text, &x);
    int min_level = !status_prefix ? 0 : (status_prefix == '~') ? 5 : (status_prefix == '&') ? 4 : (status_prefix == '@') ? 3 : (status_prefix == '%') ? 2 : 1;
    member_t *mm, *tmp;
    HASH_ITER(hh, chan->members, mm, tmp) {
        if (mm->client->remote || mm->client == from || (mm->client->umodes & UMODE_DEAF)) continue;
        if ((chan->modes & CMODE_AUDITORIUM) && m && !channel_member_visible(chan, m, mm)) continue;
        if (min_level && channel_rank_level(mm->rank) < min_level) continue;
        deliver(mm->client, from, lines, &x);
    }
    const char *hb = !status_prefix && srv->cfg.messages.history_size > 0 ? hist_body(srv, &x, text) : NULL;
    if (hb) {
        char hkey[160];
        history_key_channel(hkey, sizeof hkey, chan->name);
        record_history(srv, hkey, x.msgid, prefix, from->account, verb, chan->name, hb);
    }
}
