/* IRCv3 draft/metadata-2 (https://ircv3.net/specs/extensions/metadata), for one key: `avatar` on a user, an https:// URL.
 * The server only passes the URL on; it never fetches or stores a picture. Off unless [metadata] enabled = true: the
 * capability isn't offered and METADATA is an unknown command. A server with it off still keeps and relays the avatars
 * of users on other servers, so one leaf can't hide them from the rest of the network (netsync.c, link verb METADATA).
 *
 * An avatar lives as long as the session (always-on ones included); clients set theirs again on connect.
 * ponytail: any other key can be subscribed to, as the spec requires, but never has a value. Channel avatars,
 * display-name and the rest would need a key/value list per user and channel in place of client_t.avatar. */
#include "metadata.h"

#include "channel.h"
#include "client.h"
#include "cmd.h"
#include "log.h"
#include "netsync.h"
#include "proto.h"
#include "server.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

#define KEY         "avatar"
#define KEY_MAX     32
#define SUBS_SIZE   (METADATA_MAX_SUBS * (KEY_MAX + 1) + 2)
#define CHANGE_WAIT 5 /* seconds between two changes: each one goes to everyone who shares a channel */

int metadata_avatar_ok(const char *url) {
    if (strncasecmp(url, "https://", 8) != 0 || !url[8] || url[8] == '/' || strlen(url) > METADATA_VALUE_MAX) return 0;
    for (const unsigned char *c = (const unsigned char *)url; *c; c++)
        if (*c <= ' ' || *c > '~' || strchr("\"'<>\\`", *c)) return 0;
    return 1;
}

/* `url` passed metadata_avatar_ok. Only the name is looked at, up to a ? or #: the server never sees the picture, so this keeps
 * out .svg and .pdf addresses, not a site that sends something else than the name says. */
int metadata_ext_ok(const cfg_metadata_t *md, const char *url) {
    if (!md->n_allowed_extensions) return 1;
    const char *p = url + 8, *end = p + strcspn(p, "?#"), *ext = end;
    while (ext > p && ext[-1] != '.' && ext[-1] != '/') ext--;
    if (ext == p || ext[-1] != '.' || !memchr(p, '/', (size_t)(ext - p))) return 0; /* no extension, or it is the host's (https://e.png) */
    for (int i = 0; i < md->n_allowed_extensions; i++) {
        const char *x = md->allowed_extensions[i];
        if (strlen(x) == (size_t)(end - ext) && strncasecmp(x, ext, strlen(x)) == 0) return 1;
    }
    return 0;
}

static int key_ok(const char *k) {
    size_t n = strspn(k, "abcdefghijklmnopqrstuvwxyz0123456789_./-");
    return n && n <= KEY_MAX && !k[n];
}

/* --- replies: in a batch when the client has that cap; a remote oper's (METADATA <nick> CLEAR) go back over the link --- */

static void reply(server_t *srv, client_t *cl, const char *bid, const char *cmd, const char **p, int n, const char *text) {
    char line[700];
    irc_tag_t tag = {"batch", bid};
    irc_build(line, sizeof line, &tag, bid[0] ? 1 : 0, srv->cfg.server.name, cmd, p, n, text);
    if (cl->remote) netsync_push(srv, cl, line);
    else client_send(cl, line);
}

static const char *open_batch(server_t *srv, client_t *cl, const char *type, const char *arg) {
    return !cl->remote && (cl->caps & CAP_BATCH) ? batch_open(srv, cl, type, arg) : "";
}

static void close_batch(server_t *srv, client_t *cl, const char *bid) {
    if (bid[0]) batch_close(srv, cl, bid);
}

static void fail(server_t *srv, client_t *cl, const char *bid, const char *code, const char *a, const char *b, const char *c, const char *text) {
    const char *p[] = {"METADATA", code, a, b, c};
    reply(srv, cl, bid, "FAIL", p, !a ? 2 : !b ? 3 : !c ? 4 : 5, text);
}

static void key_value(server_t *srv, client_t *cl, const char *bid, const char *name, const char *url) {
    reply(srv, cl, bid, N_KEYVALUE, (const char *[]){cl->nick, name, KEY, "*"}, 4, url);
}

static void key_not_set(server_t *srv, client_t *cl, const char *bid, const char *name, const char *key) {
    reply(srv, cl, bid, N_KEYNOTSET, (const char *[]){cl->nick, name, key}, 3, "key not set");
}

/* --- subscriptions: client_t.meta_subs is " key key key ", CAP_META_AVATAR says `avatar` is one of them --- */

static char *find_sub(const client_t *cl, const char *key) {
    char pat[KEY_MAX + 3];
    snprintf(pat, sizeof pat, " %s ", key);
    return cl->meta_subs ? strstr(cl->meta_subs, pat) : NULL;
}

static int n_subs(const client_t *cl) {
    int n = 0;
    for (const char *s = cl->meta_subs; s && *s; s++) n += *s == ' ';
    return n ? n - 1 : 0;
}

static int add_sub(client_t *cl, const char *key) {
    if (find_sub(cl, key)) return 1;
    if (n_subs(cl) >= METADATA_MAX_SUBS) return 0;
    if (!cl->meta_subs) {
        if (!(cl->meta_subs = malloc(SUBS_SIZE))) return 0;
        strcpy(cl->meta_subs, " ");
    }
    size_t len = strlen(cl->meta_subs);
    snprintf(cl->meta_subs + len, SUBS_SIZE - len, "%s ", key);
    return 1;
}

static void del_sub(client_t *cl, const char *key) {
    char *at = find_sub(cl, key);
    if (at) memmove(at, at + strlen(key) + 1, strlen(at + strlen(key) + 1) + 1);
}

void metadata_sub_refresh(client_t *cl) {
    if ((cl->caps & CAP_METADATA) && find_sub(cl, KEY)) cl->caps |= CAP_META_AVATAR;
    else cl->caps &= ~CAP_META_AVATAR;
}

/* --- telling subscribers --- */

void metadata_line(server_t *srv, const client_t *u, char *out, size_t outsz) { /* no avatar: an empty value */
    const char *p[] = {u->nick, KEY, "*"};
    irc_build(out, outsz, NULL, 0, srv->cfg.server.name, "METADATA", p, 3, u->avatar ? u->avatar : "");
}

void metadata_send(client_t *to, const client_t *u) {
    if (!u->avatar || !(to->caps & CAP_META_AVATAR)) return;
    char line[600];
    metadata_line(to->srv, u, line, sizeof line);
    client_send(to, line);
}

void metadata_apply(server_t *srv, client_t *u, const char *url) {
    char *copy = url ? strdup(url) : NULL;
    if (url && !copy) return;
    free(u->avatar);
    u->avatar = copy;
    char line[600];
    metadata_line(srv, u, line, sizeof line);
    server_send_common_channels(srv, u, line, CAP_META_AVATAR);
    server_monitor_extend(srv, u, line, CAP_META_AVATAR);
}

/* The avatars of everyone `cl` can see in `chan`, in one batch; `always` (SYNC): an empty batch too. When they would fill
 * half its send queue, "ask again later" (774) instead of risking a "SendQ exceeded" disconnect.
 * ponytail: past ~2000 avatars in one channel later never comes; send them in pages if a channel ever gets there. */
void metadata_send_channel(server_t *srv, client_t *cl, channel_t *chan, int always) {
    member_t *me = channel_find_member(chan, cl), *m, *tmp;
    size_t bytes = 0;
    if (cl->caps & CAP_META_AVATAR)
        HASH_ITER(hh, chan->members, m, tmp)
            if (m->client->avatar && channel_member_visible(chan, m, me)) bytes += strlen(m->client->avatar) + 200;
    if (!bytes && !always) return;
    if (client_sendq_len(cl) + bytes > (cl->sendq_max ? cl->sendq_max : (size_t)SENDQ_MAX) / 2) {
        reply(srv, cl, "", N_METADATASYNCLATER, (const char *[]){cl->nick, chan->name, "10"}, 3, NULL);
        return;
    }
    const char *bid = open_batch(srv, cl, "metadata", chan->name);
    if (bytes)
        HASH_ITER(hh, chan->members, m, tmp)
            if (m->client->avatar && channel_member_visible(chan, m, me))
                reply(srv, cl, bid, "METADATA", (const char *[]){m->client->nick, KEY, "*"}, 3, m->client->avatar);
    close_batch(srv, cl, bid);
}

void metadata_send_own(server_t *srv, client_t *cl) {
    const char *bid = open_batch(srv, cl, "metadata", cl->nick);
    if (cl->avatar) reply(srv, cl, bid, "METADATA", (const char *[]){cl->nick, KEY, "*"}, 3, cl->avatar);
    close_batch(srv, cl, bid);
}

/* Our own users lose their avatars. Clients here are told by CAP DEL; the other servers by an empty value. */
void metadata_turned_off(server_t *srv) {
    client_t *u, *tmp;
    HASH_ITER(hh, srv->users, u, tmp) {
        if (u->remote || !u->avatar) continue;
        free(u->avatar);
        u->avatar = NULL;
        netsync_user_avatar(srv, u, NULL);
    }
}

static void drop_avatar(server_t *srv, client_t *u, int tell) {
    metadata_apply(srv, u, NULL);
    netsync_user_avatar(srv, u, NULL);
    if (tell && (u->caps & CAP_META_AVATAR)) { /* metadata_apply only tells the others; a change they didn't make is news to the user too */
        char line[600];
        metadata_line(srv, u, line, sizeof line);
        client_send(u, line);
    }
}

int metadata_recheck(server_t *srv) { /* our own users: the others answer to their own server's config */
    int n = 0;
    client_t *u, *tmp;
    HASH_ITER(hh, srv->users, u, tmp)
        if (!u->remote && u->avatar && !metadata_ext_ok(&srv->cfg.metadata, u->avatar)) drop_avatar(srv, u, 1), n++;
    return n;
}

/* --- METADATA <target> GET|LIST|SET|CLEAR|SUB|UNSUB|SUBS|SYNC --- */

static void remove_avatar(server_t *srv, client_t *cl, client_t *u) {
    if (u != cl) {
        char note[600];
        snprintf(note, sizeof note, "%s removed %s's avatar (%s)", cl->nick, u->nick, u->avatar);
        log_info("oper", "%s", note);
        server_notify_opers(srv, note);
    }
    drop_avatar(srv, u, u != cl);
}

static void cmd_set(server_t *srv, client_t *cl, client_t *u, const char *name, const char *key, const char *value) {
    if (!key_ok(key)) { fail(srv, cl, "", "KEY_INVALID", key, NULL, NULL, "invalid key"); return; }
    if (strcmp(key, KEY) != 0 || !u || (u != cl && (value[0] || !OPER_CAN(cl, OPER_PRIV_HOST)))) { /* opers may only remove one */
        fail(srv, cl, "", "KEY_NO_PERMISSION", name, key, NULL, "permission denied");
        return;
    }
    if (!value[0]) {
        if (!u->avatar) { fail(srv, cl, "", "KEY_NOT_SET", name, key, NULL, "key not set"); return; }
        if (u->remote) { netsync_encap(srv, cl, u, "METADATA", (char *[]){"CLEAR"}, 1); return; }
        remove_avatar(srv, cl, u);
        key_not_set(srv, cl, "", name, key);
        return;
    }
    if (!metadata_avatar_ok(value)) { fail(srv, cl, "", "VALUE_INVALID", NULL, NULL, NULL, "an avatar is an https:// URL of up to 300 plain characters"); return; }
    const cfg_metadata_t *md = &srv->cfg.metadata;
    if (!metadata_ext_ok(md, value)) {
        char text[300] = "the address of an avatar must end in ";
        for (int i = 0; i < md->n_allowed_extensions; i++) {
            size_t l = strlen(text);
            snprintf(text + l, sizeof text - l, "%s.%s", !i ? "" : i == md->n_allowed_extensions - 1 ? " or " : ", ", md->allowed_extensions[i]);
        }
        fail(srv, cl, "", "VALUE_INVALID", NULL, NULL, NULL, text);
        return;
    }
    if (!u->avatar || strcmp(u->avatar, value) != 0) {
        time_t now = time(NULL), wait = u->avatar_at + CHANGE_WAIT - now;
        if (wait > 0 && wait <= CHANGE_WAIT) { /* a clock set back must not lock it */
            char secs[24];
            snprintf(secs, sizeof secs, "%ld", (long)wait);
            fail(srv, cl, "", "RATE_LIMITED", name, key, secs, "too many changes");
            return;
        }
        u->avatar_at = now;
        metadata_apply(srv, u, value);
        netsync_user_avatar(srv, u, NULL);
    }
    key_value(srv, cl, "", name, value);
}

static void cmd_subs(server_t *srv, client_t *cl, irc_message_t *msg, int sub) {
    int avatar = 0;
    for (int i = 2; i < msg->nparams; i++) {
        const char *key = msg->params[i];
        if (!key_ok(key)) { fail(srv, cl, "", "KEY_INVALID", key, NULL, NULL, "invalid key"); continue; }
        if (!sub) del_sub(cl, key);
        else if (!add_sub(cl, key)) { fail(srv, cl, "", "TOO_MANY_SUBS", key, NULL, NULL, "too many subscriptions"); break; }
        else if (strcmp(key, KEY) == 0) avatar = 1;
        reply(srv, cl, "", sub ? N_METADATASUBOK : N_METADATAUNSUBOK, (const char *[]){cl->nick, key}, 2, NULL);
    }
    metadata_sub_refresh(cl);
    if (!avatar) return;
    for (chan_node_t *n = cl->channels; n; n = n->next) metadata_send_channel(srv, cl, n->chan, 0); /* what they missed so far */
    for (int i = 0; i < cl->n_monitor; i++) {
        client_t *u = server_find_user(srv, cl->monitor[i]);
        if (u) metadata_send(cl, u);
    }
}

void cmd_metadata(server_t *srv, client_t *cl, irc_message_t *msg) {
    if (!srv->cfg.metadata.enabled) {
        client_reply(cl, N_UNKNOWNCOMMAND, (const char *[]){msg->command}, 1, "Unknown command");
        return;
    }
    const char *target = msg->params[0], *sub = msg->params[1];
    int is_sub = !strcasecmp(sub, "SUB"), is_unsub = !strcasecmp(sub, "UNSUB"), is_get = !strcasecmp(sub, "GET"), is_set = !strcasecmp(sub, "SET");
    if ((is_sub || is_unsub || is_get || is_set) && msg->nparams < 3) { err_need_more_params(cl, "METADATA"); return; }

    client_t *u = strcmp(target, "*") == 0 ? cl : server_find_user(srv, target);
    if (u && !u->registered) u = NULL;
    if (is_sub || is_unsub || !strcasecmp(sub, "SUBS")) {
        if (u != cl) { fail(srv, cl, "", "INVALID_TARGET", target, NULL, NULL, "invalid metadata target"); return; }
        if (is_sub || is_unsub) { cmd_subs(srv, cl, msg, is_sub); return; }
        const char *bid = open_batch(srv, cl, "metadata-subs", NULL);
        char subs[SUBS_SIZE], *save = NULL;
        snprintf(subs, sizeof subs, "%s", cl->meta_subs ? cl->meta_subs : "");
        for (char *k = strtok_r(subs, " ", &save); k; k = strtok_r(NULL, " ", &save))
            reply(srv, cl, bid, N_METADATASUBS, (const char *[]){cl->nick, k}, 2, NULL);
        close_batch(srv, cl, bid);
        return;
    }
    channel_t *chan = u ? NULL : server_find_channel(srv, target);
    if (chan && !channel_find_member(chan, cl)) chan = NULL; /* its members are none of an outsider's business */
    if (!u && !chan) { fail(srv, cl, "", "INVALID_TARGET", target, NULL, NULL, "invalid metadata target"); return; }
    const char *name = u ? u->nick : chan->name;

    if (is_set) cmd_set(srv, cl, u, name, msg->params[2], msg->nparams > 3 ? msg->params[3] : "");
    else if (is_get) {
        const char *bid = open_batch(srv, cl, "metadata", name);
        for (int i = 2; i < msg->nparams; i++) {
            const char *key = msg->params[i];
            if (!key_ok(key)) fail(srv, cl, bid, "KEY_INVALID", key, NULL, NULL, "invalid key");
            else if (u && u->avatar && strcmp(key, KEY) == 0) key_value(srv, cl, bid, name, u->avatar);
            else key_not_set(srv, cl, bid, name, key);
        }
        close_batch(srv, cl, bid);
    } else if (!strcasecmp(sub, "LIST")) {
        const char *bid = open_batch(srv, cl, "metadata", name);
        if (u && u->avatar) key_value(srv, cl, bid, name, u->avatar);
        close_batch(srv, cl, bid);
    } else if (!strcasecmp(sub, "CLEAR")) {
        if (!u || (u != cl && !OPER_CAN(cl, OPER_PRIV_HOST))) { fail(srv, cl, "", "KEY_NO_PERMISSION", name, "*", NULL, "permission denied"); return; }
        if (u->remote && u->avatar) { netsync_encap(srv, cl, u, "METADATA", (char *[]){"CLEAR"}, 1); return; }
        int had = u->avatar != NULL;
        if (had) remove_avatar(srv, cl, u);
        const char *bid = open_batch(srv, cl, "metadata", name);
        if (had) key_not_set(srv, cl, bid, name, KEY);
        close_batch(srv, cl, bid);
    } else if (!strcasecmp(sub, "SYNC")) {
        if (chan) { metadata_send_channel(srv, cl, chan, 1); return; }
        const char *bid = open_batch(srv, cl, "metadata", name);
        if (u->avatar && (cl->caps & CAP_META_AVATAR)) reply(srv, cl, bid, "METADATA", (const char *[]){name, KEY, "*"}, 3, u->avatar);
        close_batch(srv, cl, bid);
    } else fail(srv, cl, "", "SUBCOMMAND_INVALID", sub, NULL, NULL, "invalid subcommand");
}
