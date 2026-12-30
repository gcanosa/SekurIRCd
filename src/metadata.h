/* IRCv3 draft/metadata-2, for one key: a user's avatar. See metadata.c. */
#ifndef SEKURIRCD_METADATA_H
#define SEKURIRCD_METADATA_H

#include "config.h"

#include <stddef.h>

struct server;
struct client;
struct channel;

#define METADATA_VALUE_MAX 300 /* longest avatar URL: fits every line that carries one (max-value-bytes) */
#define METADATA_MAX_SUBS  20
#define METADATA_CAP_VALUE "max-keys=1,max-subs=20,max-value-bytes=300" /* alphabetical; keep in step with the two above */

int metadata_avatar_ok(const char *url);                       /* an https:// URL, printable ASCII, not too long */
int metadata_ext_ok(const cfg_metadata_t *md, const char *url); /* and it ends in one of [metadata] allowed_extensions */
void metadata_apply(struct server *srv, struct client *u, const char *url); /* store (NULL = none) and tell our subscribers */
void metadata_line(struct server *srv, const struct client *u, char *out, size_t outsz); /* "METADATA <nick> avatar * :<url>" */
void metadata_send(struct client *to, const struct client *u); /* u's avatar, if it has one and `to` subscribed */
void metadata_send_channel(struct server *srv, struct client *cl, struct channel *chan, int always);
void metadata_send_own(struct server *srv, struct client *cl); /* the welcome burst's batch */
void metadata_sub_refresh(struct client *cl);                  /* after its caps or subscriptions changed */
void metadata_turned_off(struct server *srv);                  /* a rehash switched [metadata] off */
int metadata_recheck(struct server *srv);                      /* after a rehash: drops what allowed_extensions no longer lets in; how many */

#endif
