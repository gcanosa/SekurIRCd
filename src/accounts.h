/* Self-service account store. Backs SASL PLAIN and `/REGISTER`. Ported from
 * sekurircd/src/sekurircd/accounts.py: JSON-backed (cJSON), load-once +
 * rewrite-on-mutation, no locking (single-threaded poll loop, same
 * reasoning as every other in-memory registry in this daemon).
 *
 * `path == NULL` means a
 * purely in-memory, never-persisted store -- no file is ever created or
 * read while the feature is off.
 */
#ifndef SEKURIRCD_ACCOUNTS_H
#define SEKURIRCD_ACCOUNTS_H

#include "vendor/cJSON.h"
#include "vendor/uthash.h"

#include <stddef.h>

struct aidx; /* accounts.c: one hash-index entry (key -> record) */

typedef struct {
    cJSON *data;      /* object: casefolded account name -> {name, pw_hash, created_at} */
    /* cJSON objects are linked lists, so every lookup by name was a scan of all accounts. These hash indexes point at the
     * same records: by_name is kept in step with data; by_nick (grouped nick -> owner) and by_fp (certificate fingerprint ->
     * owner) are derived and rebuilt on the first lookup after a change to either (derived_stale). */
    struct aidx *by_name, *by_nick, *by_fp;
    int derived_stale;
    int dirty;        /* changes not yet written to `path` -- see accounts_flush */
    char path[512];   /* "" = in-memory only */
    int n_grouped;    /* total grouped nicks across all accounts (0 = skip the owner scan) */
    int backup_count; /* rotating <path>.bak1..N kept by accounts_flush (0 = none) */
    long last_backup; /* when the last rotation ran */
} account_store_t;

void accounts_init(account_store_t *st, const char *path /* may be NULL */);
/* The services daemon's loader: like accounts_init, but a present-and-corrupt file is never replaced by an empty store --
 * the newest readable <path>.bakN is loaded instead (err says so), or -1 is returned (err says why) and the file is left
 * alone. Also turns on backup rotation. */
int accounts_load(account_store_t *st, const char *path, int backup_count, char *err, size_t errsz);
/* Writes pending changes to `path` (atomically: temp file, fsync, rename). Cheap no-op when nothing changed; call it from the
 * periodic tick. accounts_free flushes too. A failed write leaves the store dirty so the next call retries. */
void accounts_flush(account_store_t *st);
void accounts_free(account_store_t *st);

/* True if `name` (case-insensitive) is already registered. */
int accounts_exists(account_store_t *st, const char *name);
/* The account's own record, for a service that keeps its data on it (MemoServ's "memos", "memo_ignore", "memo_notify"),
 * or NULL. After editing it, accounts_changed persists it. Dropping the account drops that data with it. */
cJSON *accounts_record(account_store_t *st, const char *name);
/* A new record {name, created_at} under `name` (the caller checked it doesn't exist); accounts_changed persists it. Used for
 * the account itself (accounts_register_hashed) and by GroupServ, whose groups file is the same kind of store. */
cJSON *accounts_create(account_store_t *st, const char *name);
void accounts_changed(account_store_t *st, cJSON *rec);
/* Number of registered accounts (for [accounts] max_accounts). */
int accounts_count(account_store_t *st);
/* Register `name` with an already-computed crypto_hash_password string,
 * persist if a path is configured. Caller must have already checked
 * !accounts_exists. */
void accounts_register_hashed(account_store_t *st, const char *name, const char *hash);
/* Stored scrypt hash for `name`, or NULL if no such account. Valid until the
 * next mutation of the store. */
const char *accounts_hash(account_store_t *st, const char *name);
/* SCRAM-SHA-256 verifier string (see scram.h) or NULL; set when the account's password is seen (REGISTER, or a later PLAIN login). */
const char *accounts_scram(account_store_t *st, const char *name);
void accounts_set_scram(account_store_t *st, const char *name, const char *verifier);
/* The account's canonical (as registered) name, or `name` itself if unknown. */
const char *accounts_display_name(account_store_t *st, const char *name);
/* Unix time `name` was registered, or 0 if no such account -- see spam.c's
 * use of it to age-gate [spam] exempt_identified against an instant
 * self-service /REGISTER. */
long accounts_created_at(account_store_t *st, const char *name);

/* The TLS client certificates SASL EXTERNAL logs in to `name`, by fingerprint (hex SHA-256 of the DER certificate, see cmd_reg.c's
 * peer_cert_fingerprint()). The first is "cert_fp", the only one older versions know; the others are in "cert_fps".
 * add/del: 0, or -1 (no such account, already there or full / not there). cert_at(i): NULL past the end, valid until the next change. */
#define ACCOUNT_MAX_CERTS 10
int accounts_cert_add(account_store_t *st, const char *name, const char *fp);
int accounts_cert_del(account_store_t *st, const char *name, const char *fp);
const char *accounts_cert_at(account_store_t *st, const char *name, int i);
/* Registered account name (as stored, not casefolded) whose fingerprint
 * matches `fp` case-insensitively, or NULL if none -- backs SASL EXTERNAL.
 * Valid until the next mutation of the store. */
const char *accounts_find_by_fingerprint(account_store_t *st, const char *fp);

/* --- account maintenance (NickServ SET PASSWORD / DROP / SET EMAIL / VERIFY / GROUP) ----------------------------- */

/* Replace the stored scrypt hash (and drop the old SCRAM verifier -- the caller sets a fresh one). */
void accounts_set_hash(account_store_t *st, const char *name, const char *hash);
/* Delete the account. 1 if it existed. */
int accounts_drop(account_store_t *st, const char *name);
/* Give the account another name, one of its grouped nicks; the old name becomes a grouped nick, so it stays theirs. 0, or -1 if
 * `to` isn't grouped with it. Whoever stores account names must be told (nickserv.c's cmd_set_accountname). */
int accounts_rename(account_store_t *st, const char *name, const char *to);

/* Last successful login: "user@host" and when (0 / NULL = never recorded). set_last_login stamps now. */
const char *accounts_last_login(account_store_t *st, const char *name, long *at);
void accounts_set_last_login(account_store_t *st, const char *name, const char *mask);

/* Expiry ([nickserv] expire_days): seen_at is the newest of the last login and the last time services saw it logged in
 * (accounts_touch, hourly while in use); 0 = never recorded. NOEXPIRE (admin) keeps an account forever. expire_warned is
 * when the "about to expire" email went out (0 = never). */
long accounts_seen_at(account_store_t *st, const char *name);
void accounts_touch(account_store_t *st, const char *name, long at);
int accounts_noexpire(account_store_t *st, const char *name);
/* [nickserv] require_email: a new account stays unverified -- no login, no nick protection -- until VERIFY (or an admin's
 * ACTIVATE) clears it; one never verified is dropped after verify_window_hours. */
int accounts_unverified(account_store_t *st, const char *name);
void accounts_set_unverified(account_store_t *st, const char *name, int on);
void accounts_set_noexpire(account_store_t *st, const char *name, int on);
long accounts_expire_warned(account_store_t *st, const char *name);
void accounts_set_expire_warned(account_store_t *st, const char *name, long at);
/* Channels joined at every login (NickServ SET AJOIN): comma-separated, NULL = none. set_ajoin("" or NULL) clears it. */
const char *accounts_ajoin(account_store_t *st, const char *name);
void accounts_set_ajoin(account_store_t *st, const char *name, const char *list);
/* NickServ SET ALWAYS-ON: keep the account's nick on the network (detached) after its connection drops. */
int accounts_always_on(account_store_t *st, const char *name);
void accounts_set_always_on(account_store_t *st, const char *name, int on);
/* Account vhosts (NickServ VHOST): the hosts an oper granted the account (at most ACCOUNT_MAX_VHOSTS), and the one it chose
 * to wear -- applied at every login. add/del return 0, or -1 (no such account, already there, full, not on the list). del of the
 * chosen one clears the choice. vhost_at(i) is NULL past the end; vhost() is NULL when none is chosen. Strings valid until the next change. */
#define ACCOUNT_MAX_VHOSTS 20
int accounts_vhost_add(account_store_t *st, const char *name, const char *host);
int accounts_vhost_del(account_store_t *st, const char *name, const char *host);
const char *accounts_vhost_at(account_store_t *st, const char *name, int i);
const char *accounts_vhost(account_store_t *st, const char *name);
void accounts_set_vhost(account_store_t *st, const char *name, const char *host);

/* Contact email. set_email stores it unverified; with a pending code (set_pending_email) it only becomes the email once
 * check_verify sees the matching, unexpired code. */
const char *accounts_email(account_store_t *st, const char *name);
int accounts_email_verified(account_store_t *st, const char *name);
void accounts_set_email(account_store_t *st, const char *name, const char *email, int verified);
void accounts_set_pending_email(account_store_t *st, const char *name, const char *email, const char *code, long expires_at);
/* 1 and the email is promoted to verified if `code` matches and hasn't expired. */
int accounts_check_verify(account_store_t *st, const char *name, const char *code);

/* Password reset (NickServ RESETPASS): a one-time code mailed to the verified address. check_reset consumes a matching,
 * unexpired code; reset_expires is 0 when none is pending (used to space out requests). A password change clears it. */
void accounts_set_reset(account_store_t *st, const char *name, const char *code, long expires_at);
long accounts_reset_expires(account_store_t *st, const char *name);
int accounts_check_reset(account_store_t *st, const char *name, const char *code);

/* Suspension (oper NickServ SUSPEND): every login to the account is refused while set; it stays registered, so its
 * nicks stay protected. `by` NULL lifts it, and starts the account's expiry clock again. `until` is when nickserv.c lifts it
 * (0 = never). accounts_suspended is 1 and fills by/reason (valid until the next mutation). */
void accounts_set_suspended(account_store_t *st, const char *name, const char *by, const char *reason, long until);
int accounts_suspended(account_store_t *st, const char *name, const char **by, const char **reason);
long accounts_suspended_until(account_store_t *st, const char *name);

/* Nick groups: extra nicks that belong to an account (max ACCOUNT_MAX_GROUP). */
#define ACCOUNT_MAX_GROUP 10
int accounts_group_add(account_store_t *st, const char *name, const char *nick); /* 0 ok, -1 limit/taken */
int accounts_group_del(account_store_t *st, const char *name, const char *nick); /* 0 removed, -1 not in group */
int accounts_group_count(account_store_t *st, const char *name);
const char *accounts_group_nick(account_store_t *st, const char *name, int i);
/* The account (display name) that owns `nick` -- either an account of that name or a grouped nick -- or NULL. */
const char *accounts_owner_of_nick(account_store_t *st, const char *nick);


#endif /* SEKURIRCD_ACCOUNTS_H */
