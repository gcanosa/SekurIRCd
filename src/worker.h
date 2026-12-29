/* A tiny pthread worker pool for the blocking work this daemon keeps off
 * the event loop: reverse DNS, RFC 1413 ident, DNSBL zone queries, and
 * scrypt password verify/hash for SASL and /REGISTER. Jobs carry a `conn_id` (not a pointer) so a result for a
 * connection that's already gone is safely dropped by the poll loop's own
 * lookup, never by touching freed memory from a worker thread.
 *
 * Every job type is bounded by its configured timeout: ident uses a
 * non-blocking connect plus SO_RCVTIMEO, and the two resolver jobs run their
 * blocking getaddrinfo/getnameinfo on detached helper threads the worker
 * waits on with a deadline (see worker.c's dns_with_timeout for why there is
 * no portable timeout knob to use instead). A stuck resolver therefore ties
 * up neither the event loop nor a pool thread beyond that timeout.
 */
#ifndef SEKURIRCD_WORKER_H
#define SEKURIRCD_WORKER_H

#include "config.h" /* BL_CODES */

#include <stdint.h>

typedef enum { JOB_RDNS, JOB_IDENT, JOB_DNSBL, JOB_SASL, JOB_HASH } job_type_t;

/* What a JOB_SASL/JOB_HASH result is *for* -- the worker itself doesn't
 * care (same scrypt verify/hash either way), this just tells net.c which
 * cmd_*.c completion function to call. Carried through job_t -> job_result_t
 * untouched. */
typedef enum { AUTH_OPER, AUTH_DIE, AUTH_RESTART, AUTH_VHOST } auth_purpose_t; /* account logins are the services daemon's */

#define WORKER_MAX_ZONES 16

typedef struct {
    job_type_t type;
    uint64_t conn_id;
    char ip[64];
    char local_ip[64]; /* ident only: our address the client connected to */
    int remote_port;   /* ident only: the client's own TCP port */
    int local_port;     /* ident only: our side's TCP port */
    double timeout;
    char (*zones)[256]; /* dnsbl only: n_zones strings in a malloc'd block (only DNSBL jobs pay for it).
                         * worker_submit takes ownership -- it frees the block even when it returns -1. */
    int n_zones;
    char secret[256];  /* sasl/hash: plaintext password (cleansed after use) */
    char hash[256];    /* sasl only: stored scrypt string to verify against */
    auth_purpose_t purpose; /* sasl/hash only */
    /* sasl/hash only: cl->auth_gen at submit time, incremented on every new
     * submission for that connection. A result whose gen doesn't match the
     * client's *current* auth_gen is from a job a later one superseded (the
     * connection sent a second SASL/REGISTER/OPER/DIE/RESTART attempt, for a
     * different account/password, before the first one's scrypt finished) --
     * net.c drops it instead of applying it to whatever pending_account
     * happens to be set now. */
    uint64_t gen;
} job_t;

typedef struct {
    job_type_t type;
    uint64_t conn_id;
    char ip[64];     /* the address looked up, copied from job_t */
    int success;     /* 1 = got a usable result (hostname / ident / listed-zone) */
    char text[256];  /* hostname / ident / (JOB_HASH) new scrypt string */
    int16_t zone_code[WORKER_MAX_ZONES][BL_CODES]; /* JOB_DNSBL: per submitted zone, the last octet of each answer; the rest is -1 */
    auth_purpose_t purpose; /* sasl/hash only, copied through from job_t */
    uint64_t gen;           /* sasl/hash only, copied through from job_t -- see job_t.gen */
} job_result_t;

void worker_pool_start(void);
/* Read end of a nonblocking self-pipe that becomes readable whenever a
 * result is ready -- net.c polls it so results apply immediately instead of
 * on the next 1-second poll timeout. Drain it before worker_poll_results. */
int worker_wake_fd(void);
void worker_drain_wake(void);
void worker_wake(void); /* any thread: makes worker_wake_fd() readable (link.c's dials end this way) */
void worker_pool_stop(void); /* joins all threads; call once, at shutdown */
/* Queues a job. Returns 0 on success, -1 if the queue is at capacity (or the
 * allocation failed) -- the caller must then clear whatever *_pending flag it
 * set, so the connection isn't left waiting on a result that will never come.
 * JOB_SASL/JOB_HASH are queued ahead of the slower DNS jobs. */
int worker_submit(const job_t *job);
/* 1 while a DNSBL zone has stopped answering: lookups go on without it, but for a try every now and then. */
int worker_zone_down(const char *zone);
/* The connection is gone: skip any of its jobs still queued (not ones already running). */
void worker_cancel(uint64_t conn_id);
/* Drains up to `max` completed results into `out` (main thread only). */
int worker_poll_results(job_result_t *out, int max);

#endif /* SEKURIRCD_WORKER_H */
