/* Assert-based self-check for proto.c/crypto.c/config.c -- `make check`.
 * No framework: each test is a function that asserts; main() runs them all
 * and prints "OK" on a clean exit. A failing assert aborts with a stack
 * trace, which is enough to find the break. */
#include "accounts.h"
#include "channel.h"
#include "client.h"
#include "cmd.h"
#include "config.h"
#include "crypto.h"
#include "history.h"
#include "log.h"
#include "metadata.h"
#include "net.h"
#include "proto.h"
#include "protection.h"
#include "server.h"
#include "scram.h"
#include "spam.h"
#include "worker.h"
#include "ws.h"

#include <arpa/inet.h>
#include <assert.h>
#include <netdb.h>
#include <netinet/in.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static void test_parse_basic(void) {
    char line[] = "FOO bar baz :trailing param here";
    irc_message_t m;
    assert(irc_parse_line(line, &m) == 0);
    assert(strcmp(m.command, "FOO") == 0);
    assert(m.nparams == 3);
    assert(strcmp(m.params[0], "bar") == 0);
    assert(strcmp(m.params[1], "baz") == 0);
    assert(strcmp(m.params[2], "trailing param here") == 0);
    assert(m.prefix == NULL);
    assert(m.ntags == 0);
}

static void test_parse_prefix_and_lowercase_command(void) {
    char line[] = ":nick!user@host privmsg #chan :hi there";
    irc_message_t m;
    assert(irc_parse_line(line, &m) == 0);
    assert(strcmp(m.prefix, "nick!user@host") == 0);
    assert(strcmp(m.command, "PRIVMSG") == 0); /* uppercased in place */
    assert(m.nparams == 2);
    assert(strcmp(m.params[0], "#chan") == 0);
    assert(strcmp(m.params[1], "hi there") == 0);
}

static void test_parse_tags(void) {
    char line[] = "@id=123;account=nick;standalone :nick PRIVMSG #c :hi";
    irc_message_t m;
    assert(irc_parse_line(line, &m) == 0);
    assert(m.ntags == 3);
    assert(strcmp(m.tags[0].key, "id") == 0 && strcmp(m.tags[0].val, "123") == 0);
    assert(strcmp(m.tags[1].key, "account") == 0 && strcmp(m.tags[1].val, "nick") == 0);
    assert(strcmp(m.tags[2].key, "standalone") == 0 && strcmp(m.tags[2].val, "") == 0);
    assert(strcmp(m.prefix, "nick") == 0);
    assert(strcmp(m.command, "PRIVMSG") == 0);
}

static void test_parse_tag_escapes(void) {
    /* \: -> ; , \s -> space, \\ -> \ */
    char line[] = "@note=a\\:b\\sc\\\\d PING";
    irc_message_t m;
    assert(irc_parse_line(line, &m) == 0);
    assert(strcmp(m.tags[0].val, "a;b c\\d") == 0);
}

static void test_parse_colon_in_middle_param_is_literal(void) {
    /* Only " :" (space-colon) starts trailing -- a bare ':' mid-token
     * (IPv6 literal, mode key, OPER password) is a literal character. */
    char line[] = "KLINE *!*@2001:db8::1 :spam";
    irc_message_t m;
    assert(irc_parse_line(line, &m) == 0);
    assert(m.nparams == 2);
    assert(strcmp(m.params[0], "*!*@2001:db8::1") == 0);
    assert(strcmp(m.params[1], "spam") == 0);
}

static void test_parse_join_params(void) {
    char line[] = "KILL bob being  very :rude: yes";
    irc_message_t m;
    assert(irc_parse_line(line, &m) == 0 && m.nparams == 4);
    assert(strcmp(irc_join_params(&m, 1), "being  very rude: yes") == 0 && m.nparams == 2);
    assert(strcmp(irc_join_params(&m, 1), "being  very rude: yes") == 0); /* once more changes nothing */
    /* past the cap, the last parameter is the rest of the line */
    char big[400] = "X", want[300] = "";
    for (int i = 1; i <= 40; i++) {
        char w[8];
        snprintf(w, sizeof w, " %d", i);
        strcat(big, w);
        if (i >= IRC_MAX_PARAMS) strcat(want, i == IRC_MAX_PARAMS ? w + 1 : w);
    }
    strcat(big, " :a b"); strcat(want, " a b");
    assert(irc_parse_line(big, &m) == 0 && m.nparams == IRC_MAX_PARAMS);
    assert(strcmp(m.params[IRC_MAX_PARAMS - 1], want) == 0);
}

static void test_parse_rejects_empty_and_bare_prefix(void) {
    irc_message_t m;
    char e1[] = "";
    assert(irc_parse_line(e1, &m) == -1);
    char e2[] = ":onlyaprefix";
    assert(irc_parse_line(e2, &m) == -1);
    char e3[] = "@onlytags";
    assert(irc_parse_line(e3, &m) == -1);
}

static void test_parse_consecutive_spaces_filtered(void) {
    char line[] = "FOO   bar    baz";
    irc_message_t m;
    assert(irc_parse_line(line, &m) == 0);
    assert(m.nparams == 2); /* empty tokens from runs of spaces are dropped */
    assert(strcmp(m.params[0], "bar") == 0);
    assert(strcmp(m.params[1], "baz") == 0);
}

static void test_build_basic(void) {
    char out[512];
    const char *params[] = {"#chan"};
    int n = irc_build(out, sizeof out, NULL, 0, "nick!user@host", "PRIVMSG", params, 1, "hello world");
    assert(n > 0);
    assert(strcmp(out, ":nick!user@host PRIVMSG #chan :hello world") == 0);
}

static void test_build_strips_injection(void) {
    /* \r\n\0 in a param/trailing must never reach the wire -- this is the
     * line-injection invariant every handler downstream depends on. */
    char out[512];
    const char *params[] = {"evil\r\nQUIT :bye"};
    int n = irc_build(out, sizeof out, NULL, 0, NULL, "NOTICE", params, 1, "msg\r\nwith\ninjection");
    assert(n > 0);
    assert(strstr(out, "\r") == NULL);
    assert(strstr(out, "\n") == NULL);
}

static void test_build_tags(void) {
    char out[512];
    irc_tag_t tags[2] = {{"time", "2024-01-02T03:04:05.678Z"}, {"account", ""}};
    int n = irc_build(out, sizeof out, tags, 2, NULL, "PRIVMSG", NULL, 0, "hi");
    assert(n > 0);
    assert(strcmp(out, "@time=2024-01-02T03:04:05.678Z;account PRIVMSG :hi") == 0);
}

static void test_build_truncation_detected(void) {
    char out[8];
    const char *params[] = {"toolongtofit"};
    int n = irc_build(out, sizeof out, NULL, 0, NULL, "X", params, 1, NULL);
    assert(n == -1);
}

static void test_validators(void) {
    assert(irc_valid_nick("ethernet_", 30));
    assert(irc_utf8_valid("plain \xc3\xa9 \xe2\x82\xac \xf0\x9f\x98\x80"));
    assert(!irc_utf8_valid("latin1 caf\xe9"));      /* bare 0xE9 */
    assert(!irc_utf8_valid("\xc0\xaf"));            /* overlong */
    assert(!irc_utf8_valid("\xed\xa0\x80"));        /* surrogate */
    assert(!irc_utf8_valid("\xe2\x82"));            /* truncated */
    assert(irc_cut("abc", 3) == 3 && irc_cut("abc", 2) == 2 && irc_cut("abc", 0) == 0 && irc_cut("", 5) == 0);
    const char *mixed = "a\xc3\xa9\xe2\x82\xac\xf0\x9f\x98\x80z"; /* 1, 2, 3 and 4 bytes: no cut leaves half a character */
    const int fits[] = {0, 1, 1, 3, 3, 3, 6, 6, 6, 6, 10, 11, 11};
    for (int i = 0; i < 13; i++) assert(irc_cut(mixed, (size_t)i) == fits[i]);
    char dirty[] = "ok \xe2\x82 caf\xe9 \xe2\x82\xac\xf0\x9f\n";
    irc_utf8_scrub(dirty, strlen(dirty) - 1);
    assert(strcmp(dirty, "ok ?? caf? \xe2\x82\xac??\n") == 0);
    assert(irc_valid_nick("[bracket]", 30));
    assert(irc_valid_nick("_leading", 30));
    assert(!irc_valid_nick("1startswithdigit", 30));
    assert(!irc_valid_nick("", 30));
    assert(!irc_valid_nick("way-too-long-a-nickname-for-the-limit", 10));

    assert(irc_valid_user("ident_ok-1", 30));
    char id[33];
    assert(irc_ident_parse("6193, 23 : USERID : UNIX : stjohns\r\n", id, sizeof id) && !strcmp(id, "stjohns"));
    assert(irc_ident_parse("6193,23:userid:UNIX,US-ASCII:~john.doe \r\n", id, sizeof id) && !strcmp(id, "johndoe"));
    assert(irc_ident_parse("1,2 : USERID : OTHER : a:b", id, sizeof id) && !strcmp(id, "ab")); /* the name may hold ':' */
    assert(irc_ident_parse("1,2:USERID:UNIX:0123456789012345678901234567890123456789\r\n", id, sizeof id) && strlen(id) == 32);
    assert(!irc_ident_parse("6195, 23 : ERROR : NO-USER\r\n", id, sizeof id));
    assert(!irc_ident_parse("1,2 : ERROR : USERID : UNIX : joe\r\n", id, sizeof id));
    assert(!irc_ident_parse("1,2 : USERID : UNIX : [c2VjcmV0]\r\n", id, sizeof id)); /* encrypted */
    assert(!irc_ident_parse("1,2 : USERID : UNIX : ...\r\n", id, sizeof id));
    assert(!irc_ident_parse("1,2 : USERID : UNIX", id, sizeof id) && !irc_ident_parse("1,2 : USERID\r\n : UNIX : joe", id, sizeof id));
    assert(!irc_ident_parse("", id, sizeof id));
    assert(!irc_valid_user("-startswithdash", 30)); /* USER_RE: first char must be alnum/_, no leading '~' */

    assert(irc_valid_channel("#general", 50));
    assert(irc_valid_channel("#a", 50));
    assert(!irc_valid_channel("general", 50));   /* missing # */
    assert(!irc_valid_channel("#", 50));          /* body too short */

    assert(irc_valid_host("irc.example.com"));
    assert(irc_valid_host("2001:db8::1"));
    assert(!irc_valid_host("has space"));
}

static void test_casefold(void) {
    char out[64];
    irc_casefold(out, sizeof out, "ScrewedCase_Nick");
    assert(strcmp(out, "screwedcase_nick") == 0);
}

static void test_host_tail(void) {
    char out[64];
    irc_host_tail("dsl-host.dyn.orange.es", 2, out, sizeof out);
    assert(strcmp(out, "orange.es") == 0);
    irc_host_tail("vps123.ovh.net", 3, out, sizeof out); /* no more labels than kept: one less, never the whole host */
    assert(strcmp(out, "ovh.net") == 0);
    irc_host_tail("example.com", 3, out, sizeof out);
    assert(strcmp(out, "com") == 0);
    irc_host_tail("a.b.example.co.uk", 3, out, sizeof out);
    assert(strcmp(out, "example.co.uk") == 0);
    irc_host_tail("localhost", 2, out, sizeof out); /* a single label: nothing (the cloak says users.<network>) */
    assert(strcmp(out, "") == 0);
    irc_host_tail("dsl-host.dyn.orange.es", 0, out, sizeof out); /* disabled -- passthrough */
    assert(strcmp(out, "dsl-host.dyn.orange.es") == 0);
}

static void test_glob_and_masks(void) {
    assert(irc_glob_match("*!*@*.example.com", "nick!user@host.example.com"));
    assert(!irc_glob_match("*!*@*.example.com", "nick!user@other.com"));
    assert(irc_glob_match("a?c", "abc"));
    assert(irc_glob_match("*", "*.hidden.net") && irc_glob_match("*bot*", "*x bot") && irc_glob_match("*@1.2.3.4", "*x@1.2.3.4")); /* '*' in the text */
    assert(irc_glob_match("a*c", "a*bc") && !irc_glob_match("*bot", "*x"));
    /* '[' and ']' are LITERAL, never an fnmatch character class -- a nick
     * legally containing brackets (e.g. "work[nick]") must ban/match as-is. */
    assert(irc_glob_match("work[nick]", "work[nick]"));
    assert(!irc_glob_match("work[nick]", "worknick")); /* not a char class */

    /* bare nick-only mask (no '!'/'@') */
    assert(irc_mask_match("Bob", "bob", "host.example", "bob", 0));
    assert(irc_mask_match("Bob", "bob", "host.example", "b*", 0));

    /* full nick!user@host mask; user gets a '~' prefix unless already present */
    assert(irc_mask_match("nick", "user", "host.example", "nick!~user@host.example", 0));
    assert(irc_mask_match("nick", "~user", "host.example", "nick!~user@host.example", 0));
    assert(!irc_mask_match("nick", "user", "host.example", "other!~user@host.example", 0));
    /* an identd-confirmed user has no tilde, so a ban written the way
     * WHOIS displays them must match -- and the tilde form must not. */
    assert(irc_mask_match("nick", "user", "host.example", "nick!user@host.example", 1));
    assert(!irc_mask_match("nick", "user", "host.example", "nick!~user@host.example", 1));

    /* host_mask_match: no bare-nick shortcut; missing '@' means "*@<mask>" */
    assert(irc_host_mask_match("ident", "203.0.113.42", "203.0.113.*"));
    assert(irc_host_mask_match("ident", "203.0.113.42", "*@203.0.113.42"));
    assert(!irc_host_mask_match("ident", "203.0.113.42", "204.*"));
}

/* Regression: a ban written against the real hostname or bare IP must still
 * catch a client whose *displayed* host is a random per-connection cloak
 * (host_masking) -- channel_is_banned used to check `host` alone. */
static void test_channel_ban_matches_realhost_and_ip(void) {
    channel_t *chan = channel_new("#test", "#test");
    assert(chan);
    assert(masklist_add(&chan->bans, "*!*@bad.example.com") == 0);

    /* displayed host is a cloak; ban is written against the real hostname */
    assert(channel_is_banned(chan, "nick", "user", "abcd1234.users.net", "bad.example.com", "198.51.100.7", "", 0));
    /* ban written against the bare IP still catches the cloaked display */
    channel_t *chan2 = channel_new("#test2", "#test2");
    assert(masklist_add(&chan2->bans, "*!*@198.51.100.7") == 0);
    assert(channel_is_banned(chan2, "nick", "user", "cloak.example.net", "real.example.net", "198.51.100.7", "", 0));
    /* none of the three match: not banned */
    assert(!channel_is_banned(chan2, "nick", "user", "cloak.example.net", "real.example.net", "203.0.113.99", "", 0));

    channel_free(chan);
    channel_free(chan2);
}

/* A ban on the cloak still holds once a vhost shows instead, and host_masking_ip_ranges gives an IP's cloak its /24
 * and /16 as their own labels, so a range can be banned without showing it. */
static void test_cloak_kept_and_ranges(void) {
    config_t cfg;
    config_defaults(&cfg);
    cfg.security.host_masking = 1;
    snprintf(cfg.security.host_masking_secret, sizeof cfg.security.host_masking_secret, "unit-secret");
    server_t srv;
    assert(server_init(&srv, &cfg) == 0);
    client_t *a = client_new(-1, &srv), *b = client_new(-1, &srv);
    assert(a && b);
    snprintf(a->ip, sizeof a->ip, "198.51.100.7"), snprintf(a->realhost, sizeof a->realhost, "198.51.100.7");
    snprintf(b->ip, sizeof b->ip, "198.51.100.9"), snprintf(b->realhost, sizeof b->realhost, "198.51.100.9");
    a->umodes |= UMODE_X, b->umodes |= UMODE_X;

    net_reset_host(&srv, a);
    assert(strcmp(a->host, a->cloak) == 0 && strstr(a->host, ".users.") && strchr(a->host, '.') - a->host == 8);
    char flat[HOSTLEN];
    snprintf(flat, sizeof flat, "%s", a->cloak);

    /* a vhost: the ban on the old cloak still catches them, through the ban-extra client */
    channel_t *chan = channel_new("#c", "#c");
    char ban[300];
    snprintf(ban, sizeof ban, "*!*@%s", a->cloak);
    assert(masklist_add(&chan->bans, ban) == 0);
    snprintf(a->host, sizeof a->host, "cool.vhost.example");
    ban_extra_t bx = {"", 0, a};
    channel_set_ban_extra(&bx);
    assert(channel_is_banned(chan, "n", "u", a->host, a->realhost, a->ip, "", 0));
    channel_set_ban_extra(NULL);
    assert(!channel_is_banned(chan, "n", "u", a->host, a->realhost, a->ip, "", 0)); /* without it: the old gap */
    /* a user from a linked server: the same cloak, worked out here */
    client_t *r = client_new(-1, &srv);
    snprintf(r->ip, sizeof r->ip, "198.51.100.7"), snprintf(r->realhost, sizeof r->realhost, "198.51.100.7");
    net_set_cloak(&srv, r);
    assert(strcmp(r->cloak, flat) == 0);

    /* ranges: full.r24.r16; a neighbour in the /24 shares the last two */
    srv.cfg.security.host_masking_ip_ranges = 1;
    net_reset_host(&srv, a), net_reset_host(&srv, b);
    char *ra = strchr(a->host, '.'), *rb = strchr(b->host, '.');
    assert(ra && rb && strcmp(ra, rb) == 0 && strcmp(a->host, b->host) != 0);
    assert(strncmp(a->host, flat, 8) == 0); /* the first token is the one it had */
    snprintf(ban, sizeof ban, "*!*@*%s", ra);
    channel_t *c2 = channel_new("#d", "#d");
    assert(masklist_add(&c2->bans, ban) == 0);
    assert(channel_is_banned(c2, "n", "u", b->host, b->realhost, b->ip, "", 0));
    snprintf(b->ip, sizeof b->ip, "198.51.101.9"), snprintf(b->realhost, sizeof b->realhost, "198.51.101.9");
    net_reset_host(&srv, b); /* another /24 in the same /16: only the last range label is shared */
    assert(!channel_is_banned(c2, "n", "u", b->host, b->realhost, b->ip, "", 0));
    assert(strcmp(strchr(strchr(a->host, '.') + 1, '.'), strchr(strchr(b->host, '.') + 1, '.')) == 0); /* the r16 on */

    char k[64];
    assert(irc_ip_prefix_key("198.51.100.7", 24, 48, k, sizeof k) == 0 && strcmp(k, "198.51.100.0/24") == 0);
    assert(irc_ip_prefix_key("2001:db8:1:2::5", 24, 48, k, sizeof k) == 0 && strcmp(k, "2001:db8:1::/48") == 0);
    assert(irc_ip_prefix_key("not-an-ip", 24, 48, k, sizeof k) == -1);
    channel_free(chan), channel_free(c2);
}

/* Regression: the "m:"/"~m:" quiet extban blocks speaking (channel_is_quieted)
 * but must NOT block JOIN (channel_is_banned skips it); "~a:" is an alias
 * for the bare "a:" account extban. */
static void test_normalize_mask(void) {
    static const char *cases[][2] = {
        {"1.2.3.4", "*!*@1.2.3.4"}, {"2001:db8::/32", "*!*@2001:db8::/32"}, {"bob", "bob!*@*"},
        {"bad@host", "*!bad@host"}, {"n!u", "n!u@*"}, {"*!*@x", "*!*@x"},
        {"~account:joe", "~a:joe"}, {"~q:1.2.3.4", "~m:*!*@1.2.3.4"}, {"~quiet:*!*@h", "~m:*!*@h"},
        {"m:bob", "m:bob!*@*"}, {"~time:5:1.2.3.4", "~t:5:*!*@1.2.3.4"}, {"~t:10:~q:bob", "~t:10:~m:bob!*@*"},
        {"~certfp:AB:CD", "~S:AB:CD"}, {"~forward:#lobby:1.2.3.4", "~f:#lobby:*!*@1.2.3.4"}, {"~channel:#x", "~j:#x"}, {"~c:#x", "~j:#x"}, {"a:joe", "a:joe"}, {"~z", "~z"}, {"z", "z"},
    };
    char out[256];
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        channel_normalize_mask(cases[i][0], out, sizeof out);
        if (strcmp(out, cases[i][1]) != 0) { fprintf(stderr, "normalize %s -> %s\n", cases[i][0], out); assert(0); }
    }
}

static void test_timed_ban_and_unreal_flood(void) {
    channel_t *chan = channel_new("#t", "#t");
    assert(masklist_add(&chan->bans, "~t:2:*!*@timed.example") == 0);
    assert(masklist_add(&chan->bans, "*!*@forever.example") == 0);
    assert(channel_is_banned(chan, "x", "u", "timed.example", "timed.example", "1.1.1.1", "", 1));
    time_t now = time(NULL);
    assert(!channel_mask_expired(&chan->bans, 0, now + 119));
    assert(channel_mask_expired(&chan->bans, 0, now + 121));
    assert(!channel_mask_expired(&chan->bans, 1, now + 99999));
    char out[100];
    assert(channel_set_flood(chan, "[5c#C15,10j#R,3k,20m,4n,7t#b,9r#d,2q]:15") == 0);
    channel_flood_param(chan, out, sizeof out);
    assert(strcmp(out, "[5c#C15,10j#R,3k,20m,4n,7t#b,9r#d]:15") == 0); /* q is not a type: dropped */
    assert(chan->flood_lines == 7 && chan->flood_secs == 15 && chan->fp->action[5] == 'b');
    assert(channel_set_flood(chan, "[5j#x]:15") != 0);      /* not an action for j */
    assert(channel_set_flood(chan, "[5j]") != 0);
    assert(strcmp(chan->fp->spec, "[5c#C15,10j#R,3k,20m,4n,7t#b,9r#d]:15") == 0); /* a bad one changes nothing */
    assert(masklist_add(&chan->bans, "~f:#lobby:*!*@fwd.example") == 0);
    char fwd[64] = "";
    assert(channel_is_banned(chan, "x", "u", "fwd.example", "fwd.example", "1.1.1.1", "", 1));
    assert(channel_ban_forward(chan, "x", "u", "fwd.example", "fwd.example", "1.1.1.1", "", 1, fwd, sizeof fwd) && strcmp(fwd, "#lobby") == 0);
    assert(channel_set_flood(chan, "3:5") == 0 && !chan->fp && chan->flood_lines == 3);
    channel_free(chan);
}

static void test_quiet_extban_and_tilde_alias(void) {
    channel_t *chan = channel_new("#q", "#q");
    assert(masklist_add(&chan->bans, "m:*!*@quiet.example.com") == 0);
    assert(masklist_add(&chan->bans, "~a:spammer") == 0);

    /* quiet mask: not a JOIN-blocking ban... */
    assert(!channel_is_banned(chan, "nick", "user", "quiet.example.com", "quiet.example.com", "203.0.113.1", "", 0));
    /* ...but does block speaking */
    assert(channel_is_quieted(chan, "nick", "user", "quiet.example.com", "quiet.example.com", "203.0.113.1", "", 0));
    assert(!channel_is_quieted(chan, "nick", "user", "other.example.com", "other.example.com", "203.0.113.1", "", 0));

    /* ~a: alias for a: -- matches by account, and DOES block JOIN (it's a plain ban) */
    assert(channel_is_banned(chan, "nick", "user", "host", "host", "203.0.113.1", "spammer", 0));
    assert(!channel_is_banned(chan, "nick", "user", "host", "host", "203.0.113.1", "someoneelse", 0));

    channel_free(chan);
}

static void test_durations(void) {
    assert(irc_parse_duration("1d") == 86400);
    assert(irc_parse_duration("12h") == 12 * 3600);
    assert(irc_parse_duration("30m") == 30 * 60);
    assert(irc_parse_duration("45s") == 45);
    assert(irc_parse_duration("3600") == 3600); /* bare number = seconds */
    assert(irc_parse_duration("") == -1);
    assert(irc_parse_duration("abc") == -1);
    assert(irc_parse_duration("1x") == -1); /* unknown unit */
    assert(irc_parse_duration("1d2h") == -1); /* trailing garbage */
}

static void test_prefix_for(void) {
    char out[128];
    irc_prefix_for(out, sizeof out, "nick", "user", "host.example");
    assert(strcmp(out, "nick!~user@host.example") == 0);
    irc_prefix_for(out, sizeof out, "nick", "~user", "host.example");
    assert(strcmp(out, "nick!~user@host.example") == 0);
    irc_prefix_for(out, sizeof out, "nick", "", "host.example");
    assert(strcmp(out, "nick@host.example") == 0);
}

static void test_add_time_tag(void) {
    char line[256];
    snprintf(line, sizeof line, "%s", "PRIVMSG #chan :hi");
    irc_add_time_tag(line, sizeof line);
    assert(strncmp(line, "@time=", 6) == 0);
    assert(strstr(line, " PRIVMSG #chan :hi") != NULL);

    /* already has a time tag -> no-op */
    snprintf(line, sizeof line, "%s", "@time=already;foo=bar PRIVMSG #chan :hi");
    char before[256];
    snprintf(before, sizeof before, "%s", line);
    irc_add_time_tag(line, sizeof line);
    assert(strcmp(line, before) == 0);

    /* other tags: time= is appended to the tag section, and a tag merely ending in "time" is not a time tag */
    snprintf(line, sizeof line, "%s", "@msgid=1;draft/time=x PRIVMSG #chan :hi");
    irc_add_time_tag(line, sizeof line);
    assert(strncmp(line, "@msgid=1;draft/time=x;time=", 27) == 0 && strstr(line, " PRIVMSG #chan :hi") != NULL);
    snprintf(line, sizeof line, "%s", "@time PRIVMSG #chan :hi");
    snprintf(before, sizeof before, "%s", line);
    irc_add_time_tag(line, sizeof line);
    assert(strcmp(line, before) == 0);
}

/* The server-time tag is spliced into the send queue; a partial write only advances the offset, and the sent
 * prefix is reclaimed when the queue needs room. */
static void test_client_send_queue(void) {
    server_t srv;
    memset(&srv, 0, sizeof srv);
    config_defaults(&srv.cfg);
    client_t *cl = client_new(1, &srv);
    assert(cl != NULL);
    cl->caps |= CAP_SERVER_TIME;
    client_send(cl, "@msgid=a PRIVMSG #c :one");
    assert(strncmp(cl->sbuf, "@msgid=a;time=", 14) == 0 && strstr(cl->sbuf, " PRIVMSG #c :one\r\n") != NULL);
    cl->caps &= ~(unsigned)CAP_SERVER_TIME;
    size_t first = cl->sbuf_len;
    cl->sbuf_off = first; /* pretend the socket took it all but the reset hasn't run yet */
    assert(client_sendq_len(cl) == 0);
    char big[400];
    memset(big, 'x', sizeof big - 1);
    big[sizeof big - 1] = '\0';
    for (int i = 0; i < 40; i++) client_send(cl, big); /* forces a reclaim, then growth */
    assert(cl->sbuf_off == 0 && client_sendq_len(cl) == 40 * (sizeof big + 1));
    assert(memcmp(cl->sbuf, big, sizeof big - 1) == 0 && cl->sbuf[sizeof big - 1] == '\r');
    client_free(cl);
}

/* The lazily-allocated per-client arrays: capacity is implied by the count (4, then doubling), freed when empty. */
static void test_lazy_list_helpers(void) {
    int *list = NULL;
    int n = 0;
    for (int i = 0; i < 70; i++) {
        int *grown = client_list_grow(list, n, sizeof *list);
        assert(grown != NULL);
        list = grown;
        list[n++] = i * 3;
    }
    for (int i = 0; i < 70; i++) assert(list[i] == i * 3); /* nothing lost across the reallocations */
    n = 5; /* shrinking the count keeps the block; growing again from there stays in bounds */
    for (int i = 0; i < 40; i++) {
        int *grown = client_list_grow(list, n, sizeof *list);
        assert(grown != NULL);
        list = grown;
        list[n++] = -i;
    }
    assert(list[4] == 12 && list[5] == 0 && list[44] == -39);
    n = 0;
    list = client_list_idle(list, n);
    assert(list == NULL);
    assert(client_list_idle(NULL, 0) == NULL);

    size_t cap = 20000;
    char *buf = malloc(cap);
    assert(client_buf_shrink(buf, 10, &cap, 8192, 4096) == buf && cap == 20000); /* not empty: left alone */
    buf = client_buf_shrink(buf, 0, &cap, 8192, 4096);
    assert(buf != NULL && cap == 4096);
    assert(client_buf_shrink(buf, 0, &cap, 8192, 4096) == buf); /* already small */
    buf = client_buf_shrink(buf, 0, &cap, 1024, 0);
    assert(buf == NULL && cap == 0);
}

/* The account store's hash indexes (name, grouped nick, certificate fingerprint) stay in step with the records. */
static void test_accounts_indexes(void) {
    account_store_t st;
    accounts_init(&st, NULL);
    accounts_register_hashed(&st, "Alice", "h1");
    accounts_register_hashed(&st, "Bob", "h2");
    assert(accounts_exists(&st, "ALICE") && accounts_count(&st) == 2);
    assert(accounts_group_add(&st, "alice", "Ally") == 0);
    assert(accounts_group_add(&st, "bob", "ally") == -1 && accounts_group_add(&st, "bob", "ALICE") == -1);
    assert(strcmp(accounts_owner_of_nick(&st, "ALLY"), "Alice") == 0 && strcmp(accounts_owner_of_nick(&st, "bob"), "Bob") == 0);
    assert(accounts_owner_of_nick(&st, "nobody") == NULL);
    assert(accounts_cert_add(&st, "bob", "ABCDEF0123") == 0 && accounts_cert_add(&st, "bob", "second") == 0 && accounts_cert_add(&st, "bob", "third") == 0);
    assert(accounts_cert_add(&st, "bob", "abcdef0123") == -1 && accounts_cert_add(&st, "nobody", "x") == -1);
    assert(strcmp(accounts_find_by_fingerprint(&st, "abcdef0123"), "Bob") == 0 && strcmp(accounts_find_by_fingerprint(&st, "SECOND"), "Bob") == 0);
    assert(accounts_cert_del(&st, "bob", "ABCDEF0123") == 0 && accounts_find_by_fingerprint(&st, "abcdef0123") == NULL);
    assert(strcmp(accounts_cert_at(&st, "bob", 0), "second") == 0 && strcmp(accounts_cert_at(&st, "bob", 1), "third") == 0 && !accounts_cert_at(&st, "bob", 2));
    assert(accounts_cert_del(&st, "bob", "third") == 0 && accounts_cert_del(&st, "bob", "second") == 0 && accounts_cert_del(&st, "bob", "second") == -1);
    for (int i = 0; i < ACCOUNT_MAX_CERTS; i++) { char fp[8]; snprintf(fp, sizeof fp, "c%d", i); assert(accounts_cert_add(&st, "bob", fp) == 0); }
    assert(accounts_cert_add(&st, "bob", "onemore") == -1);
    accounts_cert_add(&st, "alice", "feed");
    /* a rename swaps the name and the grouped nick; both stay hers, and nobody else's nick can be taken */
    assert(accounts_rename(&st, "alice", "bob") == -1 && accounts_rename(&st, "alice", "free") == -1);
    assert(accounts_rename(&st, "alice", "Ally") == 0 && accounts_rename(&st, "alice", "Ally") == -1);
    assert(accounts_exists(&st, "ally") && !accounts_exists(&st, "alice") && accounts_count(&st) == 2);
    assert(strcmp(accounts_owner_of_nick(&st, "ALICE"), "Ally") == 0 && strcmp(accounts_find_by_fingerprint(&st, "feed"), "Ally") == 0);
    assert(accounts_rename(&st, "ally", "Alice") == 0);
    assert(accounts_group_del(&st, "alice", "ally") == 0 && accounts_owner_of_nick(&st, "ally") == NULL);
    assert(accounts_drop(&st, "ALICE") == 1 && !accounts_exists(&st, "alice") && accounts_find_by_fingerprint(&st, "feed") == NULL);
    accounts_free(&st);
}

/* --- crypto ----------------------------------------------------------------- */

static void test_scrypt_roundtrip(void) {
    char hash[256];
    assert(crypto_hash_password("correct horse battery staple", hash, sizeof hash) == 0);
    assert(strncmp(hash, "scrypt$16384$8$1$", 17) == 0);
    assert(crypto_verify_password("correct horse battery staple", hash) == 1);
    assert(crypto_verify_password("wrong password", hash) == 0);
    assert(crypto_verify_password("correct horse battery staple", "garbage$not$a$hash") == 0);
    assert(crypto_verify_password("correct horse battery staple", "") == 0);
}

static void test_ip_helpers(void) {
    char o[64];
    assert(irc_ip_normalize("::1", o, sizeof o) == 0 && strcmp(o, "0::1") == 0);              /* never starts with ':' */
    assert(irc_ip_normalize("0::1", o, sizeof o) == 0 && strcmp(o, "0::1") == 0);             /* our own form round-trips */
    assert(irc_ip_normalize("2001:DB8:0:0:0:0:0:1", o, sizeof o) == 0 && strcmp(o, "2001:db8::1") == 0);
    assert(irc_ip_normalize("::ffff:203.0.113.5", o, sizeof o) == 0 && strcmp(o, "203.0.113.5") == 0);
    assert(irc_ip_normalize("203.0.113.5", o, sizeof o) == 0 && strcmp(o, "203.0.113.5") == 0);
    assert(irc_ip_normalize("irc.example.net", o, sizeof o) == -1);

    assert(irc_ip_mask_match("203.0.113.0/24", "203.0.113.77") == 1);
    assert(irc_ip_mask_match("203.0.113.0/24", "203.0.114.1") == 0);
    assert(irc_ip_mask_match("203.0.113.5/32", "203.0.113.5") == 1);
    assert(irc_ip_mask_match("0.0.0.0/0", "8.8.8.8") == 1);
    assert(irc_ip_mask_match("2001:db8::/32", "2001:db8:ffff::1") == 1);
    assert(irc_ip_mask_match("2001:db8:1:2::/64", "2001:db8:1:2:a:b:c:d") == 1);
    assert(irc_ip_mask_match("2001:db8:1:2::/64", "2001:db8:1:3::1") == 0);
    assert(irc_ip_mask_match("2001:db8::/33", "2001:db8:8000::1") == 0);                    /* a non-byte boundary */
    assert(irc_ip_mask_match("::1/128", "0::1") == 1);
    assert(irc_ip_mask_match("203.0.113.0/24", "2001:db8::1") == 0);                        /* families never cross */
    assert(irc_ip_mask_match("203.0.113.0/33", "203.0.113.1") == 0 && irc_ip_mask_match("x/8", "1.2.3.4") == 0);
    assert(irc_ip_mask_match("203.0.113.*", "203.0.113.9") == 1);                           /* globs as before */
    assert(irc_host_mask_match("bob", "2001:db8::5", "*@2001:db8::/32") == 1);
    assert(irc_host_mask_match("bob", "2001:db8::5", "alice@2001:db8::/32") == 0);
    assert(irc_host_mask_match("bob", "203.0.113.9", "203.0.113.0/24") == 1);
    assert(irc_host_mask_match("bob", "host.example", "*@203.0.113.0/24") == 0);
    assert(irc_host_mask_match("bob", "users/7up", "*@users/7up") == 1);                    /* a host with a slash is no range */
    assert(irc_mask_match("Bob", "bob", "203.0.113.9", "*!*@203.0.113.0/24", 0) == 1);      /* in channel bans too */
    assert(irc_mask_match("Bob", "bob", "2001:db8::5", "b*!~bob@2001:db8::/32", 0) == 1);
    assert(irc_mask_match("Bob", "bob", "203.0.113.9", "al*!*@203.0.113.0/24", 0) == 0);
    assert(irc_mask_match("Bob", "bob", "198.51.100.9", "*!*@203.0.113.0/24", 0) == 0);
    assert(irc_mask_match("Bob", "bob", "users/7up", "*!*@users/7up", 0) == 1 && irc_mask_match("Bob", "bob", "users/7up", "*!*@users/7", 0) == 0);

    irc_ip_limit_key("2001:db8:1:2:a:b:c:d", 64, o, sizeof o); assert(strcmp(o, "2001:db8:1:2::/64") == 0);
    irc_ip_limit_key("2001:db8:1:2:ffff::", 64, o, sizeof o); assert(strcmp(o, "2001:db8:1:2::/64") == 0);
    irc_ip_limit_key("2001:db8:1:2:a:b:c:d", 48, o, sizeof o); assert(strcmp(o, "2001:db8:1::/48") == 0);
    irc_ip_limit_key("0::1", 64, o, sizeof o); assert(strcmp(o, "0::/64") == 0);
    irc_ip_limit_key("203.0.113.5", 64, o, sizeof o); assert(strcmp(o, "203.0.113.5") == 0);  /* IPv4 untouched */
    irc_ip_limit_key("2001:db8::1", 128, o, sizeof o); assert(strcmp(o, "2001:db8::1") == 0);
}

static void test_parse_fingerprint(void) {
    char out[65];
    const char *hex = "0a884e9b9cec5b74dbc7340dd46abcfa25c9f8f6177e5d0a45079c506ffae48c";
    assert(crypto_parse_fingerprint(hex, out, sizeof out) == 0 && strcmp(out, hex) == 0);
    assert(crypto_parse_fingerprint("SHA256:0A:88:4E:9B:9C:EC:5B:74:DB:C7:34:0D:D4:6A:BC:FA:25:C9:F8:F6:17:7E:5D:0A:45:07:9C:50:6F:FA:E4:8C",
                                    out, sizeof out) == 0 && strcmp(out, hex) == 0);
    assert(crypto_parse_fingerprint("0a884e9b", out, sizeof out) == -1);          /* too short */
    assert(crypto_parse_fingerprint("sha1:0a884e9b9cec5b74dbc7340dd46abcfa25c9f8f6177e5d0a45079c506ffae48c", out, sizeof out) == -1);
    assert(crypto_parse_fingerprint("zz884e9b9cec5b74dbc7340dd46abcfa25c9f8f6177e5d0a45079c506ffae48c", out, sizeof out) == -1);
}

/* Vector produced once by the Python daemon's own hashlib.scrypt (see
 * passwords.py) for password "hunter2" -- proves a config file's existing
 * password_hash (or accounts.json/chanserv.json pw_hash) keeps verifying
 * unchanged after migrating to this C port. */
static void test_scrypt_cross_compat_vector(void) {
    const char *stored =
        "scrypt$16384$8$1$d06390215212123025d912b3d1dd686d$"
        "144a5efc2b49be064c3cf1b6d6fd292c6047453d55833424ace93e2eb8304a8"
        "cc6f50cc4350ae0dd07a28464646c2c7e223852e1bc1eebb9497cd7ffab9535f1";
    assert(crypto_verify_password("hunter2", stored) == 1);
    assert(crypto_verify_password("not-hunter2", stored) == 0);
}

static void test_random_hex(void) {
    char a[32], b[32];
    crypto_random_hex(a, sizeof a, 8);
    crypto_random_hex(b, sizeof b, 8);
    assert(strlen(a) == 16);
    assert(strcmp(a, b) != 0); /* astronomically unlikely to collide */
}

static void test_hmac_hex(void) {
    char a[32], b[32], c[32];
    crypto_hmac_hex("secret1", "host.example.com", a, sizeof a, 4);
    crypto_hmac_hex("secret1", "host.example.com", b, sizeof b, 4);
    crypto_hmac_hex("secret2", "host.example.com", c, sizeof c, 4);
    assert(strlen(a) == 8);
    assert(strcmp(a, b) == 0); /* same key+msg -> same cloak token, every time */
    assert(strcmp(a, c) != 0); /* different key -> different token (not guessable without it) */
}

/* --- config ------------------------------------------------------------------ */

static void test_config_defaults(void) {
    config_t cfg;
    config_defaults(&cfg);
    assert(strcmp(cfg.server.name, "sekuri") == 0);
    assert(cfg.server.port == 6667);
    assert(cfg.security.max_nick_length == 30);
    assert(cfg.security.n_reserved_nicks == 7); /* the services bots, groupserv included */
    assert(cfg.logging.enabled == 1);
}

static void test_config_cloak_format(void) {
    char out[128];
    assert(config_format_cloak("{token}.users.{network}", "abcd1234", "sekurnet", "", out, sizeof out) == 0);
    assert(strcmp(out, "abcd1234.users.sekurnet") == 0);
    assert(config_format_cloak("{token}.{suffix}", "abcd1234", "sekurnet", "orange.es", out, sizeof out) == 0);
    assert(strcmp(out, "abcd1234.orange.es") == 0);
    assert(config_format_cloak("{bogus}", "tok", "net", "suf", out, sizeof out) == -1);
}

/* The privilege names that [[links.peers]] oper_deny and the OPERSCOPE link line carry. */
static void test_oper_priv_names(void) {
    char out[200];
    assert(oper_priv_from_csv("kill,override") == (OPER_PRIV_KILL | OPER_PRIV_OVERRIDE));
    assert(oper_priv_from_csv("-") == 0 && oper_priv_from_csv("") == 0 && oper_priv_from_csv(NULL) == 0);
    assert(oper_priv_from_csv("telepathy,auspex") == OPER_PRIV_AUSPEX); /* a name this version doesn't know is skipped */
    assert(oper_priv_from_csv("all") == OPER_PRIV_ALL);
    oper_priv_to_csv(OPER_PRIV_KILL | OPER_PRIV_AUSPEX, out, sizeof out);
    assert(strcmp(out, "kill,auspex") == 0);
    oper_priv_to_csv(0, out, sizeof out);
    assert(strcmp(out, "-") == 0);
    oper_priv_to_csv(OPER_PRIV_ALL, out, sizeof out);
    assert(oper_priv_from_csv(out) == OPER_PRIV_ALL && strstr(out, "immune") && !strstr(out, ",all"));
}

static void test_config_load_missing_file(void) {
    config_t cfg;
    char err[256];
    assert(config_load("/nonexistent/path/sekurircd.toml", &cfg, err, sizeof err) == -1);
    assert(err[0] != '\0');
}

static void write_file(const char *dir, const char *name, const char *body) {
    char path[512];
    snprintf(path, sizeof path, "%s/%s", dir, name);
    FILE *f = fopen(path, "w");
    assert(f);
    fputs(body, f);
    fclose(f);
}

static void test_links_allowed_ips_config(void) {
    char dir[64];
    snprintf(dir, sizeof dir, "/tmp/sekurircd-links-%d", (int)getpid());
    assert(mkdir(dir, 0700) == 0);
    char path[600], err[512];
    snprintf(path, sizeof path, "%s/sekurircd.toml", dir);
    config_t cfg;

    /* Hub peer with allowed_ips parses, in order, glob patterns and all. */
    write_file(dir, "sekurircd.toml",
               "[links]\nenabled = true\nmode = \"hub\"\nport = 7000\nping_interval = 60.0\n"
               "ping_timeout = 180.0\nmax_line_length = 8192\n"
               "[[links.peers]]\nname = \"leaf1\"\npassword = \"secret\"\n"
               "allowed_ips = [\"203.0.113.5\", \"10.0.0.*\"]\n");
    assert(config_load(path, &cfg, err, sizeof err) == 0);
    assert(cfg.links.n_peers == 1 && cfg.links.peers[0].n_allowed_ips == 2);
    assert(strcmp(cfg.links.peers[0].allowed_ips[0], "203.0.113.5") == 0);
    assert(strcmp(cfg.links.peers[0].allowed_ips[1], "10.0.0.*") == 0);

    /* No allowed_ips set anywhere (the default): back-compat, open to any IP. */
    write_file(dir, "sekurircd.toml",
               "[links]\nenabled = true\nmode = \"hub\"\nport = 7000\nping_interval = 60.0\n"
               "ping_timeout = 180.0\nmax_line_length = 8192\n"
               "[[links.peers]]\nname = \"leaf1\"\npassword = \"secret\"\n");
    assert(config_load(path, &cfg, err, sizeof err) == 0);
    assert(cfg.links.peers[0].n_allowed_ips == 0);

    /* A leaf-role peer (host set) can't also carry allowed_ips -- it dials
     * out, so an incoming-IP allowlist has nothing to apply to. */
    write_file(dir, "sekurircd.toml",
               "[links]\nenabled = true\nmode = \"leaf\"\nport = 7000\nping_interval = 60.0\n"
               "ping_timeout = 180.0\nmax_line_length = 8192\n"
               "[[links.peers]]\nname = \"hub1\"\nhost = \"hub.example.com\"\nport = 7000\n"
               "password = \"secret\"\nallowed_ips = [\"10.0.0.1\"]\n");
    assert(config_load(path, &cfg, err, sizeof err) != 0 && strstr(err, "allowed_ips"));

    /* The glob check link_accept() runs is the same irc_glob_match already
     * covered by test_glob_and_masks -- nothing link-specific to re-test
     * beyond confirming the config actually gets there. */
    char cmd[128];
    snprintf(cmd, sizeof cmd, "rm -rf %s", dir);
    if (system(cmd) != 0) { /* best effort */ }
}

/* An IPv6 glob written with zero-padded groups ("00c8") is read the way the server spells clients ("c8"): it used to match nothing. */
static void test_config_ipv6_glob_padding(void) {
    char dir[64];
    snprintf(dir, sizeof dir, "/tmp/sekurircd-v6glob-%d", (int)getpid());
    assert(mkdir(dir, 0700) == 0);
    char path[600], err[512];
    snprintf(path, sizeof path, "%s/sekurircd.toml", dir);
    write_file(dir, "sekurircd.toml",
               "[[classes]]\nname = \"t\"\nhosts = [\"2602:f992:00c8:b79*\", \"2a0a:4cc0:2000:11*\", \"0000:*\", \"10.0.0.*\", \"2001:0DB8:0:0:0:0:0:5\", \"2001:0db8::/32\"]\n");
    config_t cfg;
    assert(config_load(path, &cfg, err, sizeof err) == 0);
    assert(cfg.n_classes == 1 && cfg.classes[0].n_hosts == 6);
    assert(strcmp(cfg.classes[0].hosts[0], "2602:f992:c8:b79*") == 0);
    assert(strcmp(cfg.classes[0].hosts[1], "2a0a:4cc0:2000:11*") == 0); /* nothing to strip: untouched */
    assert(strcmp(cfg.classes[0].hosts[2], "0:*") == 0);
    assert(strcmp(cfg.classes[0].hosts[3], "10.0.0.*") == 0);
    assert(strcmp(cfg.classes[0].hosts[4], "2001:db8::5") == 0);        /* a plain address: rewritten as before */
    assert(strcmp(cfg.classes[0].hosts[5], "2001:0db8::/32") == 0);     /* CIDR: any spelling, left alone */
    assert(irc_ip_mask_match(cfg.classes[0].hosts[0], "2602:f992:c8:b793::1"));
    char cmd[128];
    snprintf(cmd, sizeof cmd, "rm -rf %s", dir);
    if (system(cmd) != 0) { /* best effort */ }
}

static void test_connect_flood_throttle(void) {
    cfg_security_t sec;
    memset(&sec, 0, sizeof sec);
    sec.connect_flood_max = 3;
    sec.connect_flood_window = 10.0;

    /* first 3 connects from the same IP within the window: not flooding yet */
    assert(net_connect_flood_hit(&sec, "203.0.113.9") == 0);
    assert(net_connect_flood_hit(&sec, "203.0.113.9") == 0);
    assert(net_connect_flood_hit(&sec, "203.0.113.9") == 0);
    /* 4th connect trips it */
    assert(net_connect_flood_hit(&sec, "203.0.113.9") == 1);
    /* stays tripped while still spamming within the window */
    assert(net_connect_flood_hit(&sec, "203.0.113.9") == 1);

    /* a different IP has its own independent counter */
    assert(net_connect_flood_hit(&sec, "203.0.113.10") == 0);

    /* Regression: two IPs alternating within the same second used to land on
     * the same `now % CONNECT_FLOOD_SLOTS` slot every time and evict each
     * other's counter on every call, so neither ever accumulated enough
     * count to trip -- new-IP eviction now picks the oldest/empty slot
     * instead, so each of these two keeps its own counter. */
    sec.connect_flood_max = 2;
    int tripped_a = 0, tripped_b = 0;
    for (int i = 0; i < 6; i++) {
        if (net_connect_flood_hit(&sec, "203.0.113.20")) tripped_a = 1;
        if (net_connect_flood_hit(&sec, "203.0.113.21")) tripped_b = 1;
    }
    assert(tripped_a && tripped_b);

    /* connect_flood_max <= 0 disables the check entirely */
    sec.connect_flood_max = 0;
    for (int i = 0; i < 10; i++) assert(net_connect_flood_hit(&sec, "203.0.113.11") == 0);
}

/* An ELINE on a whole address exempts it from every line, Z-lines included (a user@host or hostname ELINE never does),
 * and lifting a flood ban forgets that address's connect count so it doesn't trip again on the next connect. */
static void test_eline_address_and_unzline_flood_reset(void) {
    config_t cfg;
    config_defaults(&cfg);
    server_t srv;
    assert(server_init(&srv, &cfg) == 0);
    const char *v6 = "2402:d0c0:21::5";

    server_kline_add(&srv, "2402:d0c0:21::/64", "Connecting too fast", "connect-flood", "Z", 600);
    assert(server_kline_match(&srv, v6, NULL, v6, 0, NULL) != NULL);
    server_kline_add(&srv, "*@2402:d0c0:21::/64", "friends", "oper", "E", 0);
    assert(server_eline_ip(&srv, v6) && !server_eline_ip(&srv, "2402:d0c0:22::5"));
    assert(server_kline_match(&srv, v6, NULL, v6, 0, NULL) == NULL);
    assert(server_kline_match(&srv, "2402:d0c0:21::9", "u", "h", 0, NULL) == NULL);

    server_kline_add(&srv, "203.0.113.0/24", "bad", "oper", "Z", 0);
    server_kline_add(&srv, "bob@203.0.113.7", "one user", "oper", "E", 0);   /* user@host: K/G only, never an address */
    server_kline_add(&srv, "*@*.example.com", "a host", "oper", "E", 0);
    assert(!server_eline_ip(&srv, "203.0.113.7"));
    assert(server_kline_match(&srv, "203.0.113.7", NULL, "203.0.113.7", 0, NULL) != NULL);
    server_kline_add(&srv, "203.0.113.9", "bare form", "oper", "E", 0);
    assert(server_eline_ip(&srv, "203.0.113.9") && !server_eline_ip(&srv, "203.0.113.10"));
    assert(server_kline_match(&srv, "203.0.113.9", NULL, "203.0.113.9", 0, NULL) == NULL);
    assert(server_kline_match(&srv, "203.0.113.10", NULL, "203.0.113.10", 0, NULL) != NULL);

    /* UNZLINE of a flood ban resets the counter kept under the same key */
    srv.cfg.security.connect_flood_max = 2;
    srv.cfg.security.connect_flood_window = 10.0;
    const char *key = "2402:d0c0:21::/64";
    assert(net_connect_flood_hit(&srv.cfg.security, key) == 0);
    assert(net_connect_flood_hit(&srv.cfg.security, key) == 0);
    assert(net_connect_flood_hit(&srv.cfg.security, key) == 1);
    assert(server_kline_remove_typed(&srv, key, 'Z', "x") == 1);
    assert(net_connect_flood_hit(&srv.cfg.security, key) == 0);

    server_free_tables(&srv);
}

/* --- spam protection ---------------------------------------------------------- */

static void test_spam_config_defaults_and_template(void) {
    config_t cfg;
    config_defaults(&cfg);
    assert(cfg.spam.enabled == 0);
    assert(cfg.spam.max_targets == 5 && cfg.spam.new_user_period == 30);
    /* the shipped template must parse, with [spam] off */
    char err[256];
    assert(config_load("config/sekurircd.template.toml", &cfg, err, sizeof err) == 0);
    assert(cfg.spam.enabled == 0 && cfg.spam.filters_enabled == 1);
    assert(cfg.spam.target_window == 30 && cfg.spam.zline_duration == 3600);
    assert(strcmp(cfg.spam.limit_action, "block") == 0);
}

static void test_spam_track_limits(void) {
    client_t *cl = client_new(-1, NULL);
    assert(cl);
    int distinct, same;
    time_t t0 = 1000;
    /* same long text to 4 different targets: distinct grows, so does `same` */
    const char *tg[] = {"#a", "#b", "bob", "#c"};
    for (int i = 0; i < 4; i++) spam_track(cl, tg[i], "buy cheap stuff at my site", t0, 30, &distinct, &same);
    assert(distinct == 4 && same == 4);
    /* repeating the identical (target,text) pair doesn't add a recipient */
    spam_track(cl, "#a", "buy cheap stuff at my site", t0 + 1, 30, &distinct, &same);
    assert(distinct == 4 && same == 4);
    /* target names are case-insensitive */
    spam_track(cl, "#A", "buy cheap stuff at my site", t0 + 2, 30, &distinct, &same);
    assert(distinct == 4);
    /* different text to a new target: distinct 5, same-text stays 1 */
    spam_track(cl, "#d", "something else entirely", t0 + 3, 30, &distinct, &same);
    assert(distinct == 5 && same == 1);
    /* once the window has passed, old sends no longer count */
    spam_track(cl, "#e", "fresh", t0 + 100, 30, &distinct, &same);
    assert(distinct == 1 && same == 1);
    client_free(cl);
}

static void test_spam_filters_and_check(void) {
    config_t cfg;
    config_defaults(&cfg);
    cfg.spam.enabled = 1;
    cfg.spam.filters_file[0] = '\0'; /* memory-only rules */
    cfg.spam.new_user_period = 0;
    cfg.spam.max_targets = 4;
    cfg.spam.max_repeat = 0;
    server_t srv;
    assert(server_init(&srv, &cfg) == 0);
    client_t *cl = client_new(-1, &srv);
    cl->fd = 99; /* not a services pseudo-client; nothing is ever written to it */
    assert(cl);
    snprintf(cl->nick, sizeof cl->nick, "spammer");
    snprintf(cl->ip, sizeof cl->ip, "203.0.113.5");

    assert(spam_parse_targets("pcnN") == (SPAM_T_PRIVMSG_USER | SPAM_T_PRIVMSG_CHAN | SPAM_T_NOTICE_USER | SPAM_T_NOTICE_CHAN));
    assert(spam_parse_targets("px") == 0 && spam_parse_targets("") == 0);

    /* no rules yet: passes; then a live rule is added via the command path */
    assert(spam_check_message(&srv, cl, "#chan", "cheap VIAGRA here", 0) == 0);
    irc_message_t m;
    memset(&m, 0, sizeof m);
    const char *bad[] = {"ADD", "c", "block", "-", "ads", "\\1"};
    m.nparams = 6; for (int i = 0; i < 6; i++) m.params[i] = (char *)bad[i];
    cmd_spamfilter(&srv, cl, &m);
    assert(srv.spam_filters == NULL); /* backreference refused */
    const char *empty[] = {"ADD", "c", "block", "-", "ads", "x*"};
    for (int i = 0; i < 6; i++) m.params[i] = (char *)empty[i];
    cmd_spamfilter(&srv, cl, &m);
    assert(srv.spam_filters == NULL); /* matches the empty string: refused */
    const char *good[] = {"ADD", "c", "block", "-", "ads", "(cheap|free) +viagra"};
    for (int i = 0; i < 6; i++) m.params[i] = (char *)good[i];
    cmd_spamfilter(&srv, cl, &m);
    assert(srv.spam_filters != NULL);

    /* matches through colour codes and case; channel rule doesn't hit a PM */
    assert(spam_check_message(&srv, cl, "#chan", "CHEAP \x02\x03""4VIAGRA here", 0) == 1);
    assert(spam_check_message(&srv, cl, "@#chan", "just chatting", 0) == 0);
    assert(spam_check_message(&srv, cl, "#chan", "free viagra", 1) == 0); /* rule is PRIVMSG-only */

    assert(spam_check_message(&srv, cl, "#chan", "cheap vi\x04""FF0000,00ff00agra here", 0) == 1);
    char plain[32];
    irc_strip_formatting(plain, sizeof plain, "\x03""4,hi \x03""04,12x\x04""beer");
    assert(strcmp(plain, ",hi xbeer") == 0); /* no second colour, no six hex digits: that is text */

    /* recipient limit (4; #chan already counts as one): #x1-#x3 ok, #x4 blocked */
    assert(spam_check_message(&srv, cl, "#x1", "hello there", 0) == 0);
    assert(spam_check_message(&srv, cl, "#x2", "hello there", 0) == 0);
    assert(spam_check_message(&srv, cl, "#x3", "hello there", 0) == 0);
    assert(spam_check_message(&srv, cl, "#x4", "hello there", 0) == 1);

    /* exempt: an identified account whose registration predates
     * new_user_period skips everything (the registration time comes with the
     * services login -- a bare cl->account without it, or one too fresh, is
     * NOT exempt: see spam_check_message's trusted_account gate, closing the
     * instant-REGISTER spam bypass). */
    snprintf(cl->account, sizeof cl->account, "bob");
    snprintf(cl->acct_created_for, sizeof cl->acct_created_for, "bob");
    cl->acct_created = (long)time(NULL);
    assert(spam_check_message(&srv, cl, "#chan", "free viagra", 0) == 0);

    /* the "fresh connection can't PM users" gate: "bob" registered moments
     * ago, not yet trusted -- still blocked, same as an account that was
     * never registered at all, or no account. */
    srv.cfg.spam.new_user_period = 3600;
    assert(spam_check_message(&srv, cl, "somebody", "hi", 0) == 1);
    snprintf(cl->account, sizeof cl->account, "nosuchaccount");
    assert(spam_check_message(&srv, cl, "somebody", "hi", 0) == 1);
    cl->account[0] = '\0';
    assert(spam_check_message(&srv, cl, "somebody", "hi", 0) == 1);
    srv.cfg.spam.new_user_period = 0;

    /* master switch off = inert */
    srv.cfg.spam.enabled = 0;
    assert(spam_check_message(&srv, cl, "#chan", "free viagra", 0) == 0);
    srv.cfg.spam.enabled = 1;

    /* zline action disconnects and lists a Z-line for the IP */
    const char *zl[] = {"ADD", "c", "zline", "1h", "bot", "botnet-advert"};
    for (int i = 0; i < 6; i++) m.params[i] = (char *)zl[i];
    cmd_spamfilter(&srv, cl, &m);
    /* rule order: first (viagra) wins, so use a text that only the new rule hits */
    assert(spam_check_message(&srv, cl, "#chan", "BOTNET-ADVERT now", 0) == 1);
    assert(cl->quitting == 1);
    assert(server_kline_match(&srv, "203.0.113.5", "u", "h", 0, NULL) != NULL);
    assert(server_kline_match(&srv, "198.51.100.1", "u", "h", 0, "zz.cloak.example") == NULL);
    server_kline_add(&srv, "*@zz.cloak.example", "copied from WHOIS", "oper", "G", 0); /* a G-line on a cloak bites */
    assert(server_kline_match(&srv, "198.51.100.1", "u", "h", 0, "zz.cloak.example") != NULL);
    assert(server_kline_match(&srv, "198.51.100.1", "u", "h", 0, NULL) == NULL);

    spam_free(&srv);
    assert(srv.spam_filters == NULL);
    cl->fd = -1;
    client_free(cl);
}

/* Global rules other servers sent: replaced as a set per origin, checked behind ours, and enforced with [spam] off. */
static void test_spam_global_rules(void) {
    config_t cfg;
    config_defaults(&cfg);
    cfg.spam.enabled = 0; /* this server has the module off */
    cfg.spam.filters_file[0] = '\0';
    server_t srv;
    assert(server_init(&srv, &cfg) == 0);
    client_t *cl = client_new(-1, &srv);
    cl->fd = 99;
    snprintf(cl->nick, sizeof cl->nick, "spammer");
    snprintf(cl->ip, sizeof cl->ip, "203.0.113.6");
    assert(spam_check_message(&srv, cl, "#c", "buyspam now", 0) == 0); /* nothing known yet */

    spam_net_receive(&srv, "1HB", "ADD", "pc block - \"ad\" buyspam");
    spam_net_receive(&srv, "1HB", "ADD", "pc nonsense - \"bad action\" x"); /* refused, the rest is kept */
    spam_net_receive(&srv, "1HB", "ADD", "pc block - \"empty\" x*");        /* matches everything: refused */
    spam_net_receive(&srv, "3XX", "ADD", "pc block - \"other\" otherword");
    assert(spam_filter_count(&srv) == 2 && srv.spam_filters == NULL);
    assert(spam_check_message(&srv, cl, "#c", "BUYSPAM now", 0) == 1);   /* enforced although [spam] enabled = false */
    assert(spam_check_message(&srv, cl, "#c", "fine", 0) == 0);

    srv.cfg.spam.enabled = 1;
    spam_net_receive(&srv, "1HB", "CLEAR", NULL);                         /* only 1HB's rules go */
    assert(spam_filter_count(&srv) == 1);
    assert(spam_check_message(&srv, cl, "#c", "buyspam now", 0) == 0);
    assert(spam_check_message(&srv, cl, "#c", "an otherword", 0) == 1);
    spam_net_receive(&srv, "1HB", "ADD", "pc block - \"ad\" buyspam");
    assert(spam_check_message(&srv, cl, "#c", "buyspam now", 0) == 1);

    /* the global rules come first: an `allow` of our own can't undo the hub's rule, and our other rules still add to them */
    irc_message_t m;
    memset(&m, 0, sizeof m);
    const char *allow[] = {"ADD", "pc", "allow", "-", "ok", "buyspam"};
    m.nparams = 6; for (int i = 0; i < 6; i++) m.params[i] = (char *)allow[i];
    cmd_spamfilter(&srv, cl, &m);
    assert(spam_check_message(&srv, cl, "#c", "buyspam now", 0) == 1);
    assert(spam_check_message(&srv, cl, "#c", "an otherword", 0) == 1);
    const char *own[] = {"ADD", "pc", "block", "-", "mine", "localword"};
    for (int i = 0; i < 6; i++) m.params[i] = (char *)own[i];
    cmd_spamfilter(&srv, cl, &m);
    assert(spam_check_message(&srv, cl, "#c", "a localword", 0) == 1);

    /* the exception to a global rule is a global allow ahead of it, from the server that owns the rule */
    spam_net_receive(&srv, "1HB", "CLEAR", NULL);
    spam_net_receive(&srv, "1HB", "ADD", "pc allow - \"friends\" buyspam for friends");
    spam_net_receive(&srv, "1HB", "ADD", "pc block - \"ad\" buyspam");
    assert(spam_check_message(&srv, cl, "#c", "buyspam for friends", 0) == 0);
    assert(spam_check_message(&srv, cl, "#c", "buyspam now", 0) == 1);

    spam_free(&srv);
    assert(srv.spam_filters == NULL && srv.spam_net == NULL);
    cl->fd = -1;
    client_free(cl);
}

static void test_proc_stats(void) {
    double cpu = -1;
    long rss = -1;
    assert(proc_stats(getpid(), &cpu, &rss) == 0);
    assert(rss > 0);
    assert(cpu >= 0);
    /* a pid this large is never a live process */
    assert(proc_stats((pid_t)999999, &cpu, &rss) == -1);
}


/* The flood guard: a multiline message may go over the limit once, and pays it back. */
static void test_flood_multiline(void) {
    client_t *c = client_new(-1, NULL);
    for (int i = 0; i < 20; i++) assert(client_flood_ok(c, 20, 1.0));
    assert(!client_flood_ok(c, 20, 1.0)); /* no multiline message: 20 and no more */
    c->flood_window_start -= 5;
    assert(client_flood_ok(c, 20, 1.0) && c->flood_count == 1);
    c->flood_window_start += 3600; /* the clock was set back an hour: a new window, not one that never ends */
    assert(client_flood_ok(c, 20, 1.0) && c->flood_count == 1);

    c->flood_ml = 1; /* BATCH + */
    for (int i = 0; i < 45; i++) assert(client_flood_ok(c, 20, 1.0));
    assert(!client_flood_ok(c, 20, 1.0)); /* 20 + 24 + 2 is the most */
    c->flood_window_start -= 1;
    assert(client_flood_ok(c, 20, 1.0) && c->flood_count >= 8 && c->flood_ml); /* 47 - 20, + this one (less if the clock just ticked) */
    c->flood_window_start -= 10;
    assert(client_flood_ok(c, 20, 1.0) && c->flood_count == 1 && !c->flood_ml); /* paid back: the plain limit again */

    int windows = 0, ok = 1; /* one full message in every window is still a flood */
    while (ok && windows < 20) {
        c->flood_ml = 1;
        for (int i = 0; i < 26 && ok; i++) ok = client_flood_ok(c, 20, 1.0);
        c->flood_window_start -= 1;
        windows++;
    }
    assert(!ok && windows > 1 && windows < 10);
    client_free(c);
}

static void test_channel_mode_piece(void) {
    const char *args[] = {"m0", "m1", "m2", "key", "9"}, *modes = "+bnb-b+k-tl+l", *out[2];
    char sign = '+', flags[64];
    int ai = 0, n;
    /* two arguments a line; a letter without one goes along, "-l" takes none, "+l" does */
    static const char *const want[][3] = {{"+bnb", "m0", "m1"}, {"-b+k-tl", "m2", "key"}, {"+l", "9", NULL}};
    for (int i = 0; i < 3; i++) {
        assert(channel_mode_piece(&modes, &sign, args, 5, &ai, 2, 100, flags, sizeof flags, out, &n) > 0);
        assert(strcmp(flags, want[i][0]) == 0 && n == (want[i][2] ? 2 : 1) && strcmp(out[0], want[i][1]) == 0);
        assert(!want[i][2] || strcmp(out[1], want[i][2]) == 0);
    }
    assert(channel_mode_piece(&modes, &sign, args, 5, &ai, 2, 100, flags, sizeof flags, out, &n) == 0);
    /* by size: one argument at least, however little room */
    modes = "-bb"; sign = '+'; ai = 0;
    assert(channel_mode_piece(&modes, &sign, args, 5, &ai, 2, 3, flags, sizeof flags, out, &n) == 1 && strcmp(flags, "-b") == 0 && n == 1);
    assert(channel_mode_piece(&modes, &sign, args, 5, &ai, 2, 0, flags, sizeof flags, out, &n) == 1 && strcmp(flags, "-b") == 0 && strcmp(out[0], "m1") == 0);
}

/* Regression for the MODE stack overflow: cmd_apply_channel_mode's bounds
 * guard used to sit at the BOTTOM of its loop, and the argument-free-flag
 * branch ended in `continue`, jumping straight over it. "MODE #c +nnnn..."
 * with a few hundred letters then wrote every one of them into a 64-byte
 * stack array -- reachable by any channel operator, and creating a channel
 * makes you one. */
static void test_channel_mode_string_cannot_overflow(void) {
    log_config_t lcfg = {0};
    lcfg.enabled = 0;
    lcfg.level = LOG_CRITICAL; /* keep the handler's log_info off stderr */
    log_init(&lcfg, 0);

    server_t srv;
    memset(&srv, 0, sizeof srv);
    config_defaults(&srv.cfg);

    /* fd 1 is never written to here: client_send only appends to sbuf. */
    client_t *cl = client_new(1, &srv);
    assert(cl != NULL);
    snprintf(cl->nick, sizeof cl->nick, "op");
    snprintf(cl->user, sizeof cl->user, "u");
    snprintf(cl->host, sizeof cl->host, "h");

    channel_t *chan = channel_new("#c", "#c");
    assert(chan != NULL);
    member_t *m = channel_add_member(chan, cl);
    assert(m != NULL);
    m->rank = RANK_OP;

    char modes[602];
    modes[0] = '+';
    memset(modes + 1, 'n', 600);
    modes[601] = '\0';
    cmd_apply_channel_mode(&srv, cl, chan, modes, NULL, 0, 1);

    /* The mode itself still applies; what it emits stays one sane MODE line
     * rather than hundreds of repeated letters. */
    assert(chan->modes & CMODE_N);
    assert(cl->sbuf_len > 0);
    assert(cl->sbuf_len < 200);

    /* Alternating signs exercise the same guard from the other direction. */
    for (size_t i = 0; i < sizeof modes - 1; i++) modes[i] = (i % 2) ? 'n' : '-';
    modes[sizeof modes - 1] = '\0';
    cl->sbuf_len = 0;
    cmd_apply_channel_mode(&srv, cl, chan, modes, NULL, 0, 1);
    assert(cl->sbuf_len < 200);

    channel_free(chan);
    client_free(cl);
}

/* K and G match user@host as well as the IP; Z stays IP-only because it is
 * applied at accept(), before any user/host exists. */
static void test_line_mask_hits(void) {
    assert(server_line_mask_hits("203.0.113.*", "Z", "203.0.113.7", "bob", "host.example", 0));
    assert(!server_line_mask_hits("*.example", "Z", "203.0.113.7", "bob", "host.example", 0));

    assert(server_line_mask_hits("203.0.113.*", "K", "203.0.113.7", "bob", "host.example", 0));
    assert(server_line_mask_hits("*.example", "K", "203.0.113.7", "bob", "host.example", 0));
    /* both ident spellings, so an oper needn't know whether identd answered */
    assert(server_line_mask_hits("~bob@host.example", "K", "203.0.113.7", "bob", "host.example", 0));
    assert(server_line_mask_hits("bob@host.example", "K", "203.0.113.7", "bob", "host.example", 1));
    assert(!server_line_mask_hits("*.other", "K", "203.0.113.7", "bob", "host.example", 0));

    /* the cloak: K/G/E-lines and shuns match it (an oper copies it from WHOIS), a Z-line never, the vhost never */
    client_t *c = client_new(-1, NULL);
    snprintf(c->ip, sizeof c->ip, "203.0.113.7"), snprintf(c->user, sizeof c->user, "bob");
    snprintf(c->realhost, sizeof c->realhost, "host.example"), snprintf(c->cloak, sizeof c->cloak, "a1b2c3d4.users.net");
    snprintf(c->host, sizeof c->host, "shared.vhost.example");
    assert(server_client_line_hits("*@a1b2c3d4.users.net", "G", c) && server_client_line_hits("*@*.users.net", "K", c));
    assert(!server_client_line_hits("a1b2c3d4.users.net", "Z", c));
    assert(!server_client_line_hits("*@shared.vhost.example", "G", c));
    assert(server_client_line_hits("*@host.example", "G", c)); /* the real host as before */
    c->cloak[0] = '\0';
    assert(!server_client_line_hits("*@a1b2c3d4.users.net", "G", c));
    client_free(c);
}

/* Tiny runner: the old main() printed a hardcoded "0 assertions across 24
 * tests" regardless of what actually ran, which is worse than no count. */
static int g_tests_run;

/* --- Protection bundle ------------------------------------------------------ */

static void test_protection_pure_helpers(void) {
    assert(protection_find((const unsigned char *)"abc\0def", 7, "def") == 4); /* binary-safe past a NUL */
    assert(protection_find((const unsigned char *)"abc", 3, "abcd") == -1);
    assert(protection_find((const unsigned char *)"abc", 3, "") == -1);

    char out[64];
    protection_expand("%i listed in %t (%r) 100%%", "1.2.3.4", "zone.example", "drone", out, sizeof out);
    assert(strcmp(out, "1.2.3.4 listed in zone.example (drone) 100%") == 0);
    protection_expand("port %p %z", "1.2.3.4", "socks5", "1080", out, sizeof out);
    assert(strcmp(out, "port 1080 %z") == 0); /* unknown escapes pass through */
    protection_expand("%i%i%i%i%i%i%i%i%i%i", "255.255.255.255", "", "", out, 20);
    assert(strlen(out) == 19); /* truncates, always terminates */

    unsigned char b[512];
    size_t n = protection_probe_bytes(SCAN_SOCKS4, "1.2.3.4", 6667, 0, b, sizeof b);
    static const unsigned char s4[] = {4, 1, 0x1a, 0x0b, 1, 2, 3, 4, 0};
    assert(n == sizeof s4 && memcmp(b, s4, n) == 0);
    n = protection_probe_bytes(SCAN_SOCKS5, "1.2.3.4", 6667, 0, b, sizeof b);
    static const unsigned char s5a[] = {5, 1, 0};
    assert(n == 3 && memcmp(b, s5a, n) == 0);
    n = protection_probe_bytes(SCAN_SOCKS5, "1.2.3.4", 6667, 1, b, sizeof b);
    static const unsigned char s5b[] = {5, 1, 0, 1, 1, 2, 3, 4, 0x1a, 0x0b};
    assert(n == sizeof s5b && memcmp(b, s5b, n) == 0);
    n = protection_probe_bytes(SCAN_HTTP, "1.2.3.4", 6667, 0, b, sizeof b);
    assert(n && strncmp((char *)b, "CONNECT 1.2.3.4:6667 HTTP/1.0\r\n\r\n", n) == 0 && n == 33);
    n = protection_probe_bytes(SCAN_HTTPPOST, "1.2.3.4", 6667, 0, b, sizeof b);
    assert(n && strncmp((char *)b, "POST http://1.2.3.4:6667/ HTTP/1.0\r\n", 36) == 0);
    assert(protection_probe_bytes(SCAN_HTTP, "not-an-ip", 1, 0, b, sizeof b) == 0);

    assert(config_scan_proto_parse("SOCKS5") == SCAN_SOCKS5 && config_scan_proto_parse("http") == SCAN_HTTP);
    assert(config_scan_proto_parse("gopher") == 0);
}

/* Fake zones for the DNSBL lookups (this one wins over libc's): "two" lists an address twice, "none" doesn't, "dead" never
 * answers in time. */
static atomic_int g_dead_asked;
int getaddrinfo(const char *name, const char *port, const struct addrinfo *hints, struct addrinfo **res) {
    (void)port; (void)hints;
    static struct sockaddr_in sa[2];
    static struct addrinfo ai[2];
    if (strstr(name, ".dead.test")) { atomic_fetch_add(&g_dead_asked, 1); sleep(2); return EAI_AGAIN; }
    if (strcmp(name, "7.100.51.198.two.test") != 0) return EAI_NONAME;
    for (int i = 0; i < 2; i++) {
        sa[i].sin_family = AF_INET;
        sa[i].sin_addr.s_addr = htonl(i ? 0x7f000008 : 0x7f000013); /* 127.0.0.19, 127.0.0.8 */
        ai[i].ai_family = AF_INET;
        ai[i].ai_addr = (struct sockaddr *)&sa[i];
        ai[i].ai_addrlen = sizeof sa[i];
        ai[i].ai_next = i ? NULL : &ai[1];
    }
    *res = ai;
    return 0;
}
void freeaddrinfo(struct addrinfo *ai) { (void)ai; }

static job_result_t dnsbl_ask(const char *z0, const char *z1) {
    job_t j;
    job_result_t r;
    memset(&j, 0, sizeof j);
    j.type = JOB_DNSBL;
    j.timeout = 0.5;
    snprintf(j.ip, sizeof j.ip, "198.51.100.7");
    j.n_zones = 2;
    j.zones = calloc(2, sizeof *j.zones);
    snprintf(j.zones[0], sizeof j.zones[0], "%s", z0);
    snprintf(j.zones[1], sizeof j.zones[1], "%s", z1);
    assert(worker_submit(&j) == 0);
    for (int i = 0; i < 500; i++) {
        if (worker_poll_results(&r, 1) == 1) return r;
        nanosleep(&(struct timespec){0, 10000000}, NULL);
    }
    assert(!"no DNSBL result");
    return r;
}

static void test_dnsbl_lookup(void) {
    worker_pool_start();
    job_result_t r = dnsbl_ask("none.test", "two.test");
    assert(r.zone_code[0][0] == -1);
    assert(r.zone_code[1][0] == 19 && r.zone_code[1][1] == 8 && r.zone_code[1][2] == -1); /* every reason, not only the first */
    for (int i = 0; i < 3; i++) { /* a zone that doesn't answer takes nothing from the others */
        assert(!worker_zone_down("dead.test"));
        r = dnsbl_ask("dead.test", "two.test");
        assert(r.success && r.zone_code[0][0] == -1 && r.zone_code[1][0] == 19);
    }
    assert(worker_zone_down("dead.test") && !worker_zone_down("two.test"));
    int asked = atomic_load(&g_dead_asked);
    r = dnsbl_ask("dead.test", "two.test"); /* and is left alone after a few tries */
    assert(r.zone_code[1][1] == 8 && atomic_load(&g_dead_asked) == asked);
    worker_pool_stop();
}

static void test_protection_bl_match(void) {
    cfg_protection_t p;
    memset(&p, 0, sizeof p);
    p.n_blacklists = 3;
    /* zone 0: exact codes, unknown listings NOT banned */
    snprintf(p.blacklists[0].zone, CFG_STR, "a.example");
    p.blacklists[0].n_replies = 2;
    p.blacklists[0].replies[0].code = 1; snprintf(p.blacklists[0].replies[0].text, CFG_STR, "open proxy");
    p.blacklists[0].replies[1].code = 5; snprintf(p.blacklists[0].replies[1].text, CFG_STR, "drone");
    /* zone 1: bitmask */
    snprintf(p.blacklists[1].zone, CFG_STR, "b.example");
    p.blacklists[1].bitmask = 1;
    p.blacklists[1].n_replies = 1;
    p.blacklists[1].replies[0].code = 4; snprintf(p.blacklists[1].replies[0].text, CFG_STR, "exploit");
    /* zone 2: no reply rules -- any listing bans */
    snprintf(p.blacklists[2].zone, CFG_STR, "c.example");

    char text[64];
    int16_t codes[3][BL_CODES];
    memset(codes, 0xff, sizeof codes); /* all -1 */
    assert(protection_bl_match(&p, codes, 3, text, sizeof text) == -1);      /* nothing listed */
    codes[0][0] = 5;
    assert(protection_bl_match(&p, codes, 3, text, sizeof text) == 0 && strcmp(text, "drone") == 0);
    codes[0][0] = 9;                                                            /* listed, unknown code, ban_unknown=0 */
    assert(protection_bl_match(&p, codes, 3, text, sizeof text) == -1);
    p.blacklists[0].ban_unknown = 1;
    assert(protection_bl_match(&p, codes, 3, text, sizeof text) == 0 && strcmp(text, "reply 9") == 0);
    codes[0][0] = -1; codes[1][0] = 6;                                             /* 6 = 4|2: the exploit bit is set */
    assert(protection_bl_match(&p, codes, 3, text, sizeof text) == 1 && strcmp(text, "exploit") == 0);
    codes[1][0] = 3;                                                            /* 3 = 2|1: no exploit bit */
    assert(protection_bl_match(&p, codes, 3, text, sizeof text) == -1);
    codes[2][0] = 2;
    assert(protection_bl_match(&p, codes, 3, text, sizeof text) == 2);
    codes[2][0] = -1;
    p.blacklists[0].ban_unknown = 0;
    codes[0][0] = 9; codes[0][1] = 5;                                         /* listed twice: the second reason bans */
    assert(protection_bl_match(&p, codes, 3, text, sizeof text) == 0 && strcmp(text, "drone") == 0);

    assert(protection_bl_code(0x7f000003) == 3);
    assert(protection_bl_code(0x5db8d845) == -1);  /* 93.184.216.69: a resolver that answers every name */
    assert(protection_bl_code(0x7ffffffe) == -1);  /* 127.255.255.254: Spamhaus, query refused */

    p.n_exempt = 1;
    snprintf(p.exempt[0], CFG_MASK, "10.*");
    assert(protection_exempt(&p, "10.1.2.3") && !protection_exempt(&p, "11.1.2.3"));
}

static void test_protection_bundle_config(void) {
    char dir[64];
    snprintf(dir, sizeof dir, "/tmp/sekurircd-prot-%d", (int)getpid());
    assert(mkdir(dir, 0700) == 0);
    char main_path[600], err[512], cwd[400];
    snprintf(main_path, sizeof main_path, "%s/sekurircd.toml", dir);
    config_t cfg;

    /* No bundle file: legacy keys and [dnsbl] carry on, [dnsbl] is adapted. */
    write_file(dir, "sekurircd.toml",
               "[security]\nmax_connections_per_ip = 7\n[dnsbl]\nenabled = true\nzones = [\"z.example\"]\n"
               "action = \"kline\"\nkline_duration = \"2h\"\nlookup_url = \"https://x/?ip={ip}\"\n");
    assert(config_load(main_path, &cfg, err, sizeof err) == 0);
    assert(!cfg.protection.loaded && cfg.security.max_connections_per_ip == 7);
    assert(cfg.protection.n_blacklists == 1 && cfg.protection.bl_legacy && cfg.protection.bl_enabled);
    assert(strcmp(cfg.protection.bl_action, "zline") == 0 && strcmp(cfg.protection.bl_ban_duration, "2h") == 0);
    assert(strstr(cfg.protection.blacklists[0].reason, "https://x/?ip=%i") != NULL);
    assert(!cfg.protection.scan_enabled);

    /* Bundle present: it overlays only the keys it sets. */
    write_file(dir, "protection.toml",
               "[connection]\nmax_connections = 9\n[flood]\nmax_msgs = 3\n"
               "[spam]\nenabled = true\nmax_repeat = 2\n[exempt]\nips = [\"10.*\"]\n");
    assert(config_load(main_path, &cfg, err, sizeof err) == 0);
    assert(cfg.protection.loaded && cfg.security.max_connections == 9);
    assert(cfg.security.max_connections_per_ip == 7);           /* untouched: file didn't set it */
    assert(cfg.security.flood_max_msgs == 3 && cfg.security.flood_window == 1.0);
    assert(cfg.spam.enabled == 1 && cfg.spam.max_repeat == 2 && cfg.spam.max_targets == 5);
    assert(cfg.protection.n_exempt == 1);
    assert(cfg.protection.n_blacklists == 1 && cfg.protection.bl_legacy); /* no [blacklist]: legacy zones stay */

    /* An explicit [blacklist] wins over [dnsbl], and an explicit off stays off. */
    write_file(dir, "protection.toml", "[blacklist]\nenabled = false\n");
    assert(config_load(main_path, &cfg, err, sizeof err) == 0);
    assert(!cfg.protection.bl_enabled);

    /* Validation: each names the offending key. */
    write_file(dir, "protection.toml", "[scanner]\nenabled = true\nprotocols = [\"socks5:1080\"]\n");
    assert(config_load(main_path, &cfg, err, sizeof err) != 0 && strstr(err, "scanner.target.ip"));
    write_file(dir, "protection.toml", "[scanner]\nprotocols = [\"gopher:70\"]\n");
    assert(config_load(main_path, &cfg, err, sizeof err) != 0 && strstr(err, "scanner.protocols"));
    write_file(dir, "protection.toml", "[scanner]\nprotocols = [\"socks5:99999\"]\n");
    assert(config_load(main_path, &cfg, err, sizeof err) != 0);
    write_file(dir, "protection.toml", "[scanner]\naction = \"nuke\"\n");
    assert(config_load(main_path, &cfg, err, sizeof err) != 0 && strstr(err, "scanner.action"));
    write_file(dir, "protection.toml", "[[blacklist.zone]]\nname = \"z\"\ntype = \"weird\"\n");
    assert(config_load(main_path, &cfg, err, sizeof err) != 0 && strstr(err, "blacklist.zone.type"));
    write_file(dir, "protection.toml", "[[blacklist.zone]]\nname = \"z\"\nreplies = [\"nocolon\"]\n");
    assert(config_load(main_path, &cfg, err, sizeof err) != 0 && strstr(err, "replies"));
    write_file(dir, "protection.toml", "[flood]\nmax_msgs = 0\n");
    assert(config_load(main_path, &cfg, err, sizeof err) != 0 && strstr(err, "flood.max_msgs"));
    write_file(dir, "protection.toml", "this is = = not toml\n");
    assert(config_load(main_path, &cfg, err, sizeof err) != 0 && strstr(err, "protection.toml"));

    /* A complete scanner config parses, with the built-in target strings. */
    write_file(dir, "protection.toml",
               "[scanner]\nenabled = true\nnegcache = \"1h\"\nprotocols = [\"http:8080\", \"SOCKS4:1080\", \"socks5:1080\"]\n"
               "[scanner.target]\nip = \"203.0.113.10\"\nport = 6668\n");
    assert(config_load(main_path, &cfg, err, sizeof err) == 0);
    assert(cfg.protection.scan_enabled && cfg.protection.n_protocols == 3 && cfg.protection.scan_negcache == 3600);
    assert(cfg.protection.protocols[1].type == SCAN_SOCKS4 && cfg.protection.protocols[1].port == 1080);
    assert(cfg.protection.target_port == 6668 && cfg.protection.n_target_strings == 3);
    assert(strstr(cfg.protection.target_strings[0], "Looking up your hostname"));

    /* protection_file = "" never looks for one. */
    write_file(dir, "sekurircd.toml", "[security]\nprotection_file = \"\"\n");
    assert(config_load(main_path, &cfg, err, sizeof err) == 0 && !cfg.protection.loaded);

    /* The shipped template must parse as a bundle file, safely off/inert. */
    assert(getcwd(cwd, sizeof cwd));
    char body[900];
    snprintf(body, sizeof body, "[security]\nprotection_file = \"%s/config/protection.template.toml\"\n", cwd);
    write_file(dir, "sekurircd.toml", body);
    assert(config_load(main_path, &cfg, err, sizeof err) == 0);
    assert(cfg.protection.loaded && !cfg.protection.scan_enabled && !cfg.protection.bl_legacy);
    assert(cfg.protection.bl_enabled && cfg.protection.n_blacklists == 2);
    assert(strcmp(cfg.protection.blacklists[0].zone, "rbl.efnetrbl.org") == 0 && cfg.protection.blacklists[0].n_replies == 5);
    assert(cfg.protection.n_protocols >= 4 && cfg.protection.n_exempt == 1);
    assert(strcmp(cfg.security.connect_flood_kline_duration, "10m") == 0 && cfg.spam.enabled == 0);

    /* ...and so must the main template, which no longer carries those sections. */
    write_file(dir, "sekurircd.toml", "");
    snprintf(body, sizeof body, "cp config/sekurircd.template.toml %s/sekurircd.toml", dir);
    assert(system(body) == 0);
    assert(config_load(main_path, &cfg, err, sizeof err) == 0);
    assert(!cfg.dnsbl.enabled && !cfg.protection.bl_legacy);

    snprintf(body, sizeof body, "rm -rf %s", dir);
    assert(system(body) == 0);
}

#define RUN(t) do { t(); g_tests_run++; } while (0)

static void test_build_truncates_and_defangs(void) {
    char out[64];
    char longtxt[300]; memset(longtxt, 'x', sizeof longtxt - 1); longtxt[sizeof longtxt - 1] = '\0';
    const char *p[] = {"#c"};
    int n = irc_build(out, sizeof out, NULL, 0, "n!u@h", "TOPIC", p, 1, longtxt);
    assert(n > 0 && (size_t)n == strlen(out) && n < (int)sizeof out);
    assert(strncmp(out, ":n!u@h TOPIC #c :xxx", 20) == 0); /* text truncated, line still well-formed */
    const char *bad[] = {"a b", "", ":x"};
    irc_build(out, sizeof out, NULL, 0, NULL, "CMD", bad, 3, "t");
    assert(strcmp(out, "CMD a_b * _x :t") == 0);
}

static void test_modes_string_flood_throttle_and_lazy_masklist(void) {
    channel_t *c = channel_new("#t", "#t");
    c->modes |= CMODE_N | CMODE_FLOOD | CMODE_JTHROT;
    c->flood_lines = 5; c->flood_secs = 3; c->jt_joins = 2; c->jt_secs = 10;
    char out[160];
    channel_modes_string(c, out, sizeof out);
    assert(strcmp(out, "+nfj 5:3 2:10") == 0);
    assert(c->bans.masks == NULL && c->bans.n == 0); /* no ban list allocated until the first +b */
    assert(masklist_add(&c->bans, "a!*@*") == 0 && c->bans.masks != NULL && c->bans.n == 1);
    assert(masklist_add(&c->bans, "a!*@*") == -1); /* duplicate */
    unsigned g = c->bans.gen;
    assert(masklist_del(&c->bans, "a!*@*") == 0 && c->bans.gen != g && c->bans.n == 0);
    channel_free(c);
}

static void test_history_ring_and_timestamps(void) {
    char ts[40];
    irc_iso8601_from_ms(ts, sizeof ts, 1700000000123LL);
    assert(strcmp(ts, "2023-11-14T22:13:20.123Z") == 0);
    assert(irc_parse_iso8601_ms("2023-11-14T22:13:20.123Z") == 1700000000123LL);
    assert(irc_parse_iso8601_ms("2023-11-14T22:13:20Z") == 1700000000000LL);
    assert(irc_parse_iso8601_ms("garbage") == -1 && irc_parse_iso8601_ms("2023-13-01T00:00:00.000Z") == -1);
    hist_buf_t b;
    memset(&b, 0, sizeof b);
    for (int i = 0; i < 5; i++) {
        char id[8];
        snprintf(id, sizeof id, "m%d", i);
        hist_entry_t e = {.ms = 1000 + i, .msgid = id, .text = "x"};
        hist_buf_add(&b, 3, &e);
    }
    assert(b.n == 3 && strcmp(hist_buf_at(&b, 0)->msgid, "m2") == 0 && strcmp(hist_buf_at(&b, 2)->msgid, "m4") == 0);
    assert(hist_buf_at(&b, 3) == NULL && b.last_ms == 1004);
    assert(b.alloc == 3 && strcmp(hist_buf_at(&b, 1)->text, "x") == 0 && hist_buf_at(&b, 0)->account[0] == '\0');
    hist_buf_clear(&b);
    assert(b.n == 0 && b.e == NULL);
    { /* grows on demand, never past the cap */
        hist_entry_t e = {.ms = 1, .msgid = "a"};
        for (int i = 0; i < 2; i++) hist_buf_add(&b, 50, &e);
        assert(b.n == 2 && b.alloc == 4);
        hist_buf_clear(&b);
    }
    char k1[160], k2[160];
    history_key_dm(k1, sizeof k1, "Bob", "alice");
    history_key_dm(k2, sizeof k2, "ALICE", "bob");
    assert(strcmp(k1, k2) == 0 && history_key_is_dm(k1)); /* order and case don't matter */
}

static void test_websocket_helpers(void) {
    char acc[64];
    assert(ws_accept_key("dGhlIHNhbXBsZSBub25jZQ==", acc, sizeof acc) == 0); /* RFC 6455 section 1.3 example */
    assert(strcmp(acc, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=") == 0);
    ws_request_t r;
    assert(ws_parse_request("GET / HTTP/1.1\r\nHost: x\r\nUpgrade: WebSocket\r\nConnection: Upgrade\r\n"
                            "sec-websocket-key: abc==\r\nOrigin: https://a.b\r\nX-Forwarded-For: 198.51.100.4, 10.0.0.1", &r) == 0);
    assert(strcmp(r.key, "abc==") == 0 && strcmp(r.origin, "https://a.b") == 0 && strcmp(r.forwarded, "198.51.100.4, 10.0.0.1") == 0);
    /* the client controls the left of the list: only the rightmost non-proxy entry counts */
    char fwd[64];
    const char proxies[2][CFG_MASK] = {"127.0.0.1", "10.*"};
    assert(ws_forwarded_client("6.6.6.6, 198.51.100.4", proxies, 1, fwd, sizeof fwd) == 0 && strcmp(fwd, "198.51.100.4") == 0);
    assert(ws_forwarded_client("6.6.6.6, 198.51.100.4, 10.0.0.1", proxies, 2, fwd, sizeof fwd) == 0 && strcmp(fwd, "198.51.100.4") == 0);
    assert(ws_forwarded_client(" 203.0.113.9 ", proxies, 2, fwd, sizeof fwd) == 0 && strcmp(fwd, "203.0.113.9") == 0);
    assert(!r.proto && !r.https);
    assert(ws_parse_request("GET / HTTP/1.1\r\nUpgrade: websocket\r\nSec-WebSocket-Key: k\r\nX-Forwarded-Proto: https", &r) == 0 && r.https);
    assert(ws_parse_request("GET / HTTP/1.1\r\nUpgrade: websocket\r\nSec-WebSocket-Key: k\r\nX-Forwarded-Proto: https, http", &r) == 0 && !r.https);
    assert(ws_parse_request("GET / HTTP/1.1\r\nUpgrade: websocket\r\nSec-WebSocket-Key: k\r\nSec-WebSocket-Protocol: binary.ircv3.net, text.ircv3.net", &r) == 0 && r.proto == WS_PROTO_TEXT);
    assert(ws_parse_request("GET / HTTP/1.1\r\nUpgrade: websocket\r\nSec-WebSocket-Key: k\r\nSec-WebSocket-Protocol: binary.ircv3.net", &r) == 0 && r.proto == WS_PROTO_BINARY);
    assert(ws_parse_request("GET / HTTP/1.1\r\nUpgrade: websocket\r\nSec-WebSocket-Key: k\r\nSec-WebSocket-Protocol: chat, v1.example", &r) == 0 && r.proto == 0);
    assert(ws_parse_request("GET / HTTP/1.1\r\nUpgrade: websocket\r\nSec-WebSocket-Key: k", &r) == 0 && r.proto == 0);
    char resp[256];
    assert(ws_build_response("k", WS_PROTO_TEXT, resp, sizeof resp) > 0 && strstr(resp, "Sec-WebSocket-Protocol: text.ircv3.net\r\n\r\n"));
    assert(ws_build_response("k", WS_PROTO_BINARY, resp, sizeof resp) > 0 && strstr(resp, "Sec-WebSocket-Protocol: binary.ircv3.net\r\n\r\n"));
    assert(ws_build_response("k", 0, resp, sizeof resp) > 0 && !strstr(resp, "Sec-WebSocket-Protocol"));
    assert(ws_parse_request("GET / HTTP/1.1\r\nHost: x", &r) == -1);
    /* a masked client text frame "hi" */
    unsigned char f[] = {0x81, 0x82, 1, 2, 3, 4, 'h' ^ 1, 'i' ^ 2};
    int op, fin; unsigned char *pl; size_t pn, used;
    assert(ws_decode_frame(f, sizeof f, &op, &fin, &pl, &pn, &used) == 1);
    assert(op == 1 && fin && pn == 2 && memcmp(pl, "hi", 2) == 0 && used == sizeof f);
    assert(ws_decode_frame(f, 5, &op, &fin, &pl, &pn, &used) == 0); /* truncated: need more */
    unsigned char unmasked[] = {0x81, 0x02, 'h', 'i'};
    assert(ws_decode_frame(unmasked, sizeof unmasked, &op, &fin, &pl, &pn, &used) == -1);
    unsigned char out[32];
    size_t n = ws_encode_frame(out, 1, (const unsigned char *)"hello", 5);
    assert(n == 7 && out[0] == 0x81 && out[1] == 5 && memcmp(out + 2, "hello", 5) == 0);
}

static void test_extbans_r_z(void) {
    channel_t *c = channel_new("#x", "#x");
    masklist_add(&c->bans, "~r:*bot*");
    ban_extra_t e = {"a Botty real name", 0, NULL};
    channel_set_ban_extra(&e);
    assert(channel_is_banned(c, "n", "u", "h", "h", "203.0.113.1", "", 0));
    ban_extra_t e2 = {"someone else", 0, NULL};
    channel_set_ban_extra(&e2);
    assert(!channel_is_banned(c, "n", "u", "h", "h", "203.0.113.1", "", 0));
    masklist_add(&c->bans, "~z");
    ban_extra_t e3 = {"someone else", 1, NULL};
    channel_set_ban_extra(&e3);
    assert(channel_is_banned(c, "n", "u", "h", "h", "203.0.113.1", "", 0)); /* TLS user hit by ~z */
    channel_set_ban_extra(NULL);
    assert(!channel_is_banned(c, "n", "u", "h", "h", "203.0.113.1", "", 0)); /* no context: r/z never match */
    channel_free(c);
}

static void test_scram_sha256_rfc7677(void) {
    /* RFC 7677 section 3: user "user", password "pencil", salt W22ZaJ0SNY7soEsUEjb6gQ==, i=4096 */
    unsigned char salt[32];
    assert(scram_b64_decode("W22ZaJ0SNY7soEsUEjb6gQ==", salt, sizeof salt) == 16);
    scram_verifier_t v;
    assert(scram_derive("pencil", salt, 16, 4096, &v) == 0);
    const char *am = "n=user,r=rOprNGfwEbeRWgbNEkqO,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,"
                     "s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096,c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0";
    unsigned char proof[48], sig[32], expect_sig[48];
    assert(scram_b64_decode("dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=", proof, sizeof proof) == 32);
    assert(scram_check_proof(&v, am, proof, sig) == 1);
    assert(scram_b64_decode("6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=", expect_sig, sizeof expect_sig) == 32);
    assert(memcmp(sig, expect_sig, 32) == 0); /* ServerSignature from the RFC */
    proof[0] ^= 1;
    assert(scram_check_proof(&v, am, proof, sig) == 0);
    char str[300];
    scram_verifier_to_string(&v, str, sizeof str);
    scram_verifier_t v2;
    assert(scram_verifier_from_string(str, &v2) == 0 && v2.iter == 4096 && memcmp(v2.stored_key, v.stored_key, 32) == 0);
}

static void test_proxy_v2_parse(void) {
    unsigned char h[28] = {'\r', '\n', '\r', '\n', 0, '\r', '\n', 'Q', 'U', 'I', 'T', '\n', 0x21, 0x11, 0, 12,
                          198, 51, 100, 9, 10, 0, 0, 1, 0x9c, 0x40, 0x1a, 0x0b};
    char ip[64]; int port = 0; size_t used = 0;
    assert(irc_proxy_v2_parse(h, sizeof h, ip, sizeof ip, &port, &used) == 1);
    assert(strcmp(ip, "198.51.100.9") == 0 && port == 40000 && used == 28);
    assert(irc_proxy_v2_parse(h, 20, ip, sizeof ip, &port, &used) == 0); /* truncated */
    h[12] = 0x11; /* version 1 in the v2 slot */
    assert(irc_proxy_v2_parse(h, sizeof h, ip, sizeof ip, &port, &used) == -1);
    unsigned char junk[16] = {'G', 'E', 'T'};
    assert(irc_proxy_v2_parse(junk, sizeof junk, ip, sizeof ip, &port, &used) == -1);
}

static void test_parse_duration_overflow(void) {
    assert(irc_parse_duration("99999999999999999999999999d") > 0); /* clamps, no signed overflow */
    assert(irc_parse_duration("90m") == 5400 && irc_parse_duration("x") == -1);
}

static void test_parse_token_cap_and_names(void) {
    char line[512];
    int n = snprintf(line, sizeof line, "MODE #c +k");
    for (int i = 0; i < 300; i++) line[n++] = ' ';
    n += snprintf(line + n, sizeof line - (size_t)n, "a b");
    irc_message_t m;
    assert(irc_parse_line(line, &m) == -1); /* cap hit with spaces left over: refuse, don't smuggle a spaced param */
    assert(irc_valid_channel("##linux", 50) && irc_valid_channel("#c++", 50) && irc_valid_channel("#foo.bar", 50));
    assert(!irc_valid_channel("#a,b", 50) && !irc_valid_channel("#a b", 50) && !irc_valid_channel("#a*", 50));
    assert(!irc_valid_host(":foo") && irc_valid_host("a.b.c"));
}

/* log.c includes <syslog.h>, whose LOG_DEBUG/LOG_INFO macros once replaced log.h's levels there: debug mode logged nothing. */
static void test_log_debug_mode_writes(void) {
    char dir[64];
    snprintf(dir, sizeof dir, "/tmp/sekurircd-logtest-%d", (int)getpid());
    mkdir(dir, 0700);
    log_config_t c;
    memset(&c, 0, sizeof c);
    snprintf(c.directory, sizeof c.directory, "%s", dir);
    snprintf(c.file, sizeof c.file, "t.log");
    c.enabled = 1;
    c.level = LOG_WARNING;
    c.debug = 1;
    log_init(&c, 0);
    log_write(LOG_DEBUG, "unit", "debug-line");
    log_write(LOG_ERROR, "unit", "error-line");
    char path[600], buf[4096] = "";
    snprintf(path, sizeof path, "%s/t.log", dir);
    FILE *fp = fopen(path, "r");
    assert(fp);
    size_t n = fread(buf, 1, sizeof buf - 1, fp);
    buf[n] = '\0';
    fclose(fp);
    assert(strstr(buf, "debug-line") && strstr(buf, "error-line"));
    log_config_t off;
    memset(&off, 0, sizeof off);
    off.level = LOG_WARNING;
    log_init(&off, 0); /* back to stderr only, before the file goes */
    unlink(path);
    rmdir(dir);
}

static void test_metadata_avatar_ok(void) {
    char url[METADATA_VALUE_MAX + 2];
    memset(url, 'a', sizeof url);
    memcpy(url, "https://", 8);
    url[METADATA_VALUE_MAX] = 0;
    assert(metadata_avatar_ok(url));
    url[METADATA_VALUE_MAX] = 'a'; url[METADATA_VALUE_MAX + 1] = 0;
    assert(!metadata_avatar_ok(url));
    assert(metadata_avatar_ok("https://e.com/a/{size}.png?x=1&y=%20") && metadata_avatar_ok("HTTPS://e.com"));
    static const char *BAD[] = {"", "https://", "https:///x", "http://e.com/", "data:image/png;base64,AA", "javascript:alert(1)", " https://e.com/",
                                "https://e.com/a b", "https://e.com/\"", "https://e.com/<", "https://e.com/'", "https://e.com/\\", "https://e.com/\n", "https://e.com/\xc3\xa9"};
    for (size_t i = 0; i < sizeof BAD / sizeof BAD[0]; i++) assert(!metadata_avatar_ok(BAD[i]));
}

static void test_metadata_ext_ok(void) {
    cfg_metadata_t md = {.allowed_extensions = {"png", "jpeg"}, .n_allowed_extensions = 2};
    static const char *OK[] = {"https://e.com/a.png", "https://e.com/A.PNG", "https://e.com/x/a.b.jpeg?v=2", "https://e.com/{size}.png#x", "https://e.com/a.png?f=x.svg"};
    static const char *BAD[] = {"https://e.com/a.svg", "https://e.com/a.pdf", "https://e.com/a.svg?.png", "https://e.com/a.svg#.png", "https://e.com/x.php?f=a.png",
                                "https://e.com/a", "https://e.com/a.", "https://e.com/png", "https://e.com/a.png/", "https://e.com/a.png/x", "https://e.com/a.pngx",
                                "https://e.com/a.xpng", "https://e.com/a.jpe", "https://e.png", "https://e.png?a", "https://e.png?/a.png", "https://e.com"};
    for (size_t i = 0; i < sizeof OK / sizeof OK[0]; i++) assert(metadata_ext_ok(&md, OK[i]));
    for (size_t i = 0; i < sizeof BAD / sizeof BAD[0]; i++) assert(!metadata_ext_ok(&md, BAD[i]));
    md.n_allowed_extensions = 0;
    for (size_t i = 0; i < sizeof BAD / sizeof BAD[0]; i++) assert(metadata_ext_ok(&md, BAD[i]));
}

int main(void) {
    RUN(test_parse_basic);
    RUN(test_parse_prefix_and_lowercase_command);
    RUN(test_parse_tags);
    RUN(test_parse_tag_escapes);
    RUN(test_parse_colon_in_middle_param_is_literal);
    RUN(test_parse_join_params);
    RUN(test_parse_rejects_empty_and_bare_prefix);
    RUN(test_parse_consecutive_spaces_filtered);
    RUN(test_build_basic);
    RUN(test_build_strips_injection);
    RUN(test_build_tags);
    RUN(test_build_truncation_detected);
    RUN(test_validators);
    RUN(test_casefold);
    RUN(test_host_tail);
    RUN(test_glob_and_masks);
    RUN(test_channel_ban_matches_realhost_and_ip);
    RUN(test_cloak_kept_and_ranges);
    RUN(test_quiet_extban_and_tilde_alias);
    RUN(test_normalize_mask);
    RUN(test_timed_ban_and_unreal_flood);
    RUN(test_durations);
    RUN(test_prefix_for);
    RUN(test_add_time_tag);
    RUN(test_client_send_queue);
    RUN(test_accounts_indexes);
    RUN(test_lazy_list_helpers);
    RUN(test_scrypt_roundtrip);
    RUN(test_parse_fingerprint);
    RUN(test_ip_helpers);
    RUN(test_scrypt_cross_compat_vector);
    RUN(test_random_hex);
    RUN(test_hmac_hex);
    RUN(test_config_defaults);
    RUN(test_config_cloak_format);
    RUN(test_oper_priv_names);
    RUN(test_config_load_missing_file);
    RUN(test_links_allowed_ips_config);
    RUN(test_config_ipv6_glob_padding);
    RUN(test_connect_flood_throttle);
    RUN(test_eline_address_and_unzline_flood_reset);
    RUN(test_channel_mode_piece);
    RUN(test_flood_multiline);
    RUN(test_channel_mode_string_cannot_overflow);
    RUN(test_line_mask_hits);
    RUN(test_spam_config_defaults_and_template);
    RUN(test_spam_track_limits);
    RUN(test_spam_filters_and_check);
    RUN(test_spam_global_rules);
    RUN(test_proc_stats);
    RUN(test_build_truncates_and_defangs);
    RUN(test_parse_token_cap_and_names);
    RUN(test_parse_duration_overflow);
    RUN(test_proxy_v2_parse);
    RUN(test_scram_sha256_rfc7677);
    RUN(test_extbans_r_z);
    RUN(test_websocket_helpers);
    RUN(test_history_ring_and_timestamps);
    RUN(test_modes_string_flood_throttle_and_lazy_masklist);
    RUN(test_protection_pure_helpers);
    RUN(test_dnsbl_lookup);
    RUN(test_protection_bl_match);
    RUN(test_protection_bundle_config);
    RUN(test_metadata_avatar_ok);
    RUN(test_metadata_ext_ok);
    RUN(test_log_debug_mode_writes);
    printf("OK (%d tests)\n", g_tests_run);
    return 0;
}
