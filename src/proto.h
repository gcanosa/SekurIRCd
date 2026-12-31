/* IRC wire protocol: line parsing, message building, validators, numerics.
 *
 * Ported from sekurircd/src/sekurircd/protocol.py -- see that file's
 * docstrings for the "why" behind each rule; this header only restates the
 * "what". No I/O, no state -- pure functions over caller-owned buffers.
 */
#ifndef SEKURIRCD_PROTO_H
#define SEKURIRCD_PROTO_H

#include <stddef.h>
#include <stdio.h>

#define IRC_MAX_PARAMS 32   /* generous; server.c enforces the configured max_params */
#define IRC_MAX_TAGS   32
#define IRC_LINE_SZ    511  /* room for one line without tags: 510 bytes and the NUL (its CR LF make IRC's 512) */

typedef struct {
    const char *key;
    const char *val;   /* "" (not NULL) for a valueless tag, e.g. "@foo bar" */
} irc_tag_t;

/* A parsed message. All pointers point INTO the caller's mutable `line`
 * buffer (irc_parse_line rewrites it in place: '\0'-splits tokens, unescapes
 * tag values, uppercases the command) -- keep `line` alive as long as the
 * message is used, same lifetime rule as strtok. */
typedef struct {
    irc_tag_t tags[IRC_MAX_TAGS];
    int ntags;
    const char *prefix;              /* NULL if the line had none */
    char *command;                   /* uppercased in place */
    char *params[IRC_MAX_PARAMS];
    int nparams;
} irc_message_t;

/* Parse one line (CRLF already stripped). Mutates `line` in place and points
 * `msg` into it. Returns 0 on success, -1 for an empty line or one that is
 * only tags/a prefix with nothing after (mirrors protocol.parse_line
 * returning None). */
int irc_parse_line(char *line, irc_message_t *msg);

/* The parameters from `from` on as one text, the words "KILL bob being rude" has when the client left out the ':' (in place: params
 * must still point into the parsed line, in order). Returns it; `from` must be < msg->nparams. */
char *irc_join_params(irc_message_t *msg, int from);
const char *irc_reason(irc_message_t *msg, int from); /* the same for a reason: "No reason given" if there is none */

/* Build a wire line (no trailing CRLF) into `out` (size `outsz`).
 * `trailing` (may be NULL) is appended as the final ":"-prefixed param.
 * `tags`/`ntags` (may be NULL/0) are prepended as "@k=v;k2 ". Every prefix/
 * param/trailing value is escaped (irc_escape) so \r\n\0 can never be
 * injected. Returns the number of bytes written (excluding NUL), or -1 if
 * `out` was too small (line is left truncated/undefined-terminated -- callers
 * always size `out` to fit, this is a defensive check only). */
int irc_build(char *out, size_t outsz,
              const irc_tag_t *tags, int ntags,
              const char *prefix, const char *command,
              const char **params, int nparams,
              const char *trailing);

/* Strip \r, \n, \x00 from `in` into `out` (size outsz, NUL-terminated).
 * Returns the escaped length. */
size_t irc_escape(char *out, size_t outsz, const char *in);

/* --- validators ---------------------------------------------------------- */
int irc_valid_nick(const char *nick, int max_len);
int irc_valid_user(const char *user, int max_len);
/* Copies the characters of `in` an ident may hold, cut to `outsz`, and returns the length (0: none). */
size_t irc_clean_user(char *out, size_t outsz, const char *in);
/* The user name in an identd's reply (RFC 1413), through irc_clean_user. 0 = the reply names nobody. */
int irc_ident_parse(const char *resp, char *out, size_t outsz);
int irc_valid_channel(const char *chan, int max_len);
int irc_valid_host(const char *host);
int irc_valid_vhost(const char *host); /* a host a person is given (vhost, SETHOST, account cloak): also takes '/' ("users/alice") */

/* ASCII-casefold copy (IRC casemapping is ASCII-only in this daemon, same as
 * protocol.casefold's docstring) -- not full Unicode casefolding.
 * ponytail: ascii-only, matches upstream's own documented intent. */
void irc_casefold(char *out, size_t outsz, const char *in);

/* Last `keep_labels` dot-separated labels of `host` (e.g. keep_labels=2 on
 * "dsl-host.dyn.orange.es" gives "orange.es") -- the visible remainder of a
 * partially-masked cloak. Never all of a hostname: one with `keep_labels`
 * labels or fewer keeps one less ("vps123.ovh.net" at 3 gives "ovh.net"), a
 * single label gives "". keep_labels <= 0 copies `host` through unchanged. No public-
 * suffix-list awareness (ponytail: a config knob covers ccTLD domains like
 * "orange.es" or "co.uk" that need 2 vs 3 labels kept -- see
 * security.host_masking_keep_labels). */
void irc_host_tail(const char *host, int keep_labels, char *out, size_t outsz);

/* Case-insensitive glob match, '*'/'?' wildcards only -- every other
 * character (including '[' ']') is literal, which is the *result* of
 * protocol.py's fnmatch-bracket-escaping trick, done directly instead. */
int irc_glob_match(const char *pattern, const char *text);

/* Render the display ident for `user`: "~user", or a bare "user" when an
 * identd confirmed it (or it already carries a tilde). "" for an empty user.
 * This is the single rule client_prefix, irc_prefix_for and irc_mask_match
 * all have to agree on -- they disagreed before, so a ban written against
 * what WHOIS showed silently failed to match an ident-confirmed user. */
void irc_ident_for(char *out, size_t outsz, const char *user, int ident_confirmed);

/* nick!user@host banmask match. A mask with neither '!' nor '@' matches the
 * nick alone. `ident_confirmed` must be the matched client's own flag, so the
 * mask is tested against the same nick!user@host the client displays as. */
int irc_mask_match(const char *nick, const char *user, const char *host, const char *mask,
                    int ident_confirmed);

/* user@host access-control match (VHOST/link peers) -- no bare-nick
 * shortcut; a mask with no '@' means "*@<mask>". */
int irc_host_mask_match(const char *user, const char *host, const char *mask);

/* --- IP addresses (IPv4 and, with [server] ipv6, IPv6) ---------------------
 * An IP's text form on this server: inet_ntop's canonical one (RFC 5952), an IPv4-mapped IPv6 address as plain IPv4,
 * and "0" in front of an address that would start with ':' -- a middle IRC parameter can't, so ::1 is "0::1" (still a
 * valid address). irc_ip_normalize: -1 if `in` isn't an IP. irc_sockaddr_ip: the same from accept()'s peer address. */
struct sockaddr;
int irc_ip_normalize(const char *in, char *out, size_t outsz);
int irc_sockaddr_ip(const struct sockaddr *sa, char *out, size_t outsz, int *port);

/* `ip` against an IP mask: CIDR ("203.0.113.0/24", "2001:db8::/32") when it has a '/', else a glob. irc_host_mask_match
 * applies the same to the host part of a user@host mask. */
int irc_ip_mask_match(const char *mask, const char *ip);

/* Copies `src` without mIRC formatting: bold/italic/underline/..., \x03[fg[,bg]] and \x04[RRGGBB[,RRGGBB]] colours. */
void irc_strip_formatting(char *dst, size_t dstsz, const char *src);

/* The key per-IP limits count by: an IPv6 address cut to its first `prefix6` bits ("2001:db8:1:2::/64" -- providers hand
 * every customer a whole /64, so one address each would be no limit), anything else unchanged. */
void irc_ip_limit_key(const char *ip, int prefix6, char *out, size_t outsz);
/* "net/bits" of `ip`: its first bits4 (IPv4) or bits6 (IPv6) bits; -1 if `ip` isn't an address. */
int irc_ip_prefix_key(const char *ip, int bits4, int bits6, char *out, size_t outsz);

/* Parse "1d"/"12h"/"30m"/"3600" into seconds. Returns -1 if not a duration
 * token at all (bare digits default to seconds). */
long irc_parse_duration(const char *token);

/* "nick!~user@host" (or "nick@host" if user is empty), written into out. */
void irc_prefix_for(char *out, size_t outsz, const char *nick, const char *user, const char *host);

/* Millisecond-precision UTC ISO8601 "2024-01-02T03:04:05.678Z" into out
 * (needs at least 25 bytes). */
/* Epoch milliseconds <-> "YYYY-MM-DDThh:mm:ss.sssZ" (the server-time/CHATHISTORY
 * timestamp form). The parser returns -1 on anything malformed. */
/* PROXY protocol v2 (binary) header at the start of `buf`. Returns 1 and fills `ip`/`port` (ip "" for a LOCAL
 * command: keep the socket peer) with `consumed` header bytes; 0 if more bytes are needed; -1 if it isn't a usable
 * v2 header (bad signature/version, or an address family we don't take). */
int irc_proxy_v2_parse(const unsigned char *buf, size_t len, char *ip, size_t ipsz, int *port, size_t *consumed);
void irc_iso8601_from_ms(char *out, size_t outsz, long long ms);
long long irc_parse_iso8601_ms(const char *s);
void irc_iso8601_now(char *out, size_t outsz);
/* Writes `s` to `fp` as a JSON string literal, quotes included (", \\ and control characters escaped; other bytes verbatim,
 * which is what cJSON's printer does too). Lets history/account saves stream to disk instead of building a cJSON tree first. */
void json_put_string(FILE *fp, const char *s);

/* Insert a "time=<now>" tag into an already-built wire `line`, in place
 * (`line` must have room to grow by ~30 bytes -- pass a buffer, not a
 * literal). Merges into existing tags; a no-op if `line` already has a time
 * tag (never expected from our own code, same as protocol.add_time_tag). */
void irc_add_time_tag(char *line, size_t linesz);
/* What irc_add_time_tag would insert into `line`, without touching it: the text goes in `tag` (returned length, 0 = nothing to
 * add -- already has a time tag, or malformed) and belongs at byte offset *at. Lets client_send build the tagged line
 * straight into the send buffer instead of through scratch copies. */
size_t irc_time_tag_insert(const char *line, char *tag, size_t tagsz, size_t *at);

/* --- IRCv3 capabilities (commands._CAP_ATTRS) ---------------------------- */
#define CAP_AWAY_NOTIFY       0x0001u
#define CAP_MULTI_PREFIX      0x0002u
#define CAP_USERHOST_IN_NAMES 0x0004u
#define CAP_SETNAME           0x0008u
#define CAP_CHGHOST           0x0010u
#define CAP_ACCOUNT_NOTIFY    0x0020u
#define CAP_EXTENDED_JOIN     0x0040u
#define CAP_ECHO_MESSAGE      0x0080u
#define CAP_MESSAGE_TAGS      0x0100u
#define CAP_SERVER_TIME       0x0200u
#define CAP_ACCOUNT_TAG       0x0400u
#define CAP_INVITE_NOTIFY     0x0800u
#define CAP_STANDARD_REPLIES  0x1000u
#define CAP_CAP_NOTIFY        0x2000u
#define CAP_BATCH             0x4000u
#define CAP_LABELED_RESPONSE  0x10000u
#define CAP_NO_IMPLICIT_NAMES 0x20000u
#define CAP_PRE_AWAY          0x40000u
#define CAP_EXTENDED_MONITOR  0x80000u
#define CAP_CHANNEL_RENAME    0x100000u
#define CAP_MULTILINE         0x200000u
#define CAP_READ_MARKER       0x400000u
#define CAP_MESSAGE_REDACTION 0x800000u
#define CAP_CHATHISTORY       0x8000u
#define CAP_EXTENDED_ISUPPORT 0x1000000u
#define CAP_EVENT_PLAYBACK    0x2000000u
#define CAP_METADATA          0x4000000u
#define CAP_SASL              0x10000000u
#define CAP_ACCOUNT_REG       0x20000000u
#define CAP_META_AVATAR       0x8000000u /* not a capability of its own: CAP_METADATA and subscribed to `avatar` (metadata.c), so the cap fan-outs can pick them */

/* --- numeric reply codes (protocol.N) ------------------------------------ */
#define N_WELCOME          "001"
#define N_YOURHOST         "002"
#define N_CREATED          "003"
#define N_MYINFO           "004"
#define N_ISUPPORT         "005"
#define N_MAP              "006"
#define N_MAPEND           "007"

#define N_ADMINME          "256"
#define N_ADMINLOC1        "257"
#define N_ADMINLOC2        "258"
#define N_ADMINEMAIL       "259"

#define N_LUSERCLIENT      "251"
#define N_LUSEROP          "252"
#define N_LUSERUNKNOWN     "253"
#define N_LUSERCHANNELS    "254"
#define N_LUSERME          "255"
#define N_LOCALUSERS       "265"
#define N_GLOBALUSERS      "266"

#define N_STATSHELP        "210"
#define N_STATSLINKINFO    "211"
#define N_STATSCOMMANDS    "212"
#define N_STATSCLINE       "213"
#define N_STATSILINE       "215"
#define N_STATSKLINE       "216"
#define N_STATSQLINE       "217"
#define N_STATSYLINE       "218"
#define N_ENDOFSTATS       "219"
#define N_STATSPLINE       "220"
#define N_STATSLLINE       "241"
#define N_STATSUPTIME      "242"
#define N_STATSOLINE       "243"
#define N_STATSHLINE       "244"
#define N_STATSDEBUG       "249"
#define N_STATSCONN        "250"
#define N_NOSUCHSERVER     "402"

#define N_AWAY             "301"
#define N_USERHOST         "302"
#define N_ISON             "303"
#define N_UNAWAY           "305"
#define N_NOWAWAY          "306"

#define N_WHOISUSER        "311"
#define N_WHOISSERVER      "312"
#define N_WHOISOPERATOR    "313"
#define N_WHOWASUSER       "314"
#define N_ENDOFWHO         "315"
#define N_WHOISIDLE        "317"
#define N_ENDOFWHOIS       "318"
#define N_WHOISCHANNELS    "319"

#define N_TRYAGAIN         "263"
#define N_LISTSTART        "321"
#define N_LIST             "322"
#define N_LISTEND          "323"
#define N_CHANNELMODEIS    "324"
#define N_CREATIONTIME     "329"
#define N_NOTOPIC          "331"
#define N_TOPIC            "332"
#define N_TOPICWHOTIME     "333"
#define N_INVITING         "341"

#define N_LINKS            "364"
#define N_ENDOFLINKS       "365"

#define N_VERSION          "351"
#define N_WHOREPLY         "352"
#define N_NAMEREPLY        "353"
#define N_ENDOFNAMES       "366"
#define N_BANLIST          "367"
#define N_ENDOFBANLIST     "368"
#define N_ENDOFWHOWAS      "369"

#define N_INVEXLIST        "346"
#define N_ENDOFINVEXLIST   "347"
#define N_EXCEPTLIST       "348"
#define N_ENDOFEXCEPTLIST  "349"

#define N_SILELIST         "271"
#define N_SILELISTFULL     "511"
#define N_ENDOFSILELIST    "272"

#define N_INFO             "371"
#define N_RULES            "232"
#define N_RULESSTART       "308"
#define N_ENDOFRULES       "309"
#define N_NORULES          "434"
#define N_MOTD             "372"
#define N_ENDOFINFO        "374"
#define N_MOTDSTART        "375"
#define N_ENDOFMOTD        "376"
#define N_WHOISACTUALLY    "338"
#define N_WHOISHOST        "378"
#define N_WHOISSECURE      "671"
#define N_WHOISCERTFP      "276"
#define N_WHOISBOT         "335"
#define N_TIME             "391"

#define N_UMODEIS          "221"

#define N_YOUREOPER        "381"
#define N_REHASHING        "382"

#define N_HELPSTART        "704"
#define N_HELPTXT          "705"
#define N_ENDOFHELP        "706"
#define N_HELPNOTFOUND     "524"

#define N_KNOCK            "710"
#define N_KNOCKDLVR        "711"
#define N_CANNOTKNOCK      "480"
#define N_CANTSENDTOUSER   "531"
#define N_HOSTHIDDEN       "396"
#define N_CHANOPEN         "713"
#define N_KNOCKONCHAN      "714"

#define N_KEYVALUE         "761" /* IRCv3 metadata */
#define N_KEYNOTSET        "766"
#define N_METADATASUBOK    "770"
#define N_METADATAUNSUBOK  "771"
#define N_METADATASUBS     "772"
#define N_METADATASYNCLATER "774"

#define N_MONONLINE        "730"
#define N_MONOFFLINE       "731"
#define N_MONLIST          "732"
#define N_ENDOFMONLIST     "733"
#define N_MONLISTFULL      "734"

#define N_LOGON            "600"
#define N_LOGOFF           "601"
#define N_WATCHOFF         "602"
#define N_WATCHSTAT        "603"
#define N_NOWON            "604"
#define N_NOWOFF           "605"
#define N_WATCHLIST        "606"
#define N_ENDOFWATCHLIST   "607"

#define N_UNKNOWNERROR     "400"
#define N_NOSUCHNICK       "401"
#define N_TOOMANYTARGETS   "407"
#define N_NOSUCHCHANNEL    "403"
#define N_CANNOTSENDTOCHAN "404"
#define N_TOOMANYCHANNELS  "405"
#define N_WASNOSUCHNICK    "406"
#define N_NOTEXTTOSEND     "412"
#define N_INPUTTOOLONG     "417"
#define N_UNKNOWNCOMMAND   "421"
#define N_INVALIDCAPCMD    "410"
#define N_NOMOTD           "422"
#define N_NOOPERMOTD       "425" /* as UnrealIRCd: 422 is the ordinary MOTD, which clients take for the end of the welcome */
#define N_NONICKNAMEGIVEN  "431"
#define N_ERRONEUSNICKNAME "432"
#define N_NICKNAMEINUSE    "433"
#define N_UNAVAILRESOURCE  "437"
#define N_SERVICESDOWN     "440"
#define N_USERNOTINCHANNEL "441"
#define N_USERIP           "340"
#define N_LOGGEDOUT        "901"
#define N_LINKCHANNEL      "470" /* "<chan> <target> :Forwarding to another channel" */
#define N_BANLISTFULL      "478"
#define N_NOTONCHANNEL     "442"
#define N_USERONCHANNEL    "443"
#define N_CANTCHANGENICK   "447"
#define N_NONONREG         "486"
#define N_ACCEPTLIST       "281"
#define N_ENDOFACCEPT      "282"
#define N_ACCEPTFULL       "456"
#define N_ACCEPTEXIST      "457"
#define N_ACCEPTNOT        "458"
#define N_TARGUMODEG       "716"
#define N_TARGNOTIFY       "717"
#define N_UMODEGMSG        "718"
#define N_NOTREGISTERED    "451"
#define N_NEEDMOREPARAMS   "461"
#define N_ALREADYREGISTERED "462"
#define N_PASSWDMISMATCH   "464"

#define N_CHANNELISFULL    "471"
#define N_UNKNOWNMODE      "472"
#define N_UMODEUNKNOWNFLAG "501"
#define N_INVALIDMODEPARAM "696"
#define N_INVITEONLYCHAN   "473"
#define N_BANNED           "474"
#define N_NOCHANNELKEY     "475"
#define N_NOPRIVILEGES     "481"
#define N_CANTKILLSERVER   "483"
#define N_ISCHANSERVICE    "484" /* KICK/deop of a network service */
#define N_NOTCHANNELOP     "482"
#define N_SECUREONLYCHAN   "489"
#define N_NEEDREGGEDNICK   "477" /* +R (registered-only) / +O (oper-only) JOIN refusal */

#define N_NOOPERHOST       "491"

#define N_USERSDONTMATCH   "502"

#define N_YOURID           "042"
#define N_WHOISACCOUNT     "330"
#define N_TRACEOPERATOR    "204"
#define N_TRACEUSER        "205"
#define N_TRACESERVER      "206"
#define N_TRACEEND         "262"
#define N_SERVLIST         "234"
#define N_SERVLISTEND      "235"
#define N_WHOSPCRPL        "354"
#define N_LOGGEDIN         "900"
#define N_SASLSUCCESS      "903"
#define N_SASLFAIL         "904"
#define N_SASLTOOLONG      "905"
#define N_SASLABORTED      "906"
#define N_SASLALREADY      "907"
#define N_SASLMECHS        "908"

/* UTF-8. A browser hangs up on a WebSocket text frame with a broken character in it, so a text is never cut in the middle of one. */
int irc_utf8_valid(const char *s);
int irc_cut(const char *s, size_t max);         /* how many bytes of `s` fit in `max` without half a character at the end: for "%.*s" */
void irc_utf8_scrub(char *s, size_t len);       /* bytes that are no UTF-8 become '?'. s[len] must be readable: a CR, LF or NUL */

#endif /* SEKURIRCD_PROTO_H */
