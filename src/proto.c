#include "proto.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <ctype.h>
#include <limits.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <time.h>

/* --- parsing -------------------------------------------------------------- */

static char *unescape_tag_value_inplace(char *s) {
    char *r = s, *w = s;
    while (*r) {
        if (*r == '\\' && *(r + 1)) {
            char c = *(r + 1);
            switch (c) {
                case '\\': *w++ = '\\'; break;
                case ':':  *w++ = ';';  break;
                case 's':  *w++ = ' ';  break;
                case 'r':  *w++ = '\r'; break;
                case 'n':  *w++ = '\n'; break;
                default:   *w++ = c;    break;
            }
            r += 2;
        } else {
            *w++ = *r++;
        }
    }
    *w = '\0';
    return s;
}

/* Bound on raw whitespace-split tokens (including empties from runs of
 * spaces) before the trailing marker -- generous relative to any sane
 * max_line_length; server.c enforces the real max_params limit afterward. */
#define MAX_RAW_TOKENS 300

/* Undoes the '\0'-splits between the parameter `a` and the end of the later one `b`. */
static void unsplit(char *a, char *b) {
    if (b <= a) return;
    if (b[-1] == ':') memmove(b - 1, b, strlen(b) + 1), b--; /* the trailing marker */
    for (char *p = a; p < b; p++) if (!*p) *p = ' ';
}

char *irc_join_params(irc_message_t *msg, int from) {
    unsplit(msg->params[from], msg->params[msg->nparams - 1]);
    msg->nparams = from + 1;
    return msg->params[from];
}

const char *irc_reason(irc_message_t *msg, int from) {
    const char *r = from < msg->nparams ? irc_join_params(msg, from) : "";
    return r[0] ? r : "No reason given";
}

int irc_parse_line(char *line, irc_message_t *msg) {
    msg->ntags = 0;
    msg->prefix = NULL;
    msg->command = NULL;
    msg->nparams = 0;
    if (!line || !*line) return -1;

    if (line[0] == '@') {
        char *space = strchr(line, ' ');
        if (!space) return -1;
        *space = '\0';
        char *tag_str = line + 1;
        line = space + 1;

        char *save = NULL;
        char *part = strtok_r(tag_str, ";", &save);
        while (part && msg->ntags < IRC_MAX_TAGS) {
            if (*part) {
                char *eq = strchr(part, '=');
                if (eq) {
                    *eq = '\0';
                    msg->tags[msg->ntags].key = part;
                    msg->tags[msg->ntags].val = unescape_tag_value_inplace(eq + 1);
                } else {
                    msg->tags[msg->ntags].key = part;
                    msg->tags[msg->ntags].val = "";
                }
                msg->ntags++;
            }
            part = strtok_r(NULL, ";", &save);
        }
        if (!*line) return -1;
    }

    if (line[0] == ':') {
        char *space = strchr(line, ' ');
        if (!space) return -1;
        *space = '\0';
        msg->prefix = line + 1;
        line = space + 1;
    }
    if (!*line) return -1;

    /* Trailing param starts at " :" -- a bare ':' with no preceding space is
     * a literal character in a middle param (IPv6 literal, mode key, ...). */
    char *trailing = NULL;
    char *marker = strstr(line, " :");
    if (marker) {
        *marker = '\0';
        trailing = marker + 2;
    }

    char *raw[MAX_RAW_TOKENS];
    int nraw = 0;
    {
        char *p = line;
        raw[nraw++] = p;
        while (nraw < MAX_RAW_TOKENS && (p = strchr(p, ' ')) != NULL) {
            *p = '\0';
            p++;
            raw[nraw++] = p;
        }
    }
    if (nraw == MAX_RAW_TOKENS && strchr(raw[nraw - 1], ' ')) return -1; /* token cap hit mid-line: the last "token" would hold spaces */
    if (nraw == 0 || raw[0][0] == '\0') return -1;
    for (char *c = raw[0]; *c; c++) *c = (char)toupper((unsigned char)*c);
    msg->command = raw[0];

    char *over = NULL; /* past the cap the last parameter is the rest of the line (RFC 2812 2.3.1), not cut */
    for (int i = 1; i < nraw; i++) {
        if (raw[i][0] == '\0') continue;
        if (msg->nparams < IRC_MAX_PARAMS) msg->params[msg->nparams++] = raw[i]; else over = raw[i];
    }
    if (trailing) {
        if (msg->nparams < IRC_MAX_PARAMS) msg->params[msg->nparams++] = trailing; else over = trailing;
    }
    if (over) unsplit(msg->params[IRC_MAX_PARAMS - 1], over);
    return 0;
}

/* --- building --------------------------------------------------------------- */

size_t irc_escape(char *out, size_t outsz, const char *in) {
    size_t o = 0;
    if (outsz == 0) return 0;
    for (const char *p = in; *p && o + 1 < outsz; p++) {
        if (*p == '\r' || *p == '\n') continue;
        out[o++] = *p;
    }
    out[o] = '\0';
    return o;
}

static void escape_tag_value(char *out, size_t outsz, const char *in) {
    size_t o = 0;
    if (outsz == 0) return;
    for (const unsigned char *p = (const unsigned char *)in; *p && o + 2 < outsz; p++) {
        switch (*p) {
            case '\\': out[o++] = '\\'; out[o++] = '\\'; break;
            case ';':  out[o++] = '\\'; out[o++] = ':';  break;
            case ' ':  out[o++] = '\\'; out[o++] = 's';  break;
            case '\r': out[o++] = '\\'; out[o++] = 'r';  break;
            case '\n': out[o++] = '\\'; out[o++] = 'n';  break;
            default:   out[o++] = (char)*p; break;
        }
    }
    out[o] = '\0';
}

static int append_str(char *out, size_t outsz, size_t *pos, const char *s) {
    size_t l = strlen(s);
    if (*pos + l >= outsz) return -1;
    memcpy(out + *pos, s, l);
    *pos += l;
    out[*pos] = '\0';
    return 0;
}

static int append_escaped(char *out, size_t outsz, size_t *pos, const char *s) {
    char buf[1024];
    irc_escape(buf, sizeof buf, s);
    return append_str(out, outsz, pos, buf);
}

int irc_build(char *out, size_t outsz,
              const irc_tag_t *tags, int ntags,
              const char *prefix, const char *command,
              const char **params, int nparams,
              const char *trailing) {
    if (outsz == 0) return -1;
    out[0] = '\0';
    size_t pos = 0;

    if (tags && ntags > 0) {
        if (append_str(out, outsz, &pos, "@") != 0) return -1;
        for (int i = 0; i < ntags; i++) {
            if (i > 0 && append_str(out, outsz, &pos, ";") != 0) return -1;
            if (append_str(out, outsz, &pos, tags[i].key) != 0) return -1;
            if (tags[i].val && tags[i].val[0]) {
                char ebuf[1024];
                escape_tag_value(ebuf, sizeof ebuf, tags[i].val);
                if (append_str(out, outsz, &pos, "=") != 0) return -1;
                if (append_str(out, outsz, &pos, ebuf) != 0) return -1;
            }
        }
        if (append_str(out, outsz, &pos, " ") != 0) return -1;
    }

    if (prefix) {
        if (append_str(out, outsz, &pos, ":") != 0) return -1;
        if (append_escaped(out, outsz, &pos, prefix) != 0) return -1;
        if (append_str(out, outsz, &pos, " ") != 0) return -1;
    }

    if (append_escaped(out, outsz, &pos, command) != 0) return -1;

    for (int i = 0; i < nparams; i++) {
        if (append_str(out, outsz, &pos, " ") != 0) return -1;
        /* A middle parameter can't be empty, contain a space or start with ':'
         * without shifting every later parameter on the wire -- defang rather
         * than emit a malformed line (callers pass user-supplied names). */
        char mid[512];
        irc_escape(mid, sizeof mid, params[i]);
        if (!mid[0]) { mid[0] = '*'; mid[1] = '\0'; }
        if (mid[0] == ':') mid[0] = '_';
        for (char *q = mid; *q; q++) if (*q == ' ') *q = '_';
        if (append_str(out, outsz, &pos, mid) != 0) return -1;
    }
    if (trailing) {
        if (append_str(out, outsz, &pos, " :") != 0) return -1;
        /* Too long for the buffer: truncate the text to fit (still a valid
         * line) instead of failing and leaving a half-built one callers send. */
        char tbuf[1024];
        irc_escape(tbuf, sizeof tbuf, trailing);
        size_t tl = (size_t)irc_cut(tbuf, outsz - 1 - pos);
        memcpy(out + pos, tbuf, tl);
        pos += tl;
        out[pos] = '\0';
    }
    return (int)pos;
}

/* --- validators ------------------------------------------------------------- */

static int is_nick_special(unsigned char c) {
    return c == '\\' || c == '^' || c == '[' || c == ']' ||
           c == '`' || c == '{' || c == '|' || c == '_';
}

int irc_valid_nick(const char *nick, int max_len) {
    if (!nick || !*nick) return 0;
    size_t len = strlen(nick);
    if ((int)len > max_len) return 0;
    unsigned char c0 = (unsigned char)nick[0];
    if (!(isalpha(c0) || is_nick_special(c0))) return 0;
    for (size_t i = 1; i < len; i++) {
        unsigned char c = (unsigned char)nick[i];
        if (!(isalnum(c) || is_nick_special(c) || c == '-')) return 0;
    }
    return 1;
}

int irc_valid_user(const char *user, int max_len) {
    if (!user || !*user) return 0;
    size_t len = strlen(user);
    if ((int)len > max_len) return 0;
    unsigned char c0 = (unsigned char)user[0];
    if (!(isalnum(c0) || c0 == '_')) return 0;
    for (size_t i = 1; i < len; i++) {
        unsigned char c = (unsigned char)user[i];
        if (!(isalnum(c) || c == '_' || c == '-')) return 0;
    }
    return 1;
}

size_t irc_clean_user(char *out, size_t outsz, const char *in) {
    size_t n = 0;
    for (; *in && n + 1 < outsz; in++) {
        unsigned char c = (unsigned char)*in;
        if (isalnum(c) || c == '_' || (c == '-' && n > 0)) out[n++] = (char)c;
    }
    if (outsz) out[n] = '\0';
    return n;
}

int irc_ident_parse(const char *resp, char *out, size_t outsz) {
    char line[256]; /* "<ports> : USERID : <os> : <name>" */
    snprintf(line, sizeof line, "%.*s", (int)strcspn(resp, "\r\n"), resp);
    char *f = strchr(line, ':');
    if (!f) return 0;
    f += 1 + strspn(f + 1, " \t");
    if (strncasecmp(f, "USERID", 6) != 0) return 0; /* ERROR, or garbage */
    for (int i = 0; i < 2; i++) {
        if (!(f = strchr(f, ':'))) return 0;
        f++;
    }
    f += strspn(f, " \t");
    if (*f == '[') return 0; /* an encrypted token (pidentd), another one each time: nothing to know or ban somebody by */
    return irc_clean_user(out, outsz, f) > 0;
}

int irc_valid_channel(const char *chan, int max_len) {
    if (!chan || !*chan) return 0;
    size_t len = strlen(chan);
    if ((int)len > max_len) return 0;
    if (chan[0] != '#') return 0;
    if (len < 2 || len - 1 > 49) return 0;
    for (size_t i = 1; i < len; i++) {
        unsigned char c = (unsigned char)chan[i];
        /* RFC 2812 only bars space, comma, BEL, NUL, CR, LF and ':' (plus other
         * control bytes here); '*' '?' '!' '@' '\\' are barred too since they
         * are mask/glob metacharacters and would make a channel unbannable
         * or unlistable. Bytes >= 0x80 pass, so UTF-8 names work. */
        if (c <= 0x20 || c == 0x7f || c == ',' || c == ':' || c == '*' || c == '?' ||
            c == '!' || c == '@' || c == '\\') return 0;
    }
    return 1;
}

int irc_valid_host(const char *host) {
    if (!host) return 0;
    size_t len = strlen(host);
    if (len < 1 || len > 253 || host[0] == ':') return 0; /* a leading ':' would be read as the trailing marker in WHO/WHOIS lines */
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)host[i];
        if (!(isalnum(c) || c == '.' || c == '-' || c == ':')) return 0;
    }
    return 1;
}

int irc_valid_vhost(const char *host) {
    if (!host || host[0] == '/') return 0;
    char tmp[256];
    size_t len = strlen(host);
    if (len >= sizeof tmp) return 0;
    for (size_t i = 0; i <= len; i++) tmp[i] = host[i] == '/' ? '.' : host[i]; /* ponytail: same rules, '/' read as a label break */
    return irc_valid_host(tmp);
}

void irc_casefold(char *out, size_t outsz, const char *in) {
    size_t i = 0;
    if (outsz == 0) return;
    for (; in[i] && i + 1 < outsz; i++) out[i] = (char)tolower((unsigned char)in[i]);
    out[i] = '\0';
}

void irc_host_tail(const char *host, int keep_labels, char *out, size_t outsz) {
    if (!host) host = "";
    const char *cut = host;
    if (keep_labels > 0) {
        int dots = 0;
        for (const char *p = host; *p; p++) dots += *p == '.';
        /* Never the whole host: one with keep_labels labels or fewer ("vps123.ovh.net" at 3) keeps one less
         * ("ovh.net"), and a single label ("localhost") nothing. */
        int keep = dots < keep_labels ? dots : keep_labels, seen = 0;
        cut = host + strlen(host);
        for (size_t i = strlen(host); i > 0 && keep > 0; i--)
            if (host[i - 1] == '.' && ++seen == keep) { cut = host + i; break; }
    }
    snprintf(out, outsz, "%s", cut);
}

/* --- masks ------------------------------------------------------------------ */

int irc_glob_match(const char *pattern, const char *text) {
    const char *p = pattern, *t = text;
    const char *star_p = NULL, *star_t = NULL;
    while (*t) {
        if (*p == '*') { /* first: a '*' in the text is an ordinary character, not this one's match */
            star_p = p++;
            star_t = t;
        } else if (*p && (tolower((unsigned char)*p) == tolower((unsigned char)*t) || *p == '?')) {
            p++; t++;
        } else if (star_p) {
            p = star_p + 1;
            t = ++star_t;
        } else {
            return 0;
        }
    }
    while (*p == '*') p++;
    return *p == '\0';
}

void irc_ident_for(char *out, size_t outsz, const char *user, int ident_confirmed) {
    if (!user || !user[0]) { if (outsz) out[0] = '\0'; return; }
    /* The tilde means "self-declared, unconfirmed". An identd that answered
     * makes cl->user authoritative, so it must NOT be tilde-prefixed -- see
     * client_prefix, which is what the user actually sees in WHOIS/JOIN. */
    if (ident_confirmed || user[0] == '~') snprintf(out, outsz, "%s", user);
    else snprintf(out, outsz, "~%s", user);
}

int irc_mask_match(const char *nick, const char *user, const char *host, const char *mask,
                    int ident_confirmed) {
    if (!strchr(mask, '!') && !strchr(mask, '@')) {
        return irc_glob_match(mask, nick ? nick : "");
    }
    char ident[128];
    irc_ident_for(ident, sizeof ident, user, ident_confirmed);
    char full[64 + 1 + 128 + 1 + 256 + 1] /* NICKLEN + ident + HOSTLEN */;
    snprintf(full, sizeof full, "%s!%s@%s", nick ? nick : "", ident, host ? host : "");
    if (irc_glob_match(mask, full)) return 1;
    const char *at = strrchr(mask, '@'); /* nick!user@203.0.113.0/24: an address range. (A host may hold a '/' too: users/alice) */
    if (!at || !strchr(at, '/') || !irc_ip_mask_match(at + 1, host ? host : "")) return 0;
    char who[256];
    snprintf(who, sizeof who, "%.*s", (int)(at - mask), mask);
    snprintf(full, sizeof full, "%s!%s", nick ? nick : "", ident);
    return irc_glob_match(who, full);
}

int irc_host_mask_match(const char *user, const char *host, const char *mask) {
    const char *at = strrchr(mask, '@');
    if (strchr(at ? at + 1 : mask, '/') && irc_ip_mask_match(at ? at + 1 : mask, host ? host : "")) { /* user@CIDR: the user part is a glob */
        char um[128];
        snprintf(um, sizeof um, "%.*s", at ? (int)(at - mask) : 1, at ? mask : "*");
        return irc_glob_match(um, user ? user : "");
    }
    char full[64 + 1 + 128 + 1 + 256 + 1] /* NICKLEN + ident + HOSTLEN */;
    snprintf(full, sizeof full, "%s@%s", user ? user : "", host ? host : "");
    if (strchr(mask, '@')) {
        return irc_glob_match(mask, full);
    }
    char m2[320];
    snprintf(m2, sizeof m2, "*@%s", mask);
    return irc_glob_match(m2, full);
}

/* --- IP addresses -------------------------------------------------------------- */

/* 4 (IPv4) or 6 into `buf` (16 bytes), 0 if `ip` isn't an address. "0::1" (our wire form) parses as IPv6 as it is. */
static int parse_ip(const char *ip, unsigned char *buf) {
    if (inet_pton(AF_INET, ip, buf) == 1) return 4;
    if (inet_pton(AF_INET6, ip, buf) == 1) return 6;
    return 0;
}

static int format_ip(int fam, const unsigned char *buf, char *out, size_t outsz) {
    static const unsigned char MAPPED[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
    char tmp[64];
    if (fam == 6 && memcmp(buf, MAPPED, 12) == 0) { fam = 4; buf += 12; } /* ::ffff:a.b.c.d is an IPv4 client */
    if (!inet_ntop(fam == 4 ? AF_INET : AF_INET6, buf, tmp, sizeof tmp)) return -1;
    int n = snprintf(out, outsz, "%s%s", tmp[0] == ':' ? "0" : "", tmp);
    return n < 0 || (size_t)n >= outsz ? -1 : 0;
}

int irc_ip_normalize(const char *in, char *out, size_t outsz) {
    unsigned char buf[16];
    int fam = parse_ip(in, buf);
    return fam ? format_ip(fam, buf, out, outsz) : -1;
}

int irc_sockaddr_ip(const struct sockaddr *sa, char *out, size_t outsz, int *port) {
    if (sa->sa_family == AF_INET) {
        const struct sockaddr_in *s4 = (const struct sockaddr_in *)sa;
        if (port) *port = ntohs(s4->sin_port);
        return format_ip(4, (const unsigned char *)&s4->sin_addr, out, outsz);
    }
    if (sa->sa_family == AF_INET6) {
        const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)sa;
        if (port) *port = ntohs(s6->sin6_port);
        return format_ip(6, (const unsigned char *)&s6->sin6_addr, out, outsz);
    }
    return -1;
}

/* `ip` inside `net`/`bits` (both already parsed, same family). */
static int prefix_hit(const unsigned char *a, const unsigned char *b, int bits) {
    int whole = bits / 8, rest = bits % 8;
    if (memcmp(a, b, (size_t)whole) != 0) return 0;
    if (!rest) return 1;
    unsigned char m = (unsigned char)(0xff << (8 - rest));
    return (a[whole] & m) == (b[whole] & m);
}

int irc_ip_mask_match(const char *mask, const char *ip) {
    const char *slash = strchr(mask, '/');
    if (!slash) return irc_glob_match(mask, ip);
    char net[64];
    if ((size_t)(slash - mask) >= sizeof net || !isdigit((unsigned char)slash[1])) return 0;
    snprintf(net, sizeof net, "%.*s", (int)(slash - mask), mask);
    char *end;
    long bits = strtol(slash + 1, &end, 10);
    unsigned char nb[16], ib[16];
    int nf = parse_ip(net, nb), ifam = parse_ip(ip, ib);
    if (*end || !nf || nf != ifam || bits < 0 || bits > (nf == 4 ? 32 : 128)) return 0;
    return prefix_hit(nb, ib, (int)bits);
}

/* Length of a colour argument at `p`: 1-2 digits after \x03, exactly 6 hex digits after \x04; 0 = none. */
static int colour_arg(const char *p, int hex) {
    int n = 0;
    while (n < (hex ? 6 : 2) && (hex ? isxdigit((unsigned char)p[n]) : isdigit((unsigned char)p[n]))) n++;
    return hex && n < 6 ? 0 : n;
}

void irc_strip_formatting(char *dst, size_t dstsz, const char *src) {
    size_t di = 0;
    for (const char *p = src; *p && di + 1 < dstsz; p++) {
        unsigned char c = (unsigned char)*p;
        if (c == 0x02 || c == 0x0F || c == 0x11 || c == 0x16 || c == 0x1D || c == 0x1E || c == 0x1F) continue;
        if (c == 0x03 || c == 0x04) {
            int hex = c == 0x04, n = colour_arg(p + 1, hex);
            p += n;
            if (n && p[1] == ',' && (n = colour_arg(p + 2, hex)) > 0) p += 1 + n; /* a comma with no colour after it is text */
            continue;
        }
        dst[di++] = (char)c;
    }
    dst[di] = '\0';
}

void irc_ip_limit_key(const char *ip, int prefix6, char *out, size_t outsz) {
    unsigned char b[16];
    if (parse_ip(ip, b) != 6 || prefix6 <= 0 || prefix6 >= 128) { snprintf(out, outsz, "%s", ip); return; }
    for (int i = 0; i < 16; i++) {
        int keep = prefix6 - i * 8;
        b[i] &= keep >= 8 ? 0xff : keep <= 0 ? 0 : (unsigned char)(0xff << (8 - keep));
    }
    char net[64];
    if (format_ip(6, b, net, sizeof net) != 0) { snprintf(out, outsz, "%s", ip); return; }
    snprintf(out, outsz, "%s/%d", net, prefix6);
}

int irc_ip_prefix_key(const char *ip, int bits4, int bits6, char *out, size_t outsz) {
    unsigned char b[16];
    int fam = parse_ip(ip, b);
    if (!fam) return -1;
    int bits = fam == 4 ? bits4 : bits6;
    for (int i = 0; i < (fam == 4 ? 4 : 16); i++) {
        int keep = bits - i * 8;
        b[i] &= keep >= 8 ? 0xff : keep <= 0 ? 0 : (unsigned char)(0xff << (8 - keep));
    }
    char net[64];
    if (format_ip(fam, b, net, sizeof net) != 0) return -1;
    snprintf(out, outsz, "%s/%d", net, bits);
    return 0;
}

/* --- misc --------------------------------------------------------------------- */

long irc_parse_duration(const char *token) {
    if (!token || !*token) return -1;
    const char *p = token;
    if (!isdigit((unsigned char)*p)) return -1;
    long n = 0;
    while (isdigit((unsigned char)*p)) {
        if (n > (LONG_MAX - 9) / 10) n = (LONG_MAX - 9) / 10; /* clamp so n*10+digit can't overflow */
        n = n * 10 + (*p - '0');
        p++;
    }
    long mult = 1;
    if (*p) {
        switch (tolower((unsigned char)*p)) {
            case 's': mult = 1; break;
            case 'm': mult = 60; break;
            case 'h': mult = 3600; break;
            case 'd': mult = 86400; break;
            case 'w': mult = 604800; break;
            default: return -1;
        }
        p++;
        if (*p) return -1; /* trailing garbage after the unit char */
    }
    if (n > LONG_MAX / mult) return LONG_MAX;
    return n * mult;
}

void irc_prefix_for(char *out, size_t outsz, const char *nick, const char *user, const char *host) {
    if (user && user[0]) {
        char ident[128];
        irc_ident_for(ident, sizeof ident, user, 0);
        snprintf(out, outsz, "%s!%s@%s", nick, ident, host);
    } else {
        snprintf(out, outsz, "%s@%s", nick, host);
    }
}

void irc_iso8601_from_ms(char *out, size_t outsz, long long ms) {
    time_t sec = (time_t)(ms / 1000);
    struct tm tmv;
    gmtime_r(&sec, &tmv);
    snprintf(out, outsz, "%04d-%02d-%02dT%02d:%02d:%02d.%03dZ", tmv.tm_year + 1900, tmv.tm_mon + 1, tmv.tm_mday,
             tmv.tm_hour, tmv.tm_min, tmv.tm_sec, (int)(ms % 1000));
}

long long irc_parse_iso8601_ms(const char *s) {
    int Y, M, D, h, m, sec, msec = 0;
    char z;
    int n = sscanf(s, "%d-%d-%dT%d:%d:%d.%d%c", &Y, &M, &D, &h, &m, &sec, &msec, &z);
    if (n == 7 && s[strlen(s) - 1] != 'Z') return -1;
    if (n < 7 && sscanf(s, "%d-%d-%dT%d:%d:%d%c", &Y, &M, &D, &h, &m, &sec, &z) != 7) return -1;
    if (M < 1 || M > 12 || D < 1 || D > 31 || h > 23 || m > 59 || sec > 60 || msec < 0 || msec > 999) return -1;
    /* days since 1970-01-01 (Howard Hinnant's civil-days algorithm) -- timegm() is hidden by glibc under -std=c11 */
    long long y = Y - (M <= 2);
    long long era = (y >= 0 ? y : y - 399) / 400;
    long long yoe = y - era * 400;
    long long doy = (153 * (M + (M > 2 ? -3 : 9)) + 2) / 5 + D - 1;
    long long doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    long long days = era * 146097 + doe - 719468;
    return ((days * 24 + h) * 60 + m) * 60000LL + (long long)sec * 1000 + msec;
}

void json_put_string(FILE *fp, const char *s) {
    fputc('"', fp);
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        switch (*p) {
            case '"': fputs("\\\"", fp); break;
            case '\\': fputs("\\\\", fp); break;
            case '\n': fputs("\\n", fp); break;
            case '\r': fputs("\\r", fp); break;
            case '\t': fputs("\\t", fp); break;
            default:
                if (*p < 0x20) fprintf(fp, "\\u%04x", *p);
                else fputc(*p, fp);
        }
    }
    fputc('"', fp);
}

void irc_iso8601_now(char *out, size_t outsz) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    /* A channel broadcast stamps every recipient's copy: reuse the formatted
     * string while the millisecond hasn't changed instead of redoing
     * gmtime_r + snprintf per recipient (and all copies share one time). */
    static _Thread_local time_t last_sec = -1;
    static _Thread_local long last_ms = -1;
    static _Thread_local char cached[32];
    long ms = ts.tv_nsec / 1000000;
    if (ts.tv_sec != last_sec || ms != last_ms) {
        struct tm tmv;
        gmtime_r(&ts.tv_sec, &tmv);
        snprintf(cached, sizeof cached, "%04d-%02d-%02dT%02d:%02d:%02d.%03ldZ",
                 tmv.tm_year + 1900, tmv.tm_mon + 1, tmv.tm_mday,
                 tmv.tm_hour, tmv.tm_min, tmv.tm_sec, ms);
        last_sec = ts.tv_sec;
        last_ms = ms;
    }
    snprintf(out, outsz, "%s", cached);
}

size_t irc_time_tag_insert(const char *line, char *tag, size_t tagsz, size_t *at) {
    char ts[40];
    irc_iso8601_now(ts, sizeof ts);
    if (line[0] != '@') { /* no tags yet (the common case): a whole "@time=... " section goes in front */
        *at = 0;
        return (size_t)snprintf(tag, tagsz, "@time=%s ", ts);
    }
    const char *space = strchr(line, ' ');
    if (!space) return 0;
    for (const char *t = line + 1; t < space;) { /* an existing time tag wins (a relayed server-time stays as sent) */
        if (strncmp(t, "time", 4) == 0 && (t + 4 >= space || t[4] == '=' || t[4] == ';')) return 0;
        const char *semi = memchr(t, ';', (size_t)(space - t));
        if (!semi) break;
        t = semi + 1;
    }
    *at = (size_t)(space - line);
    return (size_t)snprintf(tag, tagsz, ";time=%s", ts);
}

void irc_add_time_tag(char *line, size_t linesz) {
    char tag[48];
    size_t at = 0, tl = irc_time_tag_insert(line, tag, sizeof tag, &at), len = strlen(line);
    if (!tl || len + tl >= linesz) return;
    memmove(line + at + tl, line + at, len - at + 1);
    memcpy(line + at, tag, tl);
}

int irc_proxy_v2_parse(const unsigned char *buf, size_t len, char *ip, size_t ipsz, int *port, size_t *consumed) {
    static const unsigned char SIG[12] = {'\r', '\n', '\r', '\n', 0, '\r', '\n', 'Q', 'U', 'I', 'T', '\n'};
    ip[0] = '\0';
    *port = 0;
    size_t cmp = len < 12 ? len : 12;
    if (memcmp(buf, SIG, cmp) != 0) return -1;
    if (len < 16) return 0;
    if ((buf[12] >> 4) != 2) return -1;
    size_t alen = ((size_t)buf[14] << 8) | buf[15];
    if (alen > 512) return -1;
    if (len < 16 + alen) return 0;
    *consumed = 16 + alen;
    int cmd = buf[12] & 0x0f;
    if (cmd == 0) return 1; /* LOCAL: health check from the balancer itself */
    if (cmd != 1) return -1;
    const unsigned char *a = buf + 16;
    if (buf[13] == 0x11 && alen >= 12) { /* TCP over IPv4 */
        snprintf(ip, ipsz, "%u.%u.%u.%u", a[0], a[1], a[2], a[3]);
        *port = (a[8] << 8) | a[9];
        return 1;
    }
    if (buf[13] == 0x21 && alen >= 36) { /* TCP over IPv6 */
        char *o = ip;
        size_t left = ipsz;
        for (int i = 0; i < 8 && left > 5; i++) {
            int n = snprintf(o, left, i ? ":%x" : "%x", (a[2 * i] << 8) | a[2 * i + 1]);
            o += n; left -= (size_t)n;
        }
        *port = (a[32] << 8) | a[33];
        return 1;
    }
    return -1;
}

/* --- UTF-8 ------------------------------------------------------------------- */

/* Length of the character at `s` (RFC 3629: no overlongs, no surrogates, nothing past U+10FFFF), or 0 if it isn't one. */
static int utf8_len(const char *s) {
    const unsigned char *p = (const unsigned char *)s;
    unsigned c = *p, min, cp;
    int n;
    if (c < 0x80) return 1;
    if ((c & 0xE0) == 0xC0) { n = 2; min = 0x80; cp = c & 0x1F; }
    else if ((c & 0xF0) == 0xE0) { n = 3; min = 0x800; cp = c & 0x0F; }
    else if ((c & 0xF8) == 0xF0) { n = 4; min = 0x10000; cp = c & 0x07; }
    else return 0;
    for (int i = 1; i < n; i++) {
        if ((p[i] & 0xC0) != 0x80) return 0;
        cp = (cp << 6) | (p[i] & 0x3F);
    }
    return cp < min || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF) ? 0 : n;
}

int irc_utf8_valid(const char *s) {
    for (int n; *s; s += n) if (!(n = utf8_len(s))) return 0;
    return 1;
}

void irc_utf8_scrub(char *s, size_t len) {
    for (size_t i = 0; i < len;) {
        int n = utf8_len(s + i);
        if (!n) { s[i] = '?'; n = 1; }
        i += (size_t)n;
    }
}

int irc_cut(const char *s, size_t max) {
    size_t l = strlen(s), n = max;
    if (l <= max) return (int)l;
    while (n > 0 && max - n < 3 && ((unsigned char)s[n] & 0xC0) == 0x80) n--; /* s[n]: the first byte left out */
    return (int)n;
}
