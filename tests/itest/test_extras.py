import re
import struct
from harness import Server

OPER = {"operators": [{"name": "boss", "password": "bosspw", "hosts": ["*@*"]},
                      {"name": "second", "password": "secondpw", "hosts": ["*@*"]}]}


def test_no_implicit_names_and_pre_away():
    with Server() as s:
        c = s.client("nn", caps=["draft/no-implicit-names"])
        r = c.say("JOIN #n")
        assert not any(" 353 " in l for l in r), r
        assert any(" 353 " in l for l in c.say("NAMES #n"))
        p = s.client("pa", register=False, caps=["draft/pre-away"])
        p.send("AWAY :out for lunch")
        p.send("NICK pa")
        p.send("USER pa 0 * :x")
        p.expect(r" 306 pa ")
        w = s.client("viewer")
        assert any(" 301 viewer pa :out for lunch" in l for l in w.say("WHOIS pa")), "away set before registration"


def test_cap_ls_list_and_isupport_are_alphabetical():
    def key(t):
        t = t.split("=")[0]
        return t[6:] if t.startswith("draft/") else t
    def tokens(lines, pat):
        return [w for l in lines if re.search(pat, l) for w in l.split(" :", 1)[-1].split()]
    with Server() as s:
        c = s.client("srt", register=False)
        ls = tokens(c.say("CAP LS 302"), r" CAP \* LS ")
        c.send("NICK srt")
        c.send("USER srt 0 * :x")
        c.send("CAP END")
        c.expect(r" 001 ")
        lst = c.say("CAP LIST")
        iso = c.say("VERSION")
        for name, toks in (("CAP LS", ls), ("CAP LIST", tokens(lst, r" CAP srt LIST ")),
                           ("005", [w for l in iso if " 005 srt " in l for w in l.split(" 005 srt ", 1)[1].split(" :")[0].split()])):
            assert toks and [key(t) for t in toks] == sorted(key(t) for t in toks), (name, toks)


def test_join_without_topic_sends_no_331():
    with Server() as s:
        c = s.client("nt")
        r = c.say("JOIN #empty")
        assert any(" 366 " in l for l in r) and not any(" 331 " in l or " 332 " in l for l in r), r
        assert any(" 331 " in l for l in c.say("TOPIC #empty")), "asking still answers"


def test_extended_monitor_without_shared_channel():
    with Server() as s:
        watcher = s.client("watcher", caps=["extended-monitor", "away-notify", "setname"])
        target = s.client("target")
        watcher.say("MONITOR + target")
        watcher.drain()
        target.say("AWAY :brb")
        assert watcher.saw(r":target!.* AWAY :brb"), "extended-monitor must deliver AWAY without a shared channel"
        target.say("SETNAME :new real name")
        assert watcher.saw(r":target!.* SETNAME :new real name")


def test_setname_namelen_and_too_long():
    """setname: NAMELEN is advertised, a longer realname is refused (FAIL, or a notice without standard-replies), not cut short.
    account-extban: ACCOUNTEXTBAN names the account extban that EXTBAN lists."""
    with Server() as s:
        c = s.client("sn", caps=["setname", "standard-replies"])
        t = " ".join(c.lines)
        assert re.search(r" NAMELEN=390 ", t + " "), t[-600:]
        assert re.search(r" ACCOUNTEXTBAN=a ", t + " ") and re.search(r" EXTBAN=~,\w*a", t), t[-600:]
        r = c.say("SETNAME :" + "x" * 391, 0.5)
        assert any("FAIL SETNAME INVALID_REALNAME" in l for l in r), r
        r = c.say("SETNAME :" + "y" * 390, 0.5)
        assert any(re.search(r":sn!.* SETNAME :y{390}$", l) for l in r), r
        old = s.client("old")
        r = old.say("SETNAME :" + "x" * 391, 0.5)
        assert any("NOTICE old :Your realname is too long" in l for l in r), r
        long = s.client("lng", realname="z" * 450)  # USER keeps no more than NAMELEN either
        r = old.say("WHOIS lng", 0.5)
        assert any(re.search(r" 311 old lng \S+ \S+ \* :z{390}$", l) for l in r), r


def test_statusmsg_owner_admin_prefix():
    with Server(cfg=OPER) as s:
        boss = s.client("boss")
        boss.say("OPER boss bosspw", 0.8)
        a, b = s.client("own"), s.client("reg")
        a.say("JOIN #sm")
        b.say("JOIN #sm")
        boss.say("SAMODE #sm +q own")
        a.drain(); b.drain()
        a.say("PRIVMSG ~#sm :owners only")
        assert not b.saw(r"owners only", 0.4)
        b.say("PRIVMSG #sm :hello all")
        assert a.saw(r"hello all")


def test_locops_operwall_testline():
    with Server(cfg=OPER) as s:
        boss, other = s.client("boss"), s.client("sec")
        boss.say("OPER boss bosspw", 0.8)
        other.say("OPER second secondpw", 0.8)
        boss.drain(); other.drain()
        boss.send("LOCOPS :local only")
        assert other.saw(r"LOCOPS :local only")
        boss.send("OPERWALL :to all opers")
        assert other.saw(r"GLOBOPS :to all opers|OPERWALL :to all opers")
        boss.say("KLINE nobody@203.0.113.9 1h testing")
        r = boss.say("TESTLINE nobody@203.0.113.9")
        assert any("K-line nobody@203.0.113.9" in l for l in r), r
        assert any("No active line" in l for l in boss.say("TESTLINE 198.51.100.1"))


def test_proxy_protocol_v2_binary_header():
    with Server(cfg={"server": {"proxy_protocol_hosts": ["127.0.0.1"]}}) as s:
        sig = b"\r\n\r\n\x00\r\nQUIT\n"
        hdr = sig + bytes([0x21, 0x11]) + struct.pack(">H", 12) + bytes([198, 51, 100, 77, 10, 0, 0, 1]) + struct.pack(">HH", 40000, 6667)
        c = s.client("v2", register=False)
        c.sock.sendall(hdr + b"NICK v2\r\nUSER v2 0 * :x\r\n")
        c.expect(r" 001 ")
        assert any("198.51.100.77" in l for l in c.say("WHOIS v2"))
