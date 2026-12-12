"""Protection checks on the address a trusted gateway supplies, and spam protection on INVITE / TAGMSG / AWAY."""
import socket
from harness import Server

GW = [{"name": "gw", "password": "gwpass", "hosts": ["127.0.0.1"]}]
OPER = {"operators": [{"name": "boss", "password": "pw", "hosts": ["*@*"]}]}


def via(s, nick, ip):
    """A gateway user; the whole registration goes out in one write, right behind the WEBIRC line."""
    return s.client(nick, register=False, extra=[f"WEBIRC gwpass kiwi {ip} {ip}\r\nNICK {nick}\r\nUSER {nick} 0 * :x"])


def test_per_ip_cap_counts_the_real_address():
    with Server(cfg={"webirc": GW, "security": {"max_connections_per_ip": 2}}) as s:
        keep = []
        for i in range(5):  # one gateway, five people: more than the cap
            keep.append(via(s, f"p{i}", f"198.51.100.{i + 1}"))
            keep[-1].expect(r" 001 ")
        keep.append(via(s, "again", "198.51.100.1"))
        keep[-1].expect(r" 001 ")
        third = via(s, "third", "198.51.100.1")
        assert not third.saw(r" 001 ", 0.8), "third connection from one address, cap 2"


def test_connect_flood_bans_the_user_not_the_gateway():
    with Server(cfg={"webirc": GW, "security": {"connect_flood_max": 3, "connect_flood_window": 60.0}}) as s:
        keep = []
        for i in range(3):
            keep.append(via(s, f"f{i}", "198.51.100.9"))
            keep[-1].expect(r" 001 ")
        bad = via(s, "f3", "198.51.100.9")
        assert not bad.saw(r" 001 ", 0.8)
        for i in range(5):
            keep.append(via(s, f"o{i}", f"203.0.113.{i + 1}"))
            keep[-1].expect(r" 001 ")


def test_dnsbl_looks_up_the_real_address():
    # Needs no DNS server: on many systems every name under "localhost" is 127.0.0.1, so that zone lists everybody.
    try:
        if socket.gethostbyname("7.100.51.198.localhost") != "127.0.0.1":
            raise OSError
    except OSError:
        print("  (skipped: *.localhost does not resolve here)")
        return
    prot = '[exempt]\nips = ["127.*", "203.0.113.*"]\n[blacklist]\nenabled = true\naction = "zline"\n[[blacklist.zone]]\nname = "localhost"\n'
    s = Server(cfg={"webirc": GW, "security": {"protection_file": "protection.toml", "klines_file": "klines.json"}})
    with open(f"{s.dir}/protection.toml", "w") as f:
        f.write(prot)
    with s:
        ok = via(s, "fine", "203.0.113.5")
        ok.expect(r" 001 ")
        bad = via(s, "listed", "198.51.100.7")
        assert not bad.saw(r" 001 ", 1.5), "registered before the verdict on its real address"
        v6 = via(s, "six", "2001:db8:1:2::5")
        assert not v6.saw(r" 001 ", 1.5)
        log = s.output()
        assert "198.51.100.7 listed in localhost" in log, log[-800:]
        assert "2001:db8:1:2::/64" in open(f"{s.dir}/klines.json").read(), "an IPv6 listing bans the /64"


def test_new_connections_cant_invite_or_tagmsg_strangers():
    with Server(cfg={"spam": {"enabled": True, "new_user_period": "1h"}}) as s:
        a, b = s.client("a", caps=["message-tags"]), s.client("b", caps=["message-tags"])
        a.say("JOIN #promo")
        r = a.say("INVITE b #promo")
        assert any("before messaging users" in l for l in r) and not any(" 341 " in l for l in r), r
        a.send("@+draft/react=buy TAGMSG b")
        assert not b.saw(r"INVITE|TAGMSG", 0.6)
        a.send("@+typing=active TAGMSG b")
        assert b.saw(r"TAGMSG", 1), "a typing indicator is no message"


def test_filters_and_limits_see_invite_and_tagmsg():
    cfg = dict(OPER, spam={"enabled": True, "new_user_period": "0", "max_targets": 2, "max_repeat": 0})
    with Server(cfg=cfg) as s:
        o = s.client("o")
        o.say("OPER boss pw", 1.0)
        o.say("SPAMFILTER ADD pn block - ad :buyspam", 0.5)
        a = s.client("a", caps=["message-tags"])
        v = [s.client(f"v{i}", caps=["message-tags"]) for i in range(3)]
        a.say("JOIN #buyspam,#nice")
        assert any("blocked" in l for l in a.say("INVITE v0 #buyspam"))
        a.send("@+draft/react=buyspam TAGMSG v0")
        assert not v[0].saw(r"INVITE|TAGMSG", 0.5)
        for i in range(2):
            a.send(f"INVITE v{i} #nice")
            assert v[i].saw(r"INVITE v\d :?#nice", 1)
        assert any("too many recipients" in l for l in a.say("INVITE v2 #nice"))
