import re
import socket
import time
from harness import Network, Server

CFG = {"operators": [
    {"name": "boss", "password": "bosspw", "hosts": ["*@*"]},
    {"name": "junior", "password": "juniorpw", "hosts": ["*@*"], "privileges": ["kline"]},
]}


def oper(s, nick, name="boss", pw="bosspw"):
    c = s.client(nick)
    c.say(f"OPER {name} {pw}", 0.8)
    return c


def test_privilege_classes():
    with Server(cfg=CFG) as s:
        jr = oper(s, "jr", "junior", "juniorpw")
        s.client("target")
        assert any(" 481 " in l for l in jr.say("KILL target :x")), "junior lacks kill"
        assert any("S-line added" in l for l in jr.say("SHUN *@127.0.0.1 10m test")), "junior has kline class"
        jr.say("UNSHUN *@127.0.0.1")


def test_shun_drops_messages_but_keeps_connection():
    with Server(cfg=CFG) as s:
        boss = oper(s, "boss")
        vic = s.client("vic")
        boss.say("SHUN vic!*@* 10m x")  # no-op mask style: use host mask instead
        boss.say("UNSHUN vic!*@*")
        boss.say("SHUN *@127.0.0.1 10m test")
        vic.say("PRIVMSG boss :muted?")
        assert not boss.saw(r"muted\?", 0.5)
        assert any("PONG" in l for l in vic.say("PING z"))
        boss.say("UNSHUN *@127.0.0.1")
        vic.say("PRIVMSG boss :heard")
        assert boss.saw(r"heard")


def test_eline_protects_from_kline():
    with Server(cfg=CFG) as s:
        boss = oper(s, "boss")
        vic = s.client("vic")
        boss.say("ELINE *@127.0.0.1")
        boss.say("KLINE *@127.0.0.1 1h nope")
        assert any("PONG" in l for l in vic.say("PING z")), "ELINE keeps the connected user"
        boss.say("UNELINE *@127.0.0.1")
        boss.say("UNKLINE *@127.0.0.1")


def _refusal(s):
    """What a brand-new connection to the server is told before it can register."""
    sock = socket.create_connection(("127.0.0.1", s.port), timeout=2)
    time.sleep(0.4)
    try:
        return sock.recv(4096).decode(errors="replace")
    finally:
        sock.close()


def test_eline_on_an_address_exempts_zline_flood_and_cap():
    cfg = {**CFG, "security": {"connect_flood_max": 3, "connect_flood_window": 30.0, "max_connections_per_ip": 3}}
    with Server(cfg=cfg) as s:
        boss = oper(s, "boss")
        assert any("E-line added" in l for l in boss.say("ELINE *@127.0.0.0/8 test", 0.4))
        many = [s.client(f"c{i}") for i in range(6)]   # past both the flood limit (3) and the per-IP cap (3)
        boss.say("ZLINE 127.0.0.1 10m :test")
        assert any("PONG" in l for l in many[0].say("PING z")), "a Z-line on an ELINE'd address disconnects nobody"
        assert s.client("late"), "...and refuses nobody"
        assert any("E-line *@127.0.0.0/8" in l for l in boss.say("TESTLINE 127.0.0.1", 0.4)), "TESTLINE shows the ELINE"
        boss.say("UNELINE *@127.0.0.0/8")
        assert "Z-Lined" in _refusal(s), "without the ELINE the Z-line bites"
        boss.say("UNZLINE 127.0.0.1")


def test_unzline_of_a_flood_ban_forgets_the_connect_count():
    cfg = {**CFG, "security": {"connect_flood_max": 3, "connect_flood_window": 30.0, "max_connections_per_ip": 20}}
    with Server(cfg=cfg) as s:
        boss = oper(s, "boss")
        # (the harness's own readiness probe counts too, so just connect until the ban comes)
        assert any("reconnecting too fast" in _refusal(s) for _ in range(6)), "connecting past the limit trips the flood ban"
        assert any("Removed line" in l for l in boss.say("UNZLINE 127.0.0.1", 0.4))
        assert s.client("after"), "lifting the ban resets the count, so the next connect isn't banned again at once"


def test_sanick_chgident_globops():
    with Server(cfg=CFG) as s:
        boss = oper(s, "boss")
        t = s.client("tgt")
        boss.say("SANICK tgt newname")
        assert t.saw(r":tgt!.* NICK :newname")
        r = boss.say("CHGIDENT newname fresh")
        assert any("newname's ident is now fresh" in l for l in r), r  # the oper is told, as CHGHOST does
        r = boss.say("WHOIS newname")
        assert any(re.search(r" 311 boss newname fresh \S+ \* :", l) for l in r), r  # RFC 2812: "*" before realname
        r = boss.say("SETIDENT myid")
        assert any("boss's ident is now myid" in l for l in r), r
        assert any(re.search(r" 311 boss boss myid ", l) for l in boss.say("WHOIS boss")), "SETIDENT sets the oper's own ident"
        assert any(" 481 " in l for l in t.say("SETIDENT nope")), "SETIDENT is for opers only"
        mate = s.client("mate", caps=["setname"])
        mate.say("JOIN #cn"); t.say("JOIN #cn"); mate.drain()
        r = boss.say("CHGNAME newname :A New Name")
        assert any("newname's realname is now A New Name" in l for l in r), r
        assert mate.saw(r":newname!.* SETNAME :A New Name"), "channel-mates with the setname cap see it"
        assert any(l.endswith(" :A New Name") and " 311 " in l for l in boss.say("WHOIS newname"))
        assert any(" 481 " in l for l in t.say("CHGNAME mate :x")), "CHGNAME is for opers only"
        boss.send("GLOBOPS :hello opers")
        assert boss.saw(r"GLOBOPS :hello opers")


def test_oper_demotion_drops_oper_only_modes():
    with Server(cfg=CFG) as s:
        boss = oper(s, "boss")
        boss.say("MODE boss +q")
        r = boss.say("MODE boss -o")
        assert any("MODE boss :-o" in l or "-o" in l for l in r), r
        assert "q" not in " ".join(boss.say("MODE boss")).split(" 221 boss ")[-1]


def test_oper_modes_default_and_per_login():
    cfg = {"security": {"oper_modes": "+oswI"}, "operators": [
        {"name": "boss", "password": "bosspw", "hosts": ["*@*"], "modes": "+osW"},
        {"name": "junior", "password": "juniorpw", "hosts": ["*@*"]},
    ]}
    with Server(cfg=cfg) as s:
        boss = oper(s, "boss")
        umodes = boss.say("MODE boss")[-1].split()[-1]
        assert "W" in umodes and "I" not in umodes, umodes  # the login's own modes replace the default
        jr = oper(s, "jr", "junior", "juniorpw")
        umodes = jr.say("MODE jr")[-1].split()[-1]
        assert "I" in umodes and "o" in umodes and "W" not in umodes, umodes


def test_override_auspex_immune_privileges():
    cfg = {"operators": CFG["operators"] + [{"name": "old", "password": "oldpw", "hosts": ["*@*"], "privileges": ["accounts"]}]}
    with Server(cfg=cfg) as s:
        boss, jr = oper(s, "boss"), oper(s, "jr", "junior", "juniorpw")
        owner = s.client("owner")
        owner.say("JOIN #locked", 0.3)
        owner.say("MODE #locked +i", 0.3)
        assert any(" 473 jr #locked " in l for l in jr.say("JOIN #locked", 0.4)), "no override: +i holds"
        assert any(" JOIN " in l and "#locked" in l for l in boss.say("JOIN #locked", 0.4)), "override joins through +i"
        owner.say("MODE #locked -i+O", 0.3)
        assert any(" JOIN " in l and "#locked" in l for l in jr.say("JOIN #locked", 0.4)), "+O only needs +o"
        assert any(" 482 " in l for l in jr.say("KICK #locked owner :x", 0.4)), "no override: no kick without ops"
        assert any(" 354 boss 127.0.0.1" in l for l in boss.say("WHO owner %i", 0.4)), "auspex sees the IP"
        assert any(" 354 jr 255.255.255.255" in l for l in jr.say("WHO owner %i", 0.4)), "no auspex: no IP"
        boss.say("SHUN *@127.0.0.1 10m test", 0.3)
        jr.send("PRIVMSG owner :from jr")
        boss.send("PRIVMSG owner :from boss")
        assert owner.saw(r"from boss", 0.6) and not owner.saw(r"from jr", 0.4), "only immune opers skip SHUN"
        boss.say("UNSHUN *@127.0.0.1", 0.3)
        assert any(" 381 " in l for l in s.client("olduser").say("OPER old oldpw", 0.8)), "an old \"accounts\" login still loads and works"
        st = "\n".join(boss.say("STATS o", 0.4))
        assert "junior :kline" in st and "boss :all" in st and "accounts" not in st, st


def test_chghost_fallback_for_clients_without_the_cap():
    with Server(cfg=CFG) as s:
        boss = oper(s, "boss")
        u = s.client("hopper")
        plain = s.client("plain", caps=["away-notify"])
        capped = s.client("capped", caps=["chghost"])
        plain.say("JOIN #fb2"); boss.say("JOIN #fb"); u.say("JOIN #fb"); u.say("JOIN #fb2"); plain.say("JOIN #fb"); capped.say("JOIN #fb")
        boss.say("MODE #fb +v hopper"); u.say("AWAY :brb")
        plain.drain(); capped.drain()
        boss.say("CHGHOST hopper moved.example", 0.5)
        got = plain.drain(0.5)
        quits = [l for l in got if " QUIT " in l]
        assert len(quits) == 1 and quits[0].startswith(":hopper!") and "moved.example" not in quits[0] and quits[0].endswith(":Changing host"), got
        joins = [l for l in got if " JOIN " in l]
        assert len(joins) == 2 and all(l.startswith(":hopper!") and "@moved.example JOIN " in l for l in joins), got
        assert got.index(quits[0]) < got.index(joins[0]), "the old address quits before the new one joins"
        assert any(re.search(r"^:\S+ MODE #fb \+v hopper$", l) for l in got), "its voice comes back"
        assert not any(" MODE #fb2 " in l for l in got), "no rank there: no MODE"
        assert sum(" AWAY :brb" in l for l in got) == 1, "away-notify: still away, said once"
        assert not any(" CHGHOST " in l for l in got)
        got = capped.drain(0.5)
        assert any(" CHGHOST " in l and "moved.example" in l for l in got) and not any(" QUIT " in l or " JOIN " in l for l in got), got


def test_messages_say_which_privilege_is_missing_and_how_to_oper_again():
    with Server(cfg=CFG) as s:
        u = s.client("jr")
        assert any(" 481 " in l and "not an IRC operator" in l for l in u.say("REHASH", 0.4))
        u.say("OPER junior juniorpw", 1.0)
        assert any(" 481 " in l and "lacks the 'rehash' privilege" in l for l in u.say("REHASH", 0.4))
        assert any("already an IRC operator (junior)" in l and "/MODE jr -o" in l for l in u.say("OPER junior juniorpw", 0.4))
        u.say("MODE jr -o", 0.4)
        assert any(" 381 " in l for l in u.say("OPER junior juniorpw", 1.0))


def test_repeated_line_reports_the_expiry_it_really_has():
    with Server(cfg=CFG) as s:
        boss = oper(s, "boss")
        assert any("permanent" in l for l in boss.say("KLINE *@203.0.113.9 :first", 0.4))
        r = boss.say("KLINE *@203.0.113.9 10m :second", 0.4)
        assert any("permanent" in l and "first" in l for l in r) and not any("expires" in l for l in r), r


def test_an_oper_without_auspex_gets_no_real_address_from_any_server():
    cfg = {**CFG, "security": {"host_masking": True}}
    n = Network(cfg=cfg)
    hub = n.add("hub")
    leaf = n.add("leaf", parent="hub")
    try:
        n.start()
        jr, boss = oper(hub, "jr", "junior", "juniorpw"), oper(hub, "boss")
        vic, near = leaf.client("vic"), hub.client("near")
        vic.say("MODE vic +pI")
        vic.say("JOIN #den")
        hidden = oper(leaf, "hidden")
        hidden.say("MODE hidden +H")
        far = "leaf.test.net"

        def ask(c, line):
            return "\n".join(l for l in c.say(line, 0.8) if " NOTICE " not in l)  # +s connect notices carry IPs

        for q in ("WHOIS vic", "WHOIS vic vic", f"WHOIS {far} vic"):
            r = ask(jr, q)
            assert " 311 jr vic " in r and " 318 " in r, r
            assert "127.0.0.1" not in r and "#den" not in r and " 317 " not in r, r
        r = ask(boss, "WHOIS vic vic")
        assert " 378 " in r and "127.0.0.1" in r and "#den" in r and " 317 " in r, r

        for q in ("STATS l near", "STATS l vic", "STATS l", f"STATS l {far}"):
            r = ask(jr, q)
            assert " 211 " in r and " 219 " in r and "127.0.0.1" not in r and "test.net[" not in r, (q, r)
        assert "127.0.0.1" in ask(jr, "STATS l jr"), "your own connection"
        for q in ("STATS l near", "STATS l vic", "STATS l", f"STATS l {far}"):
            r = ask(boss, q)
            assert "127.0.0.1" in r or "hub.test.net[]" in r, (q, r)  # a link the leaf dialed has no recorded IP

        for q in (f"STATS p {far}", "STATS p vic"):
            r = ask(jr, q)
            assert "hidden" not in r and "127.0.0.1" not in r, (q, r)
        assert " 481 " in ask(jr, f"STATS p {far}") and " 481 " in ask(jr, "STATS p vic")
        assert " 220 " in ask(jr, f"STATS P {far}"), "P is listening ports, nothing to hide"
        assert " 219 " in ask(jr, "STATS p"), "this server's list still answers"
        assert "[O] hidden" in ask(boss, f"STATS p {far}")
        assert " 219 " in ask(near, f"STATS p {far}"), "users may still ask"
    finally:
        n.stop()
