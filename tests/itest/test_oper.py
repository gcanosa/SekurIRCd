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
        assert any(" 704 " in l for l in vic.say("HELPOP")), "HELP works under a SHUN, by both names"
        vic.say("PRIVMSG boss :muted?")
        assert not boss.saw(r"muted\?", 0.5)
        assert any("PONG" in l for l in vic.say("PING z"))
        late = oper(s, "late")  # an operator who shares the address and connects now: without OPER they could never lift it
        late.say("UNSHUN *@127.0.0.1")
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
        for c in ("CHGIDENT newname", "CHGHOST newname", "SETIDENT", "UNQLINE"):  # what was typed comes back without half a character
            r = boss.say(f"{c} " + "€" * 130); assert r and "�" not in r[0] and "€€" in r[0], (c, r)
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


def test_reasons_keep_every_word_without_the_colon():
    """Clients send "/kline x 1h bad boy" as typed: UnrealIRCd and InspIRCd keep all of it, not one word."""
    with Server(cfg=CFG) as s:
        boss, vic, obs = oper(s, "boss"), s.client("vic"), s.client("obs")
        words = " ".join(f"w{i}" for i in range(40))  # past max_params, and past the parser's own cap
        for cmd in ("WALLOPS", "GLOBOPS", "LOCOPS"):
            assert any(l.endswith(f" {cmd} :{words}") for l in boss.say(f"{cmd} {words}")), cmd
        assert any("(bad boy spam)" in l for l in boss.say("KLINE *@203.0.113.5 1h bad boy :spam"))
        assert any("(no duration here)" in l for l in boss.say("GLINE *@203.0.113.6 no duration here"))
        assert any("(evil nick now)" in l for l in boss.say("QLINE evil* 1h evil nick now"))
        assert any("New Name Here" in l for l in boss.say("CHGNAME vic New Name Here"))
        vic.say("JOIN #a")
        obs.say("JOIN #a")
        boss.say("SAPART vic #a bye bye now")
        assert obs.saw(r"vic!\S+ PART #a :bye bye now")
        vic.say("JOIN #a")
        boss.say("KILL vic being very :rude")
        assert obs.saw(r"QUIT :Killed \(boss \(being very rude\)\)")


def test_a_line_on_a_nick_bans_that_users_address():
    with Server(cfg=CFG) as s:
        boss, vic = oper(s, "boss"), s.client("vic")
        assert any(" 401 " in l for l in boss.say("GLINE nosuch 1h :x")), "no dead line on a nick nobody has"
        assert any("S-line added: *@127.0.0.1 (quiet you)" in l for l in boss.say("SHUN vic 1h quiet you"))
        boss.say("UNSHUN *@127.0.0.1")
        assert any("K-line added: *@127.0.0.1 " in l for l in boss.say("KLINE vic 1h :out"))
        assert vic.saw("K-Lined: out")
        assert any("boss removed K-Line '*@127.0.0.1'" in l for l in boss.say("UNKLINE *@127.0.0.1")), "opers see who lifted it"


def test_a_line_that_could_match_nobody_is_not_added():
    with Server(cfg=CFG) as s:
        boss, vic = oper(s, "boss"), s.client("vic")
        assert any("goes by user@host" in l for l in boss.say("KLINE vic!*@127.0.0.1 1h :x")), "it knows no nicks"
        for line in ("ZLINE 10.9.8.7/99", "KLINE *@10.9.8.7/33", "SHUN *@2001:db8::/129"):
            assert any("no address range" in l for l in boss.say(line + " 1h :x")), line
        assert any("No active SHUNs" in l for l in boss.say("SHUN")) and any("No active ELINEs" in l for l in boss.say("ELINE"))
        assert any("S-line added: *@10.9.8.7 " in l for l in boss.say("SHUN *!*@10.9.8.7 1h :hush")), "a mask copied from a channel ban"
        assert any("Z-line added: 10.9.8.0/24 " in l for l in boss.say("ZLINE 10.9.8.0/24 1h :net"))
        boss.say("KLINE *!*@127.0.0.1 1h :out")
        assert vic.saw("K-Lined: out")
        shuns, lines = " ".join(boss.say("SHUN")), " ".join(boss.say("KLINE"))
        assert "S-line *@10.9.8.7" in shuns and "K-line" not in shuns and "Z-line" not in shuns, "SHUN lists the SHUNs"
        assert all(l in lines for l in ("K-line *@127.0.0.1", "Z-line 10.9.8.0/24", "S-line *@10.9.8.7")), "KLINE all there are"
        assert any("matching every address" in l for l in boss.say("KLINE bob@ 1h :x"))
        assert any("K-line added: *@10.9.8.5 (No reason given) " in l for l in boss.say("KLINE @10.9.8.5 1h :")), "an empty user or reason"
        # the line is found however it is written, but not one that names a user
        assert any("No such line" in l for l in boss.say("UNKLINE bob@10.9.8.5"))
        assert any("Removed line: *@10.9.8.5" in l for l in boss.say("UNKLINE *!*@10.9.8.5"))
        assert any("Removed line: *@10.9.8.7" in l for l in boss.say("UNSHUN 10.9.8.7"))
        for cmd in ("WALLOPS", "GLOBOPS", "LOCOPS"):
            assert any(f" 461 boss {cmd} " in l for l in boss.say(cmd + " :")), cmd


def test_the_oper_hears_what_a_command_did():
    n = Network(cfg=CFG)
    hub = n.add("hub")
    leaf = n.add("leaf", parent="hub")
    try:
        n.start()
        boss, watch = oper(hub, "boss"), oper(leaf, "watch")
        vic, far = hub.client("vic"), leaf.client("far")
        vic.say("JOIN #a")
        far.say("JOIN #a")

        def ask(line):
            return "\n".join(boss.say(line, 0.6))

        assert " 425 boss :OPERMOTD File is missing" in ask("OPERMOTD"), "not 422, which clients take for the MOTD's"
        for who in ("vic", "far"):
            assert " 403 boss notachan " in ask(f"SAJOIN {who} notachan")
            assert f" 443 boss {who} #a " in ask(f"SAJOIN {who} #a")
            assert " 403 boss #none " in ask(f"SAPART {who} #none")
            assert f"{who} joined: #b" in ask(f"SAJOIN {who} #b")
            assert f"{who} parted: #b" in ask(f"SAPART {who} #b")
            assert "Invalid hostname: bad!host" in ask(f"CHGHOST {who} bad!host")
            assert f"{who}'s host is now a.b.c" in ask(f"CHGHOST {who} a.b.c")
            assert f"{who}'s ident is now idd" in ask(f"CHGIDENT {who} idd")
            assert f"{who}'s realname is now New Name" in ask(f"CHGNAME {who} New Name")
        assert "used SAMODE on #a: +o vic" in ask("SAMODE #a +o vic")
        assert "sekret" not in ask("SAMODE #a +k sekret").replace("MODE #a +k sekret", "", 1), "no key in the oper notice"
        watch.drain(0.3)
        for cmd, un, mask, name in (("QLINE", "UNQLINE", "bad*", "Q-line"), ("RESV", "UNRESV", "#bad", "RESV"), ("XLINE", "UNXLINE", "*bad*", "X-line")):
            assert f"boss added {name} '{mask}' (no way)" in ask(f"{cmd} {mask} 1h no way")
            assert watch.saw(f"boss added {name}", 0.6)
            assert f"boss removed {name} '{mask}'" in ask(f"{un} {mask}")
            assert watch.saw(f"hub.test.net removed {name}", 0.6)
        out = ask("MODE boss -o+w-w")
        assert " MODE boss " in out and "+-" not in out, out
        assert " MODE boss +i" in ask("MODE boss +i") and " MODE boss -i" in ask("MODE boss -i")
    finally:
        n.stop()


def test_trace_follows_the_rfc():
    cfg = {**CFG, "classes": [{"name": "local", "hosts": ["127.0.0.1"], "max_clients": 50}]}
    n = Network(cfg=cfg)
    hub = n.add("hub")
    leaf = n.add("leaf", parent="hub")
    try:
        n.start()
        boss, jr = oper(hub, "boss"), oper(hub, "jr", "junior", "juniorpw")
        vic, far = hub.client("vic"), leaf.client("far")
        vic.drain(0.5)

        def ask(c, line):
            return "\n".join(l for l in c.say(line, 0.6) if " NOTICE " not in l)

        user = r" 205 boss User local {0} \[~?\w+@127\.0\.0\.1\] \[127\.0\.0\.1\] \d+"
        out = ask(boss, "TRACE")
        assert re.search(user.format("vic"), out) and re.search(r" 204 boss Oper local boss \[", out), out
        assert re.search(r" 206 boss Serv 0 1S 1C leaf\.test\.net \*!\*@hub\.test\.net", out), out
        assert re.search(r" 262 boss hub\.test\.net \S+ :End of TRACE", out), out
        out = ask(boss, "TRACE vic")
        assert re.search(user.format("vic"), out) and " 204 " not in out and " 206 " not in out and " 262 " in out, out
        out = ask(boss, "TRACE far")
        assert re.search(r"^:leaf\S+" + user.format("far"), out, re.M) and out.count(" 205 ") == 1, out
        out = ask(boss, "TRACE leaf.test.net")
        assert re.search(user.format("far"), out) and " vic " not in out and " 262 boss leaf.test.net " in out, out
        assert " 402 boss nosuch " in ask(boss, "TRACE nosuch")
        for c, me in ((vic, "User local vic"), (jr, "Oper local jr")):  # no auspex: your own connection, whatever you ask
            for q in ("TRACE", "TRACE boss", "TRACE far", "TRACE leaf.test.net"):
                out = ask(c, q)
                assert me in out and out.count("\n") == 1, (q, out)
    finally:
        n.stop()


def test_auspex_shows_secret_and_private_channels():
    n = Network(cfg=CFG)
    hub = n.add("hub")
    leaf = n.add("leaf", parent="hub")
    try:
        n.start()
        jr, boss, user = oper(hub, "jr", "junior", "juniorpw"), oper(hub, "boss"), hub.client("user")
        vics = {"near": hub.client("near"), "far": leaf.client("far")}
        for vic, v in vics.items():
            for c, mode in ((f"#s{vic}", "+s"), (f"#p{vic}", "+p")):
                for line in (f"JOIN {c}", f"MODE {c} {mode}", f"TOPIC {c} :about {c}"):
                    v.say(line, 0.2)
        time.sleep(0.5)

        def check(q, *seen):
            for c in (boss, jr, user):
                c.send(q)
            time.sleep(0.25)
            for c in (boss, jr, user):
                r = "\n".join(l for l in c.drain(0.05) if " NOTICE " not in l)
                for x in seen:
                    assert (x in r) == (c is boss), (c.nick, q, x, r)

        for vic in vics:
            chans = (f"#s{vic}", f"#p{vic}")
            check("LIST", *chans)
            check(f"WHOIS {vic}", *chans)
            check(f"WHOIS {vic} {vic}", *chans)
            check(f"WHO {vic}", "#")
            for ch in chans:
                check(f"NAMES {ch}", f"@{vic}")
                check(f"WHO {ch}", f" {vic} H")
                check(f"TOPIC {ch}", f"about {ch}")
                check(f"LIST {ch}", f"about {ch}")
        assert any(" 442 " in l for l in boss.say("TOPIC #snear :mine")), "seeing it is not being in it"
    finally:
        n.stop()


def test_overrides_only_reach_users_who_are_on():
    # a nick that is still connecting is on this server only: put in a channel, the others would never hear of it
    n = Network(cfg=CFG)
    hub = n.add("hub")
    n.add("leaf", parent="hub")
    with n:
        boss = oper(hub, "boss")
        half = hub.client("half", register=False)
        half.send("NICK half")
        time.sleep(0.3)
        for line in ("SAJOIN half #x", "SAPART half #x", "CHGHOST half a.b", "SANICK half other"):
            assert any(" 401 boss half " in l for l in boss.say(line, 0.5)), line
        half.send("USER half 0 * :x")
        assert half.saw(r" 001 half ", 5)
        boss.send("SAJOIN half #x")
        assert half.saw(r":half!\S+ JOIN :?#x", 2)


def test_sajoin_and_sapart_leave_services_alone():
    # services keep track of where their bots sit: moved from here, a bot stopped answering in its own channel
    n = Network(cfg={**CFG, "accounts": {"enabled": True, "store_file": "acc.json"}})
    hub = n.add("hub")
    leaf = n.add("leaf", parent="hub")
    with n:
        far, boss = oper(leaf, "far"), oper(hub, "boss")
        for c in (boss, far):
            for line in ("SAJOIN ChanServ #x", "SAPART ChanServ #x"):
                assert any(f" 401 {c.nick} ChanServ " in l for l in c.say(line, 0.6)), (c.nick, line)
