"""Two servers that made the same channel, or changed it, while they were apart: after the link both hold the same state, the older
channel's, and the people in it are told every change. And what one line can't hold is sent in several."""
import contextlib, socket, time
from harness import Client, Network

OPERS = {"operators": [{"name": "boss", "password": "bosspw", "hosts": ["*@*"]}]}


@contextlib.contextmanager
def apart(cfg=None):
    """a <- b, not linked yet."""
    n = Network(cfg={**OPERS, **(cfg or {})})
    n.add("a")
    n.add("b", parent="a")
    n["b"].cfg["links"]["autoconnect"] = False
    try:
        n.start(wait=False)
        yield n
    finally:
        n.stop()


def oper(n, srv, nick):
    c = n.client(srv, nick)
    c.send("OPER boss bosspw")
    c.expect(" 381 ")
    return c


def link(n, boss):
    boss.send("CONNECT a.test.net")
    n.wait_converged()
    time.sleep(0.6)


def modes(c, chan):
    return " ".join([l for l in c.say(f"MODE {chan}", 0.4) if " 324 " in l][0].split()[4:])


def masks(c, chan, letter="b"):
    num = {"b": " 367 ", "e": " 348 "}[letter]
    return sorted(l.split()[4] for l in c.say(f"MODE {chan} +{letter}", 0.5) if num in l)


def names(c, chan):
    return sorted(" ".join(l.split(" :", 1)[1] for l in c.say(f"NAMES {chan}", 0.5) if " 353 " in l).split())


def topic(c, chan):
    return [l.split(" :", 1)[1] for l in c.say(f"TOPIC {chan}", 0.4) if " 332 " in l]


def test_the_younger_channel_takes_the_older_ones_state_and_its_members_hear_it():
    with apart() as n:
        a = n.client("a", "ann")
        for l in ("JOIN #m", "MODE #m +tsk secret", "MODE #m +b bad!*@*", "MODE #m +e good!*@*", "TOPIC #m :the real topic", "JOIN #none"): a.say(l, 0.2)
        time.sleep(1.2)  # channel ages are in whole seconds
        boss, b = oper(n, "b", "linker"), n.client("b", "bob")
        for l in ("JOIN #m", "MODE #m +mb mine!*@*", "TOPIC #m :grabbed", "JOIN #none", "TOPIC #none :grabbed too"): b.say(l, 0.2)
        b.drain(0.3); a.drain(0.3)
        link(n, boss)
        told = [l.split(" ", 1)[1] for l in b.drain(0.5) if "#m" in l]
        for want in ("MODE #m -o bob", "MODE #m -b mine!*@*", "MODE #m +b bad!*@*", "MODE #m +e good!*@*", "MODE #m +o ann", "TOPIC #m :the real topic"):
            assert want in told, (want, told)
        got = [l for l in told if l.startswith("MODE #m +") and "k" in l.split()[2]]
        assert got and got[0].endswith(" secret") and "s" in got[0].split()[2], told
        assert not [l for l in a.drain(0.2) if " MODE " in l or " TOPIC " in l], "nothing changed for the older one"
        for c in (a, b):
            assert masks(c, "#m") == ["bad!*@*"] and masks(c, "#m", "e") == ["good!*@*"], c.nick
            assert topic(c, "#m") == ["the real topic"] and topic(c, "#none") == [], c.nick
        assert sorted(modes(a, "#m")) == sorted(modes(b, "#m"))


def test_the_same_channel_changed_on_both_sides_ends_up_the_same():
    with apart() as n:
        boss, a, b = oper(n, "b", "linker"), n.client("a", "ann"), n.client("b", "bob")
        link(n, boss)
        a.say("JOIN #m", 0.4); b.say("JOIN #m", 0.4)
        boss.say("SQUIT a.test.net :split", 1.0)
        boss.say("SAMODE #m +o bob", 0.3)
        a.say("MODE #m +klfjL akey 5 3:5 4:9 #aaa", 0.3); a.say("MODE #m +Mb later!*@*", 0.3)
        b.say("MODE #m +klfjL bkey 9 7:5 2:9 #bbb", 0.4); b.drain(0.2)
        link(n, boss)
        told = " | ".join(l for l in b.drain(0.5) if " MODE #m " in l)
        assert " +b later!*@*" in told and " +M" in told.replace("+jM", "+M").replace("+Mj", "+M"), told
        am, bm = modes(a, "#m"), modes(b, "#m")
        assert am == bm and " bkey 9 " in am, (am, bm)  # one side's values, not each the other's


def test_an_empty_permanent_channel_is_in_the_burst():
    with apart() as n:
        A = oper(n, "a", "opa")
        for l in ("JOIN #perm", "MODE #perm +Pik pkey", "PART #perm"): A.say(l, 0.3)
        link(n, oper(n, "b", "linker"))
        b = n.client("b", "bob")
        r = b.say("JOIN #perm", 0.6)
        assert any(" 473 " in l or " 475 " in l for l in r), r  # +i and the key hold on the new server too
        assert names(A, "#perm") == []


def test_hidden_members_stay_hidden_after_a_relink():
    with apart() as n:
        a, boss = n.client("a", "ann"), oper(n, "b", "linker")
        a.say("JOIN #d", 0.3); a.say("MODE #d +D", 0.3)
        link(n, boss)
        b = n.client("b", "bob"); b.say("JOIN #d", 0.5)
        boss.say("SQUIT a.test.net :split", 1.0); a.drain(0.3)
        link(n, boss)
        assert not [l for l in a.drain(0.4) if "JOIN" in l] and names(a, "#d") == ["@ann"]
        b.say("PRIVMSG #d :here", 0.3)
        assert a.saw(r":bob!.* JOIN #d", 2)


def test_every_op_that_loses_is_announced():
    with apart() as n:
        a = n.client("a", "ann"); a.say("JOIN #m", 0.3); time.sleep(1.2)
        boss = oper(n, "b", "linker"); boss.say("JOIN #m", 0.3)
        crowd = [Client(n["b"].port, f"u{i}") for i in range(70)]
        for c in crowd: c.send("JOIN #m")
        time.sleep(0.6); boss.drain(0.4)
        for i in range(0, 70, 5): boss.send("MODE #m +ooooo " + " ".join(f"u{j}" for j in range(i, i + 5)))
        time.sleep(0.6); boss.drain(0.4)
        assert sum(x[0] == "@" for x in names(boss, "#m")) == 71
        link(n, boss)
        assert sum(l.split()[3].count("o") for l in boss.drain(0.6) if " MODE #m -o" in l) == 71  # it stopped at 64
        assert [x for x in names(boss, "#m") if x[0] == "@"] == ["@ann"]


def test_a_channel_whose_only_member_lost_a_nick_collision_is_gone():
    with apart() as n:
        older = n.client("a", "dup"); time.sleep(1.2)
        younger = n.client("b", "dup"); younger.say("JOIN #only", 0.3)
        boss = oper(n, "b", "linker")
        link(n, boss)
        c = n.client("a", "ann"); c.say("JOIN #only", 0.5)
        assert names(c, "#only") == names(boss, "#only") == ["@ann"]  # an empty leftover gave the next one no ops


def test_twelve_modes_in_one_line_reach_every_server():
    n = Network(cfg={**OPERS, "limits": {"modes_per_command": 12}})
    n.add("a"); n.add("b", parent="a"); n.add("c", parent="b")
    with n:
        cs = [n.client("a", "ann"), n.client("b", "bob"), n.client("c", "cat")]
        for c in cs: c.say("JOIN #m", 0.4)
        for sign, left in (("+", 12), ("-", 0)):
            cs[0].send(f"MODE #m {sign}{'b' * 12} " + " ".join(f"m{i:02}!*@*" for i in range(12))); time.sleep(0.5)
            for c in cs:
                assert sum(l.count("!*@*") for l in c.drain(0.2) if " MODE #m " in l) == 12, c.nick
                assert len(masks(c, "#m")) == left, c.nick
        # longer than one line to the members: two lines, not none
        long = [f"{ch * 9}!{ch * 9}@{ch * 64}.example.net" for ch in "abcde"]
        cs[0].send("MODE #m +bbbbb " + " ".join(long)); time.sleep(0.5)
        for c in cs:
            got = [l for l in c.drain(0.2) if " MODE #m +b" in l]
            assert sum(m in l for l in got for m in long) == 5 and all(len(l) <= 510 for l in got), got


def test_svcreset_lifts_every_ban():
    n = Network(cfg=OPERS)
    n.add("a"); n.add("b", parent="a")
    n["a"].cfg["links.peers"].append({"name": "services.test.net", "password": "svcsecret"})
    with n:
        a, b = n.client("a", "ann"), n.client("b", "bob")
        a.say("JOIN #m", 0.4); b.say("JOIN #m", 0.4)
        for k in range(4): a.say("MODE #m +bbbbb " + " ".join(f"x{k}{i}!*@*" for i in range(5)), 0.2)
        assert len(masks(b, "#m")) == 20
        s = Client(0, "svc", register=False, sock=socket.create_connection(("127.0.0.1", n["a"].link_port)))
        for l in ("PASS svcsecret", "SERVER services.test.net 1 :svc", "NICK ChanServ svc services.test.net :Chan"): s.send(l); time.sleep(0.3)
        s.send(":ChanServ SVCRESET #m"); time.sleep(0.6)
        assert masks(a, "#m") == masks(b, "#m") == []
        s.close()


def test_rename_to_another_case_reaches_the_other_servers():
    n = Network(cfg=OPERS); n.add("a"); n.add("b", parent="a")
    with n:
        a, b = n.client("a", "ann"), n.client("b", "bob")
        a.say("JOIN #old", 0.4); b.say("JOIN #old", 0.4)
        a.say("RENAME #old #OLD", 0.5)
        assert any(" 353 " in l and " #OLD " in l for l in b.drain(0.3)), "bob's client hears the new spelling"
        assert any("CANNOT_RENAME" in l for l in a.say("RENAME #OLD #OLD", 0.3)) and not b.drain(0.3)
