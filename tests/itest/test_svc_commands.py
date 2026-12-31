"""The second round against Anope and Atheme (2026-12-29): ChanServ MUTE, MODE, GETKEY, CLEAR, STATUS, SEEN, SYNC, CLONE and
AKICKs for a time, NickServ NEVEROP / NEVERGROUP, MemoServ FORWARD, @staff, @all, SET MEMOS and
NEWS, BotServ default_bot, and the opers' CLEARCHAN and CLONES."""
import json
import os
import time

from harness import Network, Server
from test_accounts import register
from test_botserv import ask, bs, channel, cs, gs
from test_cs_staff import has, names

ACC = {"accounts": {"enabled": True, "store_file": "acc.json", "admins": ["staffer"]},
       "operators": [{"name": "boss", "password": "bosspw", "hosts": ["*@*"]},
                     {"name": "junior", "password": "juniorpw", "hosts": ["*@*"], "privileges": ["kline"]}]}


def server(tail=""):
    s = Server(cfg=ACC)
    s.services_tail = tail
    return s


def ns(c, line):
    return ask(c, "NickServ", line)


def ms(c, line):
    return ask(c, "MemoServ", line)


def modes(c, chan):
    return next((l.split(" 324 ")[1] for l in c.say(f"MODE {chan}", 0.4) if " 324 " in l), "")


def bans(c, chan):
    return [l.split()[4] for l in c.say(f"MODE {chan} b", 0.4) if " 367 " in l]


def store(s):
    time.sleep(1.5)  # written once a second
    return json.load(open(os.path.join(s.services.dir, "cs.json")))


def founder(s, chan="#c"):
    a = register(s, "alice", "alice", "password1")
    channel(s, a, chan)
    return a


def test_mute_and_unmute():
    with server() as s:
        a, b, v = founder(s), s.client("bob"), s.client("vic")
        for c in (b, v):
            c.say("JOIN #c", 0.3)
        a.say("MODE #c +v bob", 0.3)
        assert has(cs(b, "MUTE #c vic"), "need halfop (h) access")
        assert has(cs(a, "MUTE #c nobody"), "nobody is not on #c")
        b.drain(0.1)
        assert has(cs(a, "MUTE #c bob +90m calm down"), "Muted bob (*!*@")
        assert b.saw(r"NOTICE bob :.*can't speak in #c for 90 minutes: calm down", 1), "they are told why"
        assert any(m.startswith("~t:90:~m:*!*@") for m in bans(a, "#c")), bans(a, "#c")
        assert "+bob" not in names(a, "#c") and "bob" in names(a, "#c"), "the voice is gone, they are still here"
        a.drain(0.1)
        assert any(" 404 " in l for l in b.say("PRIVMSG #c :can I", 0.4))
        assert not a.saw("can I", 0.3)
        assert has(cs(a, "UNMUTE #c bob"), "Removed any mute matching bob")
        assert not bans(a, "#c")
        b.say("PRIVMSG #c :thanks", 0.2)
        assert a.saw("thanks", 1)
        assert has(cs(a, "MUTE #c *!*@bad.example"), "Muted *!*@bad.example on #c") and "~m:*!*@bad.example" in bans(a, "#c")
        a.say("MODE #c +b *!*@other.example", 0.3)
        assert has(cs(a, "UNMUTE #c bob"), "Removed any mute")
        assert len(bans(a, "#c")) == 2, "bans, and mutes of others, stay"
        a.say("MODE #c +o vic", 0.3)
        assert has(cs(a, "MUTE #c vic"), "take it first (DEOP)")
        assert has(cs(a, "BAN #c vic +2h enough"), "for 2 hours")
        assert any(m.startswith("~t:120:*!*@") for m in bans(a, "#c")), bans(a, "#c")
        assert "vic" not in " ".join(names(a, "#c"))


def test_mode_and_getkey_respect_the_lock():
    with server() as s:
        a, b = founder(s), register(s, "bob", "bob", "password1")
        assert has(cs(b, "MODE #c +m"), "need op (o) access")
        assert has(cs(a, "MODE #c +mkl sesame 12"), "#c: +mkl")
        assert has(cs(a, "GETKEY #c"), "The key of #c is sesame")
        r = cs(a, "MODE #c")
        assert has(r, "Modes of #c: +") and has(r, "12") and not has(r, "sesame"), r
        assert has(cs(b, "GETKEY #c"), "need voice (v) access")
        cs(a, "ACCESS #c ADD =bob v")
        assert has(cs(b, "GETKEY #c"), "sesame")
        assert has(cs(a, "MODE #c -k"), "-k") and has(cs(a, "GETKEY #c"), "has no key")
        for bad, why in (("+o bob", "give and take ranks"), ("+b *!*@x", "look after the ban list"), ("+P", "only set with SET <#channel> MLOCK"), ("+r", "Mode letters")):
            assert has(cs(a, f"MODE #c {bad}"), why), bad
        assert has(cs(a, "SET #c MLOCK +s-i"), "is now")
        assert has(cs(a, "MODE #c -s"), "s is locked on #c") and has(cs(a, "MODE #c +i"), "i is locked on #c")
        assert "s" in modes(a, "#c") and "i" not in modes(a, "#c").split()[-1]
        assert has(cs(a, "GETKEY #nothere"), "isn't registered")


def test_clear():
    with server() as s:
        a, b, c = founder(s), register(s, "bob", "bob", "password1"), s.client("carl")
        cs(a, "ACCESS #c ADD =bob o")
        for x in (b, c):
            x.say("JOIN #c", 0.3)
        a.say("MODE #c +bbb *!*@x1.example *!*@x2.example ~m:*!*@x3.example", 0.3)
        assert has(cs(b, "CLEAR #c USERS"), "need founder access")
        assert has(cs(b, "CLEAR #c BANS"), "ban list of #c is empty") and not bans(a, "#c")
        assert has(cs(a, "CLEAR #c"), "Syntax")
        assert has(cs(a, "CLEAR #c USERS new start"), "Everybody else is out")
        assert c.saw(r"KICK #c carl :.*new start.*alice", 1)
        assert [n.strip("@~") for n in names(a, "#c")] == ["alice"], names(a, "#c")


def test_status_says_where_access_comes_from():
    with server() as s:
        a, b, c = founder(s), register(s, "bob", "bob", "password1"), s.client("carl")
        assert has(cs(a, "STATUS #c"), "alice is the founder of #c")
        assert has(cs(c, "STATUS #c"), "carl has no access on #c (not logged in to NickServ)")
        assert has(cs(c, "STATUS #c alice"), "need voice (v) access"), "about others: for the access list"
        assert has(gs(a, "REGISTER !team"), "registered")
        assert has(gs(a, "ADD !team bob"), "is now a member")
        cs(a, "ACCESS #c ADD !team o NOAUTO")
        cs(a, "ACCESS #c ADD =bob v")
        cs(a, "AKICK #c ADD =bob +2d being bob")
        r = cs(a, "WHY #c bob")
        assert has(r, "bob has voice (v) on #c: they match =bob") and has(r, "are a member of !team (NOAUTO"), r
        assert has(r, "They match the AKICK entry =bob -- being bob (by alice"), r
        cs(a, "AKICK #c DEL =bob")
        b.say("JOIN #c", 0.4)
        assert has(cs(a, "STATUS #c bob"), "They are in #c now, with +v")
        ns(b, "SET AUTOOP OFF")
        assert has(cs(b, "STATUS #c"), "SET AUTOOP is off for bob")
        b.say("QUIT", 0.4)
        assert has(cs(a, "STATUS #c bob"), "they match =bob"), "offline: by the account of the nick"
        assert has(cs(a, "STATUS #c nosuchnick"), "no such account")


def test_akick_for_a_time_and_last_here():
    with server() as s:
        a, b = founder(s), register(s, "bob", "bob", "password1")
        cs(a, "ACCESS #c ADD =bob v")
        r = cs(a, "ACCESS #c LIST")
        assert has(r, "=bob") and not any("=bob" in l and "last here" in l for l in r), r
        b.say("JOIN #c", 0.4)
        assert has(cs(a, "SEEN #c bob"), "bob is here in #c now")
        b.say("PART #c", 0.4)
        assert has(cs(a, "SEEN #c bob"), "bob was last here in #c on 20")
        assert has(cs(a, "SEEN #c stranger"), "I don't know when stranger was last here")
        r = cs(a, "ACCESS #c LIST")
        assert any("=bob" in l and "last here 20" in l for l in r), r
        cs(a, "ACCESS #c ADD =bob o")
        assert any("=bob" in l and "last here 20" in l for l in cs(a, "ACCESS #c LIST")), "changing the entry keeps it"
        assert has(cs(a, "AKICK #c ADD *!*@gone.example +30d spam"), "until 20")
        assert has(cs(a, "AKICK #c LIST"), "spam (by alice, ")
        assert has(cs(a, "AKICK #c ADD *!*@gone.example flooding"), "is changed: -- flooding (by alice"), "the time stays"
        a.say("MODE #c +b *!*@gone.example", 0.3)
        assert "until" in json.dumps(store(s)["#c"]["akick_info"])
        assert store(s)["#c"]["akick"] == ["*!*@gone.example"], "what an older version reads is a plain list"
        # its time is up
        s.services.proc.terminate()
        s.services.proc.wait(5)
        path = os.path.join(s.services.dir, "cs.json")
        d = json.load(open(path))
        d["#c"]["akick_info"]["*!*@gone.example"]["until"] = time.time() - 5
        json.dump(d, open(path, "w"))
        s.services.start()
        s.wait_services()
        end = time.time() + 10
        while time.time() < end and bans(a, "#c"):
            time.sleep(0.5)
        assert not bans(a, "#c"), "the ban goes with it"
        assert not has(cs(a, "AKICK #c LIST"), "gone.example")


def test_akick_respects_access():
    with server() as s:
        a = founder(s)
        b, c, d = (register(s, n, n, "password1") for n in ("bob", "carl", "dora"))
        plain = s.client("eve")
        for who, lvl in (("bob", "o"), ("carl", "a"), ("dora", "v")):
            cs(a, f"ACCESS #c ADD ={who} {lvl}")
        for x in (b, c, d, plain):
            x.say("JOIN #c", 0.3)
        for who in ("alice", "carl", "bob"):
            assert has(cs(b, f"AKICK #c ADD ={who}"), "at or above yours"), who
        assert has(cs(a, "AKICK #c ADD =alice"), "at or above yours"), "nor the founder themselves"
        assert has(cs(a, "AKICK #c LIST"), "No AKICK entries") and not bans(a, "#c")
        # a mask that hits everybody: it is taken, and spares the founder and level o and up
        r = cs(b, "AKICK #c ADD *!*@127.0.0.* raid")
        assert has(r, "added"), r
        time.sleep(0.6)
        assert sorted(n.lstrip("~&@%+") for n in names(a, "#c")) == ["alice", "bob", "carl"], names(a, "#c")
        assert has(cs(a, "STATUS #c"), "which their access protects them from")
        r = cs(d, "STATUS #c")
        assert has(r, "They match the AKICK entry") and not has(r, "protects them"), r
        cs(a, "AKICK #c DEL *!*@127.0.0.*")
        a.say("MODE #c -b *!*@127.0.0.*", 0.3)
        # joining, too; and by their account from somebody above them
        for x in (a, b):
            x.say("PART #c", 0.2)
        cs(c, "AKICK #c ADD bob!*@127.0.0.*"), cs(c, "AKICK #c ADD alice!*@127.0.0.*")
        for x in (b, a):
            x.say("JOIN #c", 0.4)
        assert {"alice", "bob"} <= {n.lstrip("~&@%+") for n in names(c, "#c")}, names(c, "#c")
        assert has(cs(c, "AKICK #c ADD =bob sorry"), "added")
        assert b.saw(r"KICK #c bob :.*sorry", 1)


def test_sync_and_clone():
    with server() as s:
        a, b = founder(s), register(s, "bob", "bob", "password1")
        b.say("JOIN #c", 0.3)
        a.say("JOIN #d", 0.3)
        assert has(cs(a, "REGISTER #d chanpass2"), "registered")
        cs(a, "ACCESS #c ADD =bob o")
        a.say("MODE #c -o bob", 0.4)
        assert has(cs(a, "SYNC #c"), "gets the mode") and "@bob" in names(a, "#c")
        ns(b, "SET NEVEROP ON")
        cs(a, "AKICK #c ADD *!*@bad.example trouble")
        cs(a, "SET #c DESC the first one")
        cs(a, "SET #c MLOCK +s")
        r = cs(a, "CLONE #c #d")
        assert has(r, "without those who don't want to be given access"), r
        assert not has(cs(a, "ACCESS #d LIST"), "=bob") and has(cs(a, "AKICK #d LIST"), "trouble (by alice")
        assert has(cs(a, "INFO #d"), "the first one") and "s" in modes(a, "#d")
        ns(b, "SET NEVEROP OFF")
        a.say("TOPIC #c :of c", 0.2), a.say("TOPIC #d :of d", 0.2)
        cs(a, "TOPICLOCK #d ON"), cs(a, "TOPICLOCK #d OFF")
        a.say("TOPIC #d :newer", 0.2)
        cs(a, "TOPICLOCK #c ON"), cs(a, "CLONE #c #d SETTINGS")
        time.sleep(0.5)
        assert store(s)["#d"]["topic"] == "newer", "the topic it has now is locked, not an old one, nor #c's"
        assert has(cs(a, "CLONE #c #d ACCESS"), "The access list of #d now is #c's") and has(cs(a, "ACCESS #d LIST"), "=bob")
        assert has(cs(b, "CLONE #c #d"), "founder of both")
        d = store(s)["#d"]
        assert d["founder"] == "alice" and d["name"] == "#d" and d["pw_hash"] != store(s)["#c"]["pw_hash"], d


def test_masks_on_an_account():
    with server() as s:
        a, b = founder(s), register(s, "bob", "bob", "password1")
        b.say("JOIN #c", 0.3)
        assert has(cs(a, "MUTE #c =bob +5m"), "Muted")
        assert any(" 404 " in l for l in b.say("PRIVMSG #c :hey", 0.4)), bans(a, "#c")
        cs(a, "UNMUTE #c bob")
        assert not bans(a, "#c")
        assert has(cs(a, "BAN #c =bob +2h"), "for 2 hours")
        assert has(cs(a, "BAN #c ~joe@198.51.100.0/24"), "Banned *!~joe@198.51.100.0/24"), "an ident nobody confirmed is no extban"
        b.say("PART #c", 0.3)
        assert any(" 474 " in l for l in b.say("JOIN #c", 0.4)), bans(a, "#c")


def test_answers_that_quote_you_fit_a_line():
    s = server("[hostserv]\n")
    with s:
        a = founder(s)
        euros, long = "\u20ac" * 120, "x" * 390
        for bot, line in (("GroupServ", f"INFO !{long}"), ("GroupServ", f"ADD !{long} bob"), ("MemoServ", f"IGNORE ADD {long}"), ("MemoServ", f"READ {long}"), ("ChanServ", f"HELP a{euros}"),
                          ("ChanServ", f"INVITE #c a{euros}"), ("ChanServ", f"CLONE #c a{euros}"), ("ChanServ", f"SET #c FOUNDER a{euros}"), ("HostServ", f"ON a{euros}"),
                          ("ChanServ", f"OP #c a{euros}"), ("ChanServ", f"SEEN #c a{euros}")):
            r = ask(a, bot, line)
            assert r and all(len(l.encode()) <= 510 and "\ufffd" not in l for l in r), (bot, line[:20], r)  # half a character reads as U+FFFD


def test_no_command_tells_a_cloaked_address():
    """An op who adds masks and asks about somebody else must not learn from the answers which one is their address."""
    s = Server(cfg={**ACC, "security": {"host_masking": True, "host_masking_secret": "itest-cloak-secret"}})
    with s:
        a, v = founder(s), s.client("vic")
        boss = register(s, "chief", "staffer", "password1")
        shown = next(l.split()[5] for l in a.say("WHOIS vic", 0.4) if " 311 " in l)
        assert "127.0.0.1" not in shown, "the test needs a cloak"
        real, other = "vic!*@127.0.0.*", "vic!*@10.9.9.*"
        for m in (real, other):
            cs(a, f"ACCESS #c ADD {m} v")
            cs(a, f"AKICK #c ADD {m}")
        a.say(f"MODE #c +bbbb {real} {other} ~m:{real} ~m:{other}", 0.4)
        assert len(bans(a, "#c")) == 4, bans(a, "#c")
        r = cs(a, "STATUS #c vic")
        assert has(r, "Entries for a host") and not has(r, "127.0.0") and not has(r, "10.9.9"), r
        cs(a, "UNBAN #c vic"), cs(a, "UNMUTE #c vic")
        assert len(bans(a, "#c")) == 4, "nothing is lifted, so nothing is learnt"
        assert has(cs(v, "STATUS #c"), "they match vic!*@127.0.0.*"), "about yourself it says"
        assert has(cs(boss, "STATUS #c vic"), "They match the AKICK entry vic!*@127.0.0.*"), "and to services admins"
        a.say(f"MODE #c +b *!*@{shown}", 0.3)
        cs(a, "UNBAN #c vic")
        assert len(bans(a, "#c")) == 4, "a ban on the host everybody sees is lifted"


def test_neverop_and_nevergroup():
    with server() as s:
        a, b = founder(s), register(s, "bob", "bob", "password1")
        assert has(ns(b, "SET NEVEROP"), "NEVEROP is off")
        cs(a, "ACCESS #c ADD =bob v")
        assert has(ns(b, "SET NEVEROP ON"), "Nobody but you") and has(ns(b, "SET NEVERGROUP ON"), "Nobody can add")
        assert has(ns(b, "INFO"), "NEVEROP:")
        assert has(cs(a, "ACCESS #c ADD =bob o"), "bob"), "an entry they have can still be changed"
        assert has(cs(b, "ACCESS #c DEL =bob"), "removed"), "and they can give it up themselves"
        assert has(cs(a, "ACCESS #c ADD =bob o"), "doesn't want to be given access")
        assert has(cs(a, "SUCCESSOR #c SET bob"), "doesn't want") and has(cs(a, "SET #c FOUNDER bob"), "doesn't want")
        gs(a, "REGISTER !team")
        assert has(gs(a, "ADD !team bob"), "doesn't want to be added to groups")
        b.say("JOIN #own", 0.3)
        assert has(cs(b, "REGISTER #own chanpass3"), "registered"), "their own channels are theirs"


def test_memos_off_forward_staff_and_all():
    with server() as s:
        boss, a, b = (register(s, n, acc, "password1") for n, acc in (("boss", "staffer"), ("alice", "alice"), ("bob", "bob")))
        assert has(ms(a, "SEND @staff somebody has my nick"), "Memo sent to 1 of the network's staff")
        assert has(ms(boss, "READ LAST"), "from alice to @staff")
        assert has(ms(boss, "FORWARD 1 bob"), "Memo sent to bob") and has(ms(boss, "FORWARD 9 bob"), "no memo 9")
        r = ms(b, "READ LAST")
        assert has(r, "from staffer, written by alice") and has(r, "somebody has my nick"), r
        assert has(ms(b, "SET MEMOS OFF"), "takes no more memos") and has(ms(b, "INFO"), "takes no memos")
        time.sleep(3)
        assert has(ms(a, "SEND bob hi"), "bob doesn't accept memos")
        assert has(ms(a, "SEND @all hi"), "Only services admins") and has(ms(a, "SEND @nobody hi"), "nobody I know")
        assert has(ms(boss, "SEND @all maintenance on Sunday"), "Memo sent to 1 accounts (1 refuse")
        assert has(ms(a, "LIST"), "staffer to @all")
        assert has(ms(boss, "CANCEL @all"), "taken back from 1 unread box")
        assert has(ms(a, "LIST"), "no memos")
        assert not has(ms(a, "HELP"), "SEND @ALL") and has(ms(boss, "HELP"), "SEND @ALL")


def news(c, wait=1.0):
    """The news lines a client was told, without asking."""
    return [l.split(" :", 1)[1] for l in c.drain(wait) if "NOTICE" in l and "\x02News\x02" in l]


def test_news_on_connecting():
    with server() as s:
        boss, a = register(s, "boss", "staffer", "password1"), register(s, "alice", "alice", "password1")
        assert has(ms(a, "NEWS"), "There is no news")
        assert has(ms(a, "NEWS ADD I am staff"), "Only services admins") and has(ms(a, "NEWS DEL 1"), "Only services admins")
        assert has(ms(boss, "NEWS ADD"), "Syntax: NEWS ADD") and has(ms(boss, "NEWS ADD +2d"), "Syntax: NEWS ADD")
        assert has(ms(boss, "NEWS ADD " + "x" * 301), "too long")
        a.drain(0.1)
        r = ms(boss, "NEWS ADD first :of all")
        assert has(r, "News #1 is added: whoever connects until"), r
        for t in ("+3d second", "+3s short", "fourth"):
            assert has(ms(boss, f"NEWS ADD {t}"), "is added")
        assert not news(a), "who is here already isn't told"
        time.sleep(3)
        g = s.client("guest")
        got = news(g)
        assert [l.split("): ")[1] for l in got] == ["first :of all", "second", "fourth"], got
        ms(boss, "NEWS ADD fifth")
        assert [l.split("): ")[1] for l in news(s.client("guest2"))] == ["second", "fourth", "fifth"], "the newest three"
        r = ms(g, "NEWS")
        assert has(r, "#1 ") and has(r, "#5 ") and not has(r, "short") and not has(r, "staffer"), r
        assert has(ms(boss, "NEWS"), "second (by staffer, until ")
        assert has(ms(boss, "NEWS DEL 3"), "no news #3") and has(ms(boss, "NEWS DEL #2"), "News #2 is deleted")
        assert not has(ms(g, "HELP"), "NEWS ADD") and has(ms(boss, "HELP"), "NEWS ADD")
        # services come back: the hub repeats everybody, and nobody is told again
        g.drain(0.1)
        time.sleep(1.2)
        s.services.proc.terminate()
        s.services.proc.wait(5)
        s.services.start()
        time.sleep(1)
        assert has(ms(g, "NEWS"), "#5 "), "kept in the file"
        assert not news(g)
        assert len(news(s.client("guest3"))) == 3


def test_news_across_servers():
    net = Network(cfg=ACC)
    try:
        net.add("hub")
        net.add("leaf", parent="hub")
        net.start()
        boss = register(net["hub"], "boss", "staffer", "password1")
        old = net.client("leaf", "old")
        assert has(ms(boss, "NEWS ADD hello"), "News #1 is added")
        assert len(news(net.client("leaf", "far"))) == 1, "on another server too"
        boss.say("OPER boss bosspw", 0.8)
        old.drain(0.1)
        boss.say("SQUIT leaf.test.net :split", 0.5)
        net.wait_converged()
        assert has(ms(old, "NEWS"), "hello") and not news(old), "a netsplit that heals isn't a new connection"
        assert len(news(net.client("leaf", "far2"))) == 1
    finally:
        net.stop()


def test_default_bot_and_the_commands_in_the_channel():
    with server("[botserv]\ndefault_bot = \"CoolBot\"\n") as s:
        boss, a = register(s, "boss", "staffer", "password1"), register(s, "alice", "alice", "password1")
        channel(s, a, "#first")
        assert "CoolBot" not in " ".join(names(a, "#first")), "no such bot yet: the channel is registered all the same"
        assert has(bs(boss, "BOT ADD CoolBot cool bots/CoolBot A cool bot"), "created")
        a.say("JOIN #new", 0.3)
        cs(a, "REGISTER #new chanpass1")
        assert any("CoolBot" in n for n in names(a, "#new")), "it comes by itself"
        b = s.client("bob")
        b.say("JOIN #new", 0.3)

        def say(c, line):
            c.drain(0.05)
            return [l for l in c.say(f"PRIVMSG #new :{line}", 1.0) if "CoolBot" in l]

        assert has(say(a, "!mute bob +10m shh"), "Muted bob") or any("~t:10:~m:" in m for m in bans(a, "#new"))
        assert any(" 404 " in l for l in b.say("PRIVMSG #new :hey", 0.4))
        say(a, "!unmute bob")
        assert not bans(a, "#new")
        assert has(say(a, "!status bob"), "bob has no access") and has(say(a, "!seen alice"), "alice is here")
        assert has(say(a, "!mode +m"), "+m") and "m" in modes(a, "#new")
        assert not say(b, "!status alice") and not say(b, "!mode +i"), "people without access are ignored"
        assert has(say(a, "!help"), "!mute")


def test_across_servers():
    net = Network(cfg=ACC)
    net.add("hub"), net.add("leaf", parent="hub")
    net.start()
    try:
        a = register(net["hub"], "alice", "alice", "password1")
        channel(net["hub"], a, "#c")
        b = net.client("leaf", "bob")
        b.say("JOIN #c", 0.5)
        assert has(cs(a, "STATUS #c bob"), "They are in #c now, without a mode")
        assert has(cs(a, "MUTE #c bob +5m"), "Muted bob")
        assert any(" 404 " in l for l in b.say("PRIVMSG #c :x", 0.5)), "the leaf enforces it"
        cs(a, "UNMUTE #c bob")
        time.sleep(0.3)
        assert not bans(b, "#c") and not bans(a, "#c")
        a.say("MODE #c +b *!*@x.example", 0.3)
        cs(a, "CLEAR #c BANS")
        time.sleep(0.3)
        assert not bans(b, "#c")
        cs(a, "MODE #c +k sesame")
        time.sleep(0.3)
        assert "k" in modes(b, "#c")
        cs(a, "CLEAR #c USERS out")
        assert b.saw(r"KICK #c bob :.*out", 1)
        # opers
        boss = net.client("hub", "boss")
        boss.say("OPER boss bosspw", 0.8)
        cs(a, "MODE #c -k")
        b.say("JOIN #c", 0.4)
        r = boss.say("CLONES", 0.6)
        assert any("127.0.0.1" in l and "bob" in l for l in r), r
        boss.say("CLEARCHAN #c KILL :spam run", 0.8)
        assert has(boss.say("WHOIS bob", 0.4), " 401 "), "killed on the other server"
    finally:
        net.stop()


def test_clearchan_needs_the_right_privileges():
    with server() as s:
        boss, jr, v = s.client("boss"), s.client("jr"), s.client("vic")
        boss.say("OPER boss bosspw", 0.8)
        jr.say("OPER junior juniorpw", 0.8)
        for c in (boss, jr, v):
            c.say("JOIN #x", 0.3)
        assert any(" 481 " in l for l in jr.say("CLEARCHAN #x KICK")) and any(" 481 " in l for l in v.say("CLEARCHAN #x KICK"))
        assert any(" 481 " in l for l in v.say("CLONES"))
        assert has(boss.say("CLEARCHAN #x BURN", 0.4), "CLEARCHAN") and "vic" in names(boss, "#x")
        boss.say("CLEARCHAN #x KICK :closed for today", 0.5)
        assert v.saw(r"KICK #x vic :.*closed for today", 1)
        assert sorted(n.strip("@~") for n in names(boss, "#x")) == ["boss", "jr"], "opers stay"
