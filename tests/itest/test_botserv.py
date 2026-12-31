"""BotServ: staff make bots and say who may use them, channel owners assign them, and the bot then speaks, takes !commands,
greets and kicks in ChanServ's place."""
import time
from harness import Network, Server
from test_accounts import register
from test_groupserv import has

ACC = {"accounts": {"enabled": True, "store_file": "acc.json", "admins": ["staffer"]}}


def ask(c, who, line, timeout=3):
    """The lines `who` answers with: until it has said something and then nothing for a moment."""
    c.drain(0.05)
    c.send(f"PRIVMSG {who} :{line}")
    out, end = [], time.time() + timeout
    while time.time() < end:
        got = [l.replace("\x02", "") for l in c.drain(0.15) if l.startswith(f":{who}!")]
        if out and not got:
            break
        out += got
    return out


def bs(c, line):
    return ask(c, "BotServ", line)


def cs(c, line):
    return ask(c, "ChanServ", line)


def gs(c, line):
    return ask(c, "GroupServ", line)


def server(extra=""):
    s = Server(cfg=ACC)
    s.services_tail = "[botserv]\n" + extra
    return s


def channel(s, owner, chan):
    owner.say(f"JOIN {chan}")
    assert has(cs(owner, f"REGISTER {chan} chanpass1"), "registered")


def setup(s, chan="#c", name="CoolBot"):
    """staff, a channel owner, and a bot of theirs in the channel."""
    boss = register(s, "boss", "staffer", "password1")
    a = register(s, "alice", "alice", "password1")
    assert has(bs(boss, f"BOT ADD {name} cool bots/{name} A cool bot"), "created")
    assert has(bs(boss, f"BOT ALLOW {name} alice"), "alice may now ASSIGN")
    channel(s, a, chan)
    a.drain(0.1)
    assert has(bs(a, f"ASSIGN {chan} {name}"), f"{name} is now the bot of {chan}")
    return boss, a


def members(c, chan):
    c.drain(0.05)
    return " ".join(l.split(" :", 1)[1] for l in c.say(f"NAMES {chan}", 0.4) if " 353 " in l).split()


def test_staff_make_bots_and_say_who_may_use_them():
    with server() as s:
        boss = register(s, "boss", "staffer", "password1")
        a = register(s, "alice", "alice", "password1")
        anon = s.client("anon")
        assert has(bs(anon, "ASSIGN #c CoolBot"), "must be logged in")
        assert has(bs(a, "BOT ADD CoolBot cool bots/CoolBot A cool bot"), "Permission denied")
        mine, theirs = bs(a, "HELP"), bs(boss, "HELP")
        for cmd in ["BOTLIST", "ASSIGN", "UNASSIGN", "FANTASY", "SAY", "ACT", "INFO", "SET", "KICK", "BADWORDS"]:
            assert has(mine, f"  {cmd} "), cmd
            assert has(bs(a, f"HELP {cmd}"), "Example"), cmd
        for cmd in ["BOT ADD", "BOT ALLOW", "BOT DENY", "BOT CHANGE", "BOT DEL", "SET NOBOT"]:
            assert has(theirs, f"  {cmd} ") and not has(mine, f"  {cmd} "), cmd
            assert has(bs(boss, f"HELP {cmd}"), "Example"), cmd
        for bad, why in [("alice al a.b", "registered nick"), ("anon an a.b", "using it"), ("FooServ f a.b", "end in Serv"), ("1x x a.b", "valid nickname"),
                         ("Ok id! a.b", "ident"), ("Ok id b@d", "host")]:
            assert has(bs(boss, f"BOT ADD {bad}"), why), bad
        assert has(bs(boss, "BOT ADD CoolBot cool bots/CoolBot A cool bot"), "CoolBot!cool@bots/CoolBot created")
        assert has(bs(boss, "BOT ADD coolbot x a.b"), "already")
        w = a.say("WHOIS CoolBot", 0.4)
        assert any(" 311 " in l and "cool bots/CoolBot" in l and "A cool bot" in l for l in w), w
        assert any(" 335 " in l for l in w), "marked as a bot"


def test_who_may_assign_one():
    with server() as s:
        boss = register(s, "boss", "staffer", "password1")
        a = register(s, "alice", "alice", "password1")
        b = register(s, "bob", "bob", "password1")
        bs(boss, "BOT ADD CoolBot cool bots/CoolBot A cool bot")
        # nobody but staff until it is allowed
        channel(s, a, "#c")
        assert has(bs(a, "BOTLIST"), "no bot you can use") and has(bs(a, "ASSIGN #c CoolBot"), "no bot called")
        assert has(bs(boss, "BOTLIST"), "staff only")
        assert has(bs(boss, "BOT ALLOW CoolBot nosuch"), "not a registered nick") and has(bs(boss, "BOT ALLOW CoolBot !nosuch"), "not a registered group")
        a.drain(0.05)
        assert has(bs(boss, "BOT ALLOW CoolBot alice"), "alice may now ASSIGN CoolBot")
        assert a.saw(r"BotServ.*You may now use the bot CoolBot", 2), "alice is told"
        assert has(bs(a, "BOTLIST"), "CoolBot") and not has(bs(b, "BOTLIST"), "CoolBot")
        # only the channel's owner puts it there
        channel(s, b, "#bobs")
        assert has(bs(a, "ASSIGN #bobs CoolBot"), "You need owner (q) access")
        assert has(bs(a, "ASSIGN #none CoolBot"), "isn't a registered channel")
        assert has(bs(b, "ASSIGN #bobs CoolBot"), "no bot called"), "bob isn't allowed"
        assert has(bs(a, "ASSIGN #c CoolBot"), "now the bot of #c")
        assert "@CoolBot" in members(a, "#c") and "@ChanServ" not in members(a, "#c")
        assert has(bs(a, "ASSIGN #c CoolBot"), "already")
        assert has(bs(boss, "INFO CoolBot"), "In 1 channel: #c") and has(bs(b, "INFO CoolBot"), "you may not use it")
        assert has(bs(b, "INFO #c"), "You need voice") and has(bs(a, "INFO #c"), "FANTASY ON")
        assert has(cs(a, "INFO #c"), "Bot: CoolBot")
        # a group, everyone, and taking it back
        gs(a, "REGISTER !team")
        gs(a, "ADD !team bob")
        bs(boss, "BOT ALLOW CoolBot !team")
        assert has(bs(b, "BOTLIST"), "CoolBot"), "through the group"
        gs(a, "DROP !team")
        gs(a, "DROP !team")
        assert not has(bs(boss, "INFO CoolBot"), "!team"), "a dropped group is off the list"
        bs(boss, "BOT ALLOW CoolBot everyone")
        assert has(bs(b, "ASSIGN #bobs CoolBot"), "now the bot of #bobs")
        r = bs(boss, "BOT DENY CoolBot everyone")
        assert has(r, "everyone can't ASSIGN") and has(r, "#c #bobs"), r
        assert "@CoolBot" in members(b, "#bobs"), "it stays where it is"
        assert has(bs(boss, "SET #bobs NOBOT ON"), "NOBOT for #bobs is ON") and "@CoolBot" not in members(b, "#bobs")
        bs(boss, "BOT ALLOW CoolBot everyone")
        assert has(bs(b, "ASSIGN #bobs CoolBot"), "staff decided")
        assert has(bs(b, "SET #bobs NOBOT OFF"), "Permission denied")


def test_changing_a_bot_keeps_its_channel():
    with server() as s:
        boss, a = setup(s)
        anon = s.client("anon")
        assert has(anon.say("REGISTER CoolBot * password1", 1.0), "CoolBot is the name of a channel bot")
        assert has(bs(boss, "BOT CHANGE CoolBot HOST bots/cool"), "HOST is now bots/cool")
        assert "@CoolBot" in members(a, "#c") and "@ChanServ" not in members(a, "#c") and any("bots/cool" in l for l in a.say("WHOIS CoolBot"))
        assert has(bs(boss, "BOT CHANGE CoolBot NICK CoolerBot"), "NICK is now CoolerBot")
        m = members(a, "#c")
        assert "@CoolerBot" in m and "@CoolBot" not in m and has(bs(a, "INFO #c"), "is CoolerBot")
        assert any(" 401 " in l for l in a.say("WHOIS CoolBot", 0.4))
        assert has(bs(boss, "BOT DEL CoolerBot"), "is gone, and out of the 1 channel")
        assert members(a, "#c") == ["@alice"] and has(bs(a, "INFO #c"), "has no bot")


def test_it_takes_chanserv_s_place_and_speaks():
    with server() as s:
        boss, a = setup(s)
        b = s.client("bob", caps=["message-tags", "server-time"])
        b.say("JOIN #c")
        a.drain(0.05)
        bs(a, "SAY #c hello there")
        l = b.expect(r"PRIVMSG #c :hello there", 2)
        assert ":CoolBot!cool@bots/CoolBot " in l and ";bot" in "@;" + l.split(" ")[0].lstrip("@") + ";", l
        bs(a, "ACT #c waves")
        assert b.saw(r":CoolBot!.* PRIVMSG #c :.ACTION waves", 2)
        assert has(bs(a, "SAY #c \x01VERSION\x01"), "CTCP") and has(bs(boss, "SAY #c hi"), "You need op"), "SAY is the channel's, not staff's"
        a.send("MODE #c +m")
        bs(a, "SAY #c still here")
        assert b.saw(r"PRIVMSG #c :still here", 2), "it is opped, so +m doesn't stop it"
        # what ChanServ did now comes from the bot
        cs(a, "OP #c bob")
        assert b.saw(r":CoolBot!.* MODE #c \+o bob", 2)
        cs(a, "TOPIC #c the topic")
        assert b.saw(r":CoolBot!.* TOPIC #c :the topic", 2)
        cs(a, "SET #c ENTRYMSG Welcome in")
        c = s.client("carl")
        c.send("JOIN #c")
        assert c.saw(r":CoolBot!.* NOTICE carl :Welcome in", 2)
        assert has(cs(a, "BAN #c carl spamming"), "Banned carl")
        assert c.saw(r":CoolBot!.* KICK #c carl :spamming", 2)
        assert any(" 474 " in l for l in c.say("JOIN #c")), "and banned"
        assert has(cs(a, "BAN #c carl"), "is not on #c") and has(cs(a, "BAN #c *!*@*"), "isn't a mask") and has(cs(a, "BAN #c CoolBot"), "channel's bot")
        assert has(cs(a, "UNBAN #c carl"), "") and has(c.say("JOIN #c"), " 366 "), "every test client has the same address: the ban was alice's too"
        c.say("PART #c")
        # the bot can't be thrown out, and the channel doesn't die with its last user
        assert any(" 484 " in l for l in a.say("KICK #c CoolBot"))
        assert "is this channel's bot" in " ".join(cs(a, "JOIN #c")) and "@ChanServ" not in members(a, "#c")
        for x in (a, b):
            x.say("PART #c")
        a.say("JOIN #c", 0.5)
        assert sorted(members(a, "#c")) == ["@CoolBot", "@alice"], members(a, "#c")
        assert any(" 332 " in l and "the topic" in l for l in a.say("TOPIC #c"))
        # UNASSIGN: ChanServ comes back, because it was asked in
        assert has(bs(a, "UNASSIGN #c"), "CoolBot left")
        m = members(a, "#c")
        assert "@ChanServ" in m and "@CoolBot" not in m
        assert has(bs(a, "UNASSIGN #c"), "has no bot") and has(bs(a, "SAY #c x"), "has no bot")
        assert has(bs(a, "ASSIGN #c CoolBot"), "now the bot")
        assert "@ChanServ" not in members(a, "#c")
        assert "CoolBot, this channel's bot" in " ".join(cs(a, "PART #c")) and "@CoolBot" in members(a, "#c")
        cs(a, "DROP #c")
        assert "@CoolBot" not in members(a, "#c"), "a dropped channel has no bot"
        # a message to the bot itself
        assert has(ask(a, "CoolBot", "hello"), "type !help")


def test_fantasy_commands():
    with server() as s:
        boss, a = setup(s)
        b = register(s, "bob", "bob", "password1")
        o = register(s, "oscar", "oscar", "password1")
        cs(a, "ACCESS #c ADD =oscar o")
        for x in (b, o):
            x.say("JOIN #c")
        x = s.client("xavier")
        x.say("JOIN #c")
        a.drain(0.1)

        def typed(c, line, wait=0.7):
            c.drain(0.05)
            c.send(f"PRIVMSG #c :{line}")
            time.sleep(wait)
            return c.drain(0.1)
        r = typed(o, "!voice bob")
        assert any(":CoolBot!" in l and "MODE #c +v bob" in l for l in r) and not any("NOTICE" in l for l in r), r
        assert any("NOTICE oscar" in l and ":CoolBot!" in l and "not on #c" in l for l in typed(o, "!op nosuch")), "what nobody sees is said, by the bot"
        assert not any("CoolBot" in l for l in typed(b, "!op bob") + typed(x, "!op xavier") + typed(x, "!help")), "outsiders are ignored"
        assert any("You need admin (a)" in l for l in typed(o, "!admin bob")), "and access counts as it does in /msg"
        assert not any("CoolBot" in l for l in typed(o, "!roll 2d6") + typed(o, "!") + typed(o, "wow!"))
        assert any("!topicswap" in l for l in typed(o, "!help"))
        assert any("TOPIC #c :a new day" in l for l in typed(o, "!topic a new day"))
        assert any("Syntax: !topic" in l for l in typed(o, "!topic")), "TOPIC alone would clear it"
        assert any("TOPIC #c :a new day | and night" in l for l in typed(o, "!topicappend and night"))
        assert any("KICK #c xavier :get out" in l for l in typed(o, "!kick xavier get out"))
        x.say("JOIN #c")
        r = typed(o, "!kb xavier")
        assert any("MODE #c +b *!*@" in l for l in r) and any("KICK #c xavier" in l for l in r), r
        typed(o, "!unban xavier")
        assert any(" 366 " in l for l in x.say("JOIN #c")), "back in"
        assert any("at or above yours" in l for l in typed(o, "!kick alice"))
        # the channel password at the end of a line is only text here: neither tried nor cut off
        cs(a, "ACCESS #c ADD =bob v")
        assert any("You need op" in l or "You need halfop" in l for l in typed(b, "!kick oscar chanpass1", 1.0))
        assert "oscar" in " ".join(members(a, "#c"))
        assert any("TOPIC #c :my chanpass1" in l for l in typed(o, "!topic my chanpass1"))
        assert has(bs(a, "SET #c FANTASY OFF"), "ignores !commands")
        assert not any("CoolBot" in l for l in typed(o, "!voice xavier"))


def kicked(c, *lines, why="", back=True):
    """Does saying `lines` on #c get `c` kicked? Rejoins unless told not to."""
    c.drain(0.05)
    for l in lines:
        c.send(f"PRIVMSG #c :{l}")
    hit = c.saw(rf"KICK #c {c.nick} :{why}", 1.5)
    if hit:
        time.sleep(2.1)  # a kick covers what follows it within two seconds
        if back:
            c.say("JOIN #c")
    return hit


def kicker_setup(s):
    boss, a = setup(s)
    o = register(s, "oscar", "oscar", "password1")
    cs(a, "ACCESS #c ADD =oscar o")
    x = s.client("xavier")
    for c in (o, x):
        c.say("JOIN #c")
    return a, o, x


def test_kickers():
    with server() as s:
        a, o, x = kicker_setup(s)
        assert not kicked(x, "THIS IS VERY LOUD INDEED"), "nothing is on by default"
        assert has(bs(a, "KICK #c CAPS ON x"), "Syntax") and has(bs(a, "KICK #c CAPS ON 2 500"), "Syntax") and has(bs(a, "KICK #c BOLDS ON 1 2"), "Syntax")
        assert has(bs(a, "KICK #c bob"), "To kick a person")
        assert has(bs(o, "KICK #c CAPS ON"), "You need owner")
        assert has(bs(a, "KICK #c CAPS ON 2"), "CAPS 10 70 (ban at kick 2)")
        assert not kicked(x, "OK") and not kicked(x, "a normal line With Capitals")
        assert not kicked(o, "THIS IS VERY LOUD INDEED"), "ops are spared"
        assert not kicked(a, "THIS IS VERY LOUD INDEED"), "and the founder"
        assert kicked(x, "THIS IS VERY LOUD INDEED", why="Turn caps lock off!")
        assert has(bs(a, "SET #c BANEXPIRE +2h"), "lifted after 2h") and has(bs(a, "SET #c BANEXPIRE 1h"), "lifted after 1h") and has(bs(a, "SET #c BANEXPIRE 5s"), "from 1m to 365d")
        a.drain(0.05)
        assert kicked(x, "THIS IS VERY LOUD INDEED", back=False)
        assert a.saw(r"MODE #c \+b ~t:60:\*!\*@", 1), "the second one is a ban, which expires"
        assert has(x.say("JOIN #c"), " 474 ")


def test_kickers_formatting_floods_and_repeats():
    with server() as s:
        a, o, x = kicker_setup(s)
        bs(a, "KICK #c BOLDS ON")
        assert kicked(x, "so \x02bold\x02", why="Don't use bold") and not kicked(x, "\x1ditalic\x1d")
        bs(a, "KICK #c REPEAT ON 0 2")
        assert not kicked(x, "same", "same", "other", "same") and kicked(x, "again", "again", "again", why="Stop repeating")
        bs(a, "KICK #c FLOOD ON 0 5 10")
        assert kicked(x, "1", "2", "3", "4", "5", why="Stop flooding")
        assert has(bs(a, "INFO #c"), "FLOOD 5 10")
        # AMSGS: the same line in two channels
        channel(s, a, "#d")
        bs(a, "ASSIGN #d CoolBot")
        for ch in ("#c", "#d"):
            bs(a, f"KICK {ch} AMSGS ON")
        x.say("JOIN #d")
        x.send("PRIVMSG #c :hi all")
        x.send("PRIVMSG #d :hi all")
        assert x.saw(r"KICK #d xavier :Don't send the same line", 1.5)


def test_badwords():
    with server() as s:
        a, o, x = kicker_setup(s)
        assert has(bs(a, "SET #c DONTKICKOPS OFF"), "kicks ops too")
        assert has(bs(a, "KICK #c BADWORDS ON"), "no bad words yet")
        assert has(bs(a, "BADWORDS #c ADD Darn SINGLE"), "darn is a bad word on #c (SINGLE)") and has(bs(a, "BADWORDS #c ADD heck"), "(ANY)")
        assert not kicked(x, "darning socks")
        assert kicked(x, "oh \x02DA\x02RN it", why="Watch your language!"), "formatting doesn't hide it"
        assert kicked(x, "\x01ACTION says darn\x01"), "nor does /me"
        assert kicked(o, "whatthehecker"), "DONTKICKOPS OFF"
        assert has(bs(x, "BADWORDS #c LIST"), "logged in") and has(bs(o, "BADWORDS #c ADD x"), "You need owner")
        assert has(bs(o, "BADWORDS #c LIST"), "1. darn (SINGLE)")
        assert has(bs(a, "BADWORDS #c DEL 2"), "heck is no longer") and not kicked(x, "heck")


def test_greets():
    with server() as s:
        boss, a = setup(s)
        o = register(s, "oscar", "oscar", "password1")
        cs(a, "ACCESS #c ADD =oscar o")
        assert has(ask(o, "NickServ", "SET GREET"), "You have no greet")
        assert has(ask(o, "NickServ", "SET GREET Oscar has arrived"), "Greet set")
        a.drain(0.05)
        o.say("JOIN #c", 0.5)
        assert not a.saw(r"Oscar has arrived", 0.5), "off by default"
        bs(a, "SET #c GREET ON")
        o.say("PART #c")
        o.say("JOIN #c", 0.5)
        assert a.saw(r":CoolBot!.* PRIVMSG #c :\[oscar\] Oscar has arrived", 1)
        o.say("PART #c")
        o.say("JOIN #c", 0.5)
        assert not a.saw(r"Oscar has arrived", 0.5), "not over and over"


def test_it_survives_restarts_and_gets_its_nick_back():
    with server() as s:
        boss, a = setup(s)
        bs(a, "KICK #c CAPS ON 3")
        svc = s.services
        svc.proc.terminate()
        svc.proc.wait(8)
        time.sleep(0.5)
        assert members(a, "#c") == ["@alice"]
        squat = s.client("CoolBot")
        squat.say("JOIN #c")
        svc.start()
        assert squat.saw(r"NICK :?Guest\d+", 10), "whoever took the nick is renamed"
        time.sleep(1.0)
        m = members(a, "#c")
        assert "@CoolBot" in m and "@ChanServ" not in m, m
        assert has(bs(a, "INFO #c"), "CAPS 10 70 (ban at kick 3)")
        a.send("PRIVMSG #c :!voice " + "alice")
        assert a.saw(r":CoolBot!.* MODE #c \+v alice", 2)


def test_a_nick_held_by_an_unregistered_connection():
    with server() as s:
        boss, a = setup(s)
        svc = s.services
        svc.proc.terminate()
        svc.proc.wait(8)
        half = s.client("CoolBot", register=False)
        half.send("NICK CoolBot")
        time.sleep(0.3)
        svc.start()
        s.wait_services()
        time.sleep(0.5)
        assert "@ChanServ" in members(a, "#c"), "ChanServ stands in meanwhile"
        assert has(bs(a, "INFO #c"), "off the network right now") and has(bs(a, "SAY #c x"), "off the network")
        a.drain(0.05)
        time.sleep(13)
        assert not a.saw(r"ChanServ!\S+ (PART|JOIN) #c", 0.2), "and doesn't leave for a bot that can't come yet"
        half.close()
        end = time.time() + 20
        while time.time() < end and "@CoolBot" not in members(a, "#c"):
            time.sleep(2)
        m = members(a, "#c")
        assert "@CoolBot" in m and "@ChanServ" not in m, m


def test_disabled():
    with server() as s:
        boss, a = setup(s)
        svc = s.services
        svc.write("[botserv]\nenabled = false\n")
        svc.proc.terminate()
        svc.proc.wait(8)
        svc.start()
        s.wait_services()
        time.sleep(0.5)
        w = a.say("WHOIS BotServ", 0.4) + a.say("WHOIS CoolBot", 0.4)
        assert sum(" 401 " in l for l in w) == 2, w
        assert members(a, "#c") == ["@alice"], "ChanServ wasn't asked in, so nobody sits there"
        assert not has(cs(a, "INFO #c"), "Bot:")
        cs(a, "JOIN #c")
        assert "@ChanServ" in members(a, "#c")
        cs(a, "KICK #c nosuch")
        svc.write("")
        svc.proc.terminate()
        svc.proc.wait(8)
        svc.start()
        s.wait_services()
        time.sleep(0.5)
        m = members(a, "#c")
        assert "@CoolBot" in m and "@ChanServ" not in m, "back as it was: " + str(m)


def test_on_other_servers():
    n = Network(cfg=ACC)
    n.add("hub")
    n.add("leaf", parent="hub")
    n["hub"].services_tail = "[botserv]\n"
    with n:
        hub, leaf = n["hub"], n["leaf"]
        boss = register(hub, "boss", "staffer", "password1")
        a = register(leaf, "alice", "alice", "password1")
        time.sleep(0.5)
        bs(boss, "BOT ADD CoolBot cool bots/CoolBot A cool bot")
        bs(boss, "BOT ALLOW CoolBot everyone")
        channel(leaf, a, "#c")
        assert has(ask(a, "BotServ", "ASSIGN #c CoolBot"), "now the bot of #c")
        x = n.client("leaf", "xavier", caps=["message-tags"])
        x.say("JOIN #c")
        assert "@CoolBot" in members(x, "#c")
        a.say("BS SAY #c hello leaf")
        l = x.expect(r"PRIVMSG #c :hello leaf", 2)
        assert ":CoolBot!cool@bots/CoolBot " in l and "bot" in l.split(" ")[0], l
        a.send("PRIVMSG #c :!voice xavier")
        assert x.saw(r":CoolBot!.* MODE #c \+v xavier", 2)
        bs(a, "KICK #c CAPS ON")
        x.send("PRIVMSG #c :WHAT A LOUD LINE THIS IS")
        assert x.saw(r":CoolBot!.* KICK #c xavier :Turn caps", 2)
        assert has(x.say("NICK CoolBot"), " 433 ") or has(x.say("NICK CoolBot"), " 432 ")
        # the hub is gone for a while and someone on the leaf takes the bot's nick
        hub.proc.terminate()
        hub.proc.wait(8)
        time.sleep(0.5)
        assert x.say("NICK CoolBot", 0.5) and has(a.say("WHOIS CoolBot", 0.4), "xavier"), "nobody holds it now"
        hub.start()
        n.wait_converged(20)
        end = time.time() + 15
        while time.time() < end and "@CoolBot" not in members(a, "#c"):
            time.sleep(0.5)
        w = a.say("WHOIS CoolBot", 0.5)
        assert "@CoolBot" in members(a, "#c") and has(w, "bots/CoolBot"), "the bot is back, whoever had its nick: " + str(w)
