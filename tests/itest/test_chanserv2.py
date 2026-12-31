import time
from harness import Server, ChanServ
from test_accounts2 import ns as _ns


def ns(c, line, *a, **k):
    return [l.replace("\x02", "") for l in _ns(c, line, *a, **k)]


PW = "svcsecret"


def net():
    s = Server(cfg={"links": {"enabled": True, "mode": "hub", "bind": "127.0.0.1", "port": 0},
                    "accounts": {"enabled": True, "store_file": "acc.json"}})
    s.cfg["links"]["port"] = s.link_port
    s.cfg["links.peers"] = [{"name": "services.test.net", "password": PW}]
    return s


def cs(c, line, wait=1.0):
    c.drain(0.05)
    c.send(f"PRIVMSG ChanServ :{line}")
    time.sleep(wait)
    for _ in range(25):  # up to 5 s more for an answer, as ns() does: a password check is slow on a busy CI machine
        got = [l.replace("\x02", "") for l in c.drain(0.2) if "ChanServ" in l or "NOTICE" in l]  # help text without its bold
        if got:
            break
    return got


def account_client(s, nick, account):
    c = s.client(nick)
    c.until(f"REGISTER {account} password1", " 900 ")
    return c


def setup(s, cserv, nick="fnd", account="founder1", chan="#cs"):
    c = account_client(s, nick, account)
    c.say(f"JOIN {chan}")
    cs(c, f"REGISTER {chan} chanpass1", 1.4)
    cs(c, f"JOIN {chan} chanpass1")
    return c


def test_extended_mlock_enforced():
    s = net()
    with s, ChanServ(s, s.link_port, password=PW):
        f = setup(s, None)
        r = cs(f, "SET #cs MLOCK +ntk-s lockedkey chanpass1")
        assert any("is now" in l for l in r), r
        modes = " ".join(f.say("MODE #cs"))
        assert "+nt" in modes and "k lockedkey" in modes or ("lockedkey" in modes), modes
        f.send("MODE #cs -k lockedkey")
        time.sleep(0.8)
        assert "lockedkey" in " ".join(f.say("MODE #cs")), "a removed key is put back"
        f.send("MODE #cs +s")
        time.sleep(0.8)
        assert "s" not in " ".join(f.say("MODE #cs")).split(" 324 fnd #cs ")[-1].split(" ")[0], "a forbidden +s is taken off"
        r = cs(f, "SET #cs MLOCK +x chanpass1")
        assert any("Mode letters must be from" in l for l in r), r
        r = cs(f, "SET #cs MLOCK +k chanpass1")
        assert any("needs a parameter" in l for l in r), r


def test_founder_account_star_password_and_autoop():
    s = net()
    with s, ChanServ(s, s.link_port, password=PW):
        f = setup(s, None, "fnd", "founder1")
        assert any("Founder account: founder1" in l for l in cs(f, "INFO #cs")), "registering while logged in sets the founder account"
        other = s.client("stranger")
        r = cs(other, "SET #cs DESC hello *")
        assert any("incorrect" in l or "Password" in l for l in r), r  # not the founder: * is refused
        # a second session of the founder account: * works, and joining gets the founder rank automatically
        f2 = s.client("fnd2", register=False, caps=["sasl"])
        import base64
        f2.send("AUTHENTICATE PLAIN")
        f2.expect(r"AUTHENTICATE \+")
        f2.send("AUTHENTICATE " + base64.b64encode(b"\0founder1\0password1").decode())
        f2.expect(r" 903 ")
        f2.send("NICK fnd2")
        f2.send("USER fnd2 0 * :x")
        f2.expect(r" 001 ")
        f2.say("JOIN #cs", 1.2)
        names = " ".join(f2.say("NAMES #cs"))
        assert "@fnd2" in names, names
        r = cs(f2, "SET #cs DESC by account *")
        assert any("is now" in l for l in r), r


def test_restricted_and_secureops():
    s = net()
    with s, ChanServ(s, s.link_port, password=PW):
        f = setup(s, None)
        cs(f, "ACCESS #cs ADD *!*@nowhere.invalid o chanpass1")
        assert any("RESTRICTED for #cs is now ON" in l for l in cs(f, "SET #cs RESTRICTED ON chanpass1"))
        stranger = s.client("stranger")
        r = stranger.say("JOIN #cs", 1.2)
        assert stranger.saw(r"KICK #cs stranger", 1.0) or any("KICK" in l for l in r), "restricted: a stranger is kicked"
        cs(f, "SET #cs RESTRICTED OFF chanpass1")
        cs(f, "SET #cs SECUREOPS ON chanpass1")
        friend = s.client("friend")
        friend.say("JOIN #cs", 1.0)
        f.say("MODE #cs +o friend")
        time.sleep(1.0)
        assert "@friend" not in " ".join(f.say("NAMES #cs")), "secureops takes ops away from someone ChanServ never granted them to"


def test_private_hidden_from_list():
    s = net()
    with s, ChanServ(s, s.link_port, password=PW):
        f = setup(s, None, chan="#visible")
        g = account_client(s, "gg", "founder2")
        g.say("JOIN #hidden")
        cs(g, "REGISTER #hidden chanpass2", 1.4)
        cs(g, "SET #hidden PRIVATE ON chanpass2")
        r = cs(f, "LIST")
        txt = " ".join(r)
        assert "#visible" in txt and "#hidden" not in txt, txt
        assert "#hidden" in " ".join(cs(g, "LIST")), "its founder still sees it"


def test_account_levels_need_no_password():
    s = net()
    with s, ChanServ(s, s.link_port, password=PW):
        f = setup(s, None, "fnd", "founder1")  # founder account: no password at all
        assert any("is now ON" in l for l in cs(f, "SET #cs PRIVATE ON")), "founder account SET without a password"
        cs(f, "TOPIC #cs hello world")
        assert any("hello world" in l and " 332 " in l for l in f.say("TOPIC #cs"))
        cs(f, "TOPIC #cs leaked? chanpass1")  # the password typed out of habit is cut off, not published
        t = " ".join(l for l in f.say("TOPIC #cs") if " 332 " in l)
        assert t.endswith(":leaked?") and "chanpass1" not in t, t
        h = account_client(s, "hop", "hopacct")
        v = account_client(s, "vce", "vceacct")
        for n in ("hop", "vce"):
            s_ = {"hop": h, "vce": v}[n]
            s_.say("JOIN #cs", 0.3)
        assert any("now has h access" in l for l in cs(f, "ACCESS #cs ADD =hopacct h"))
        assert any("now has v access" in l for l in cs(f, "ACCESS #cs ADD =vceacct v"))
        # halfop: topic and kick yes, op no, voice others yes, ACCESS no
        cs(h, "TOPIC #cs by the halfop")
        assert any("by the halfop" in l for l in f.say("TOPIC #cs"))
        assert any("need op (o) access" in l for l in cs(h, "OP #cs"))
        assert any("+v vce" in l for l in cs(h, "VOICE #cs vce"))
        assert any("need admin (a) access" in l for l in cs(h, "ACCESS #cs ADD =x v"))
        # voice: itself only
        assert any("need halfop (h) access" in l for l in cs(v, "VOICE #cs hop"))
        assert any("need halfop (h) access" in l for l in cs(v, "TOPIC #cs nope"))
        # the channel password still works for anyone (after the 3s cooldown the refused "nope" above started)
        time.sleep(3)
        assert any("+o vce" in l for l in cs(v, "OP #cs chanpass1", 1.5))
        # no account: the last word is a password guess, as before; with no words at all, a hint
        anon = s.client("anon")
        assert any("Password incorrect" in l for l in cs(anon, "TOPIC #cs x"))
        assert any("log in to NickServ" in l for l in cs(anon, "JOIN #cs"))
        # admin can manage levels below its own only
        a = account_client(s, "adm", "admacct")
        account_client(s, "zee", "zz").send("QUIT")
        cs(f, "ACCESS #cs ADD =admacct a")
        assert any("below your own" in l for l in cs(a, "ACCESS #cs ADD =zz a"))
        assert any("now has o access" in l for l in cs(a, "ACCESS #cs ADD =zz o"))
        assert any("at or above your own" in l for l in cs(a, "ACCESS #cs ADD =admacct v")), "can't demote itself/peers"
        assert any("need owner (q) access" in l for l in cs(a, "SET #cs DESC hi"))
        assert any("need founder access" in l for l in cs(a, "DROP #cs"))
        # protection: nobody below the founder can kick or take ranks from someone at or above their own level
        assert any("at or above yours" in l for l in cs(a, "DEOP #cs fnd")), "admin can't deop the founder"
        assert any("at or above yours" in l for l in cs(a, "KICK #cs fnd bye")), "admin can't kick the founder"
        assert any("at or above yours" in l for l in cs(h, "KICK #cs adm bye")), "halfop can't kick an admin"
        assert any("Kicked hop" in l for l in cs(a, "KICK #cs hop bye")), "admin can kick a halfop"
        assert "fnd" in " ".join(f.say("NAMES #cs"))
        # someone on the access list can't brute-force the password through the last word: a miss starts a cooldown
        time.sleep(3)
        cs(f, "ACCESS #cs ADD =vceacct h")
        cs(v, "TOPIC #cs first wrongpw")
        cs(v, "TOPIC #cs second chanpass1")  # the right password straight after the miss isn't tried: it stays text
        t = " ".join(l for l in f.say("TOPIC #cs") if " 332 " in l)
        assert t.endswith(":second chanpass1"), t


def test_help_per_command():
    s = net()
    with s, ChanServ(s, s.link_port, password=PW):
        c = s.client("helper")
        c.drain(0.05)
        c.send("PRIVMSG ChanServ :HELP ACCESS")
        time.sleep(1.0)
        bold = c.drain(0.2)  # raw: the labels and command names are bold (\x02); cs()/ns() strip it
        assert any("\x02Syntax:\x02" in l for l in bold) and any("\x02Example" in l for l in bold), bold
        r = cs(c, "HELP")
        assert any("HELP <command>" in l for l in r) and any("ACCESS" in l for l in r), r
        assert not any("Syntax:" in l for l in r), "HELP alone is the short list"
        r = cs(c, "HELP access")
        assert any("Syntax: ACCESS #channel ADD" in l for l in r) and any("/msg ChanServ ACCESS #mychan ADD =alice o" in l for l in r), r
        assert not any("AKICK" in l for l in r), r
        r = cs(c, "HELP SET")
        assert all(any(f"SET #channel {k}" in l for l in r) for k in ("MLOCK", "FOUNDER", "DESC|URL|ENTRYMSG")), r
        r = cs(c, "HELP set mlock")
        assert any("Syntax: SET #channel MLOCK" in l for l in r) and not any("FOUNDER" in l for l in r), r
        assert any("Syntax: OP|DEOP" in l for l in cs(c, "HELP DEVOICE")), "an alias finds its group"
        assert any("No help for NOPE" in l for l in cs(c, "HELP NOPE"))
        r = ns(c, "HELP")
        assert any("REGAIN" in l for l in r) and not any("SUSPEND" in l for l in r), "admin commands hidden"
        r = ns(c, "HELP set ajoin")
        assert any("Syntax: SET AJOIN" in l for l in r) and any("Example" in l for l in r), r
        assert any("Syntax: IDENTIFY" in l for l in ns(c, "HELP ID"))


def test_host_change_keeps_channel_identify():
    # the QUIT + JOIN that shows a host change to clients without chghost also went to ChanServ's bot (GUARD), which took
    # it for the user leaving: a /msg ChanServ IDENTIFY was forgotten at every vhost, SETHOST or CHGIDENT
    s = net()
    s.cfg["operators"] = [{"name": "god", "password": "secretop", "hosts": ["*@*"]}]
    with s, ChanServ(s, s.link_port, password=PW):
        setup(s, None)
        g = s.client("gst")
        g.say("JOIN #cs", 0.6)
        r = cs(g, "IDENTIFY #cs chanpass1", 1.4)
        assert any("Password correct" in l for l in r), r
        assert not any("assword" in l for l in cs(g, "SET #cs DESC before", 1.0)), "founder-equivalent without the password"
        boss = s.client("boss")
        assert any(" 381 " in l for l in boss.say("OPER god secretop", 1.5))
        assert any("ident is now" in l for l in boss.say("CHGIDENT gst fresh", 0.6))
        r = cs(g, "SET #cs DESC after", 1.0)
        assert not any("assword" in l for l in r), r


def test_answers_say_what_really_happened():
    """OP/KICK/INVITE of someone who isn't there said it was done, ChanServ could be deopped, and a setting took an
    account nobody had registered (whoever took the name later got the channel)."""
    s = net()
    s.cfg["security"] = {**s.cfg.get("security", {}), "host_masking": True}
    with s, ChanServ(s, s.link_port, password=PW) as c:
        f = setup(s, c)
        bob = account_client(s, "bob", "bobacct")
        assert any("nosuch is not on #cs" in l for l in cs(f, "OP #cs nosuch"))
        assert any("bob is not on #cs" in l for l in cs(f, "KICK #cs bob"))
        assert any("nosuch is not online" in l for l in cs(f, "INVITE #cs nosuch"))
        for cmd in ("DEOP #cs ChanServ", "KICK #cs ChanServ"):
            assert any("That's me" in l for l in cs(f, cmd)), cmd
        assert "@ChanServ" in " ".join(f.say("NAMES #cs"))
        bob.say("JOIN #cs")
        assert any("+v bob" in l for l in cs(f, "VOICE #cs bob"))
        assert any(" MODE #cs +v bob" in l for l in bob.drain(0.3))
        for cmd in ("SET #cs FOUNDER ghosty", "ACCESS #cs ADD =ghosty o", "AKICK #cs ADD =ghosty", "SUCCESSOR #cs SET =ghosty"):
            assert any("no account called ghosty" in l for l in cs(f, cmd)), cmd
        for cmd in ("ACCESS #cs ADD bob o", "AKICK #cs ADD bob"):
            assert any("needs a host" in l and "=name" in l for l in cs(f, cmd)), cmd
        # without a name (or with only the password after it) it cleared the founder account; only "-" does
        for cmd in ("SET #cs FOUNDER", "SET #cs FOUNDER chanpass1"):
            assert any("Syntax: SET" in l for l in cs(f, cmd, 1.2)), cmd
        # the founder's account needs no password, so a wrong one isn't "correct"
        assert any("isn't the channel's password, but you are the founder" in l for l in cs(f, "IDENTIFY #cs nonsense", 1.2))
        assert any("You are the founder already" in l for l in cs(f, "IDENTIFY #cs", 1.2)) and any("Password correct" in l for l in cs(f, "IDENTIFY #cs chanpass1", 1.2))
        # a founder by account needs no old password: "two words" is not old + new
        assert any("Not changed" in l for l in cs(f, "SETPASS #cs two words"))
        time.sleep(3)
        assert any("Password changed" in l for l in cs(f, "SETPASS #cs chanpass1 chanpass2", 1.2))
        # RESTRICTED bans the host everyone sees, never the real one behind the cloak
        cs(f, "SET #cs RESTRICTED ON", 1.2)
        ban = " ".join(l for l in f.say("MODE #cs b") if " 367 " in l)
        shown = next(l for l in f.say("WHOIS bob") if " 311 " in l).split()[5]
        assert f"*!*@{shown}" in ban and "127.0.0.1" not in ban and "localhost" not in ban, (shown, ban)


def test_access_lists_are_for_those_on_them():
    """ACCESS LIST, AKICK LIST and the successor in INFO need level v (as Anope and Atheme), the password, or a services admin."""
    s = net()
    s.cfg["accounts"]["admins"] = ["rootacct"]
    with s, ChanServ(s, s.link_port, password=PW) as c:
        f = setup(s, c)
        v, out, suc, root = (account_client(s, n, n + "acct") for n in ("vic", "out", "suc", "root"))
        cs(f, "ACCESS #cs ADD =vicacct v")
        cs(f, "AKICK #cs ADD *!*@203.0.113.*")
        cs(f, "SUCCESSOR #cs SET =sucacct")
        for who in (f, v, root):
            assert any("=vicacct -- v" in l for l in cs(who, "ACCESS #cs LIST"))
            assert any("203.0.113" in l for l in cs(who, "AKICK #cs LIST"))
            assert any("Successor: =sucacct" in l for l in cs(who, "INFO #cs"))
        assert any("Successor: =sucacct" in l for l in cs(suc, "INFO #cs"))
        for who, cmd in ((out, "ACCESS #cs LIST"), (out, "AKICK #cs LIST"), (suc, "ACCESS #cs LIST")):
            r = cs(who, cmd)
            assert any("need voice (v) access" in l for l in r) and not any("vicacct" in l or "203.0.113" in l for l in r), r
        r = cs(out, "INFO #cs")
        assert any("Founder account: founder1" in l for l in r) and not any("Successor" in l for l in r), r
        assert any("=vicacct -- v" in l for l in cs(out, "ACCESS #cs LIST chanpass1", 1.3))


def test_noauto_access_joins_without_the_mode():
    """ACCESS ADD =account|!group <level> NOAUTO: the level is theirs to use, but nothing is given on join or in a sweep."""
    s = net()
    with s:  # [accounts] on: the server brings its own services, NickServ and ChanServ
        f = setup(s, None)
        alice = account_client(s, "alice", "alice")
        rank = lambda: next((n for l in f.say("NAMES #cs", 0.6) if " 353 " in l for n in l.replace(":", " ").split() if n.lstrip("~&@%+") == "alice"), None)
        r = cs(f, "ACCESS #cs ADD *!*@host.example o NOAUTO")
        assert any("NOAUTO is for an =account or a !group" in l for l in r), r
        x = s.client("anon")  # the password still works after the option
        r = cs(s.client("guess"), "ACCESS #cs ADD =alice o noauto wrongpass")
        assert not any("now has" in l for l in r), r
        r = cs(x, "ACCESS #cs ADD =alice o noauto chanpass1")
        assert any("=alice now has o access on #cs, without the mode on join" in l for l in r), r
        assert any("=alice -- o noauto" in l for l in cs(f, "ACCESS #cs LIST"))
        cs(f, "SET #cs RESTRICTED ON")
        alice.say("JOIN #cs", 1.2)
        assert rank() == "alice", f"on the access list, so let in, but without the mode: {rank()}"
        cs(f, "ACCESS #cs ADD *!*@host.example v")  # any change to the list goes over everyone who is inside
        assert rank() == "alice", rank()
        assert any("#cs" in l and "o noauto" in l for l in ns(alice, "LISTCHANS"))
        cs(alice, "OP #cs")
        assert rank() == "@alice", rank()
        cs(f, "ACCESS #cs ADD *!*@host.example h")  # SECUREOPS is on for a new channel: her own @ is backed by the entry
        assert rank() == "@alice", rank()
        cs(alice, "DEOP #cs")
        s.services.proc.terminate(); s.services.proc.wait(5)
        s.services.start()
        s.wait_services()
        time.sleep(1.0)
        assert rank() == "alice", "services coming back give nothing either"
        cs(alice, "OP #cs")
        cs(f, "ACCESS #cs DEL =alice", 1.2)
        assert rank() in (None, "alice"), "the @ she took goes with her access"
        cs(f, "SET #cs RESTRICTED OFF")
        f.say("MODE #cs -b *!*@127.0.0.1", 0.5)
        # a second entry that matches stands on its own; and the option goes when the entry is added again without it
        cs(f, "ACCESS #cs ADD =alice o NOAUTO")
        cs(f, "ACCESS #cs ADD *!*@127.0.0.1 v")
        f.say("MODE #cs -b " + " ".join(l.split()[4] for l in f.say("MODE #cs +b") if " 367 " in l), 0.5)
        alice.say("PART #cs", 0.4)
        alice.say("JOIN #cs", 1.2)
        assert rank() == "+alice", rank()
        cs(f, "ACCESS #cs ADD =alice o")
        assert rank() in ("@alice", "@+alice"), rank()


def test_noauto_for_a_group():
    s = net()
    with s:
        f = setup(s, None)
        alice = account_client(s, "alice", "alice")
        f.say("PRIVMSG GroupServ :REGISTER !crew", 1.0)
        f.say("PRIVMSG GroupServ :ADD !crew alice", 1.0)
        r = cs(f, "ACCESS #cs ADD !crew h NOAUTO")
        assert any("!crew now has h access on #cs, without the mode" in l for l in r), r
        alice.say("JOIN #cs", 1.2)
        assert "%alice" not in " ".join(f.say("NAMES #cs"))
        cs(alice, "HALFOP #cs")
        assert "%alice" in " ".join(f.say("NAMES #cs"))


def test_nickserv_set_autoop_off():
    """The user's own switch: no mode by itself in any channel, the founder's included; the access stays."""
    s = net()
    with s:
        f = setup(s, None)
        alice = account_client(s, "alice", "alice")
        cs(f, "ACCESS #cs ADD =alice o")
        anon = s.client("anon")
        assert any("must IDENTIFY" in l for l in ns(anon, "SET AUTOOP OFF"))
        assert any("Auto-op is on" in l for l in ns(alice, "SET AUTOOP"))
        assert any("Syntax: SET AUTOOP" in l for l in ns(alice, "SET AUTOOP maybe"))
        for c in (alice, f):
            assert any("Auto-op is now off" in l for l in ns(c, "SET AUTOOP OFF"))
        assert any("Auto-op is off" in l for l in ns(alice, "SET AUTOOP"))
        f.say("PART #cs", 0.4)
        alice.say("JOIN #cs", 1.2)
        f.say("JOIN #cs", 1.2)
        names = " ".join(f.say("NAMES #cs"))
        assert "@alice" not in names and "@fnd" not in names, names
        cs(f, "ACCESS #cs ADD *!*@host.example v")  # still the founder; and the sweep gives neither of them anything
        names = " ".join(f.say("NAMES #cs"))
        assert "@alice" not in names and "@fnd" not in names, names
        cs(alice, "OP #cs")
        cs(f, "OP #cs")
        names = " ".join(f.say("NAMES #cs"))
        assert "@alice" in names and "@fnd" in names, names
        assert any("Auto-op is now on" in l for l in ns(alice, "SET AUTOOP ON"))
        alice.say("PART #cs", 0.4)
        alice.say("JOIN #cs", 1.2)
        assert "@alice" in " ".join(f.say("NAMES #cs"))
