import os, re, stat, tempfile, time
from harness import Network, Server
from test_accounts import register
from test_accounts2 import ns, sasl_plain

OPERS = [{"name": "boss", "password": "bosspw", "hosts": ["*@*"]},
         {"name": "helper", "password": "helperpw", "hosts": ["*@*"], "privileges": ["kill"]}]


def mail_script():
    d = tempfile.mkdtemp(prefix="itest-mail-")
    out = os.path.join(d, "mail.txt")
    script = os.path.join(d, "send.sh")
    with open(script, "w") as f:
        f.write(f'#!/bin/sh\necho "$1 $2 $3 $4 $5" >> {out}\n')
    os.chmod(script, os.stat(script).st_mode | stat.S_IXUSR)
    return script, out


def last_mail(out, n=1):
    """The newest mail, once at least `n` were sent: the script runs on its own, some time after NickServ's answer."""
    end = time.time() + 10
    while time.time() < end and not (os.path.exists(out) and open(out).read().count("\n") >= n):
        time.sleep(0.1)
    return open(out).read().split("\n")[-2].split()


def test_resetpass_by_email_code():
    script, out = mail_script()
    with Server(cfg={"accounts": {"enabled": True, "store_file": "acc.json", "email_command": script}}) as s:
        c = register(s, "rp1", "rpacct", "oldpass123")
        ns(c, "SET EMAIL me@example.org")
        assert last_mail(out)[4] == "verify"
        assert any("Email verified" in l for l in ns(c, f"VERIFY {last_mail(out)[1]}"))
        o = s.client("forgetful")
        unknown = ns(o, "RESETPASS nosuchacct")
        known = ns(o, "RESETPASS rpacct")
        assert any("If that account" in l for l in unknown) and any("If that account" in l for l in known), "same reply either way"
        addr, code, account, _, purpose = last_mail(out, 2)
        assert (addr, account, purpose) == ("me@example.org", "rpacct", "reset"), (addr, account, purpose)
        assert any("wrong or has expired" in l for l in ns(o, "RESETPASS rpacct 000000000000 newpass456"))
        r = ns(o, f"RESETPASS rpacct {code} newpass456", 2.0)
        assert any("you are now identified" in l for l in r), r
        assert any("not identified" in l for l in ns(c, "INFO")), "the old session is logged out"
        assert any("wrong or has expired" in l for l in ns(o, f"RESETPASS rpacct {code} again12345")), "a code works once"
        assert sasl_plain(s, "rp2", "rpacct", "newpass456")
        assert not sasl_plain(s, "rp3", "rpacct", "oldpass123")


def test_resetpass_without_mail_is_unavailable():
    with Server(cfg={"accounts": {"enabled": True, "store_file": "acc.json"}}) as s:
        c = s.client("rpx")
        assert any("not available" in l for l in ns(c, "RESETPASS whoever"))


def test_regain_renames_squatter_and_takes_nick():
    with Server(cfg={"accounts": {"enabled": True, "store_file": "acc.json"}}) as s:
        c = register(s, "owner", "owner", "password1")
        c.say("NICK elsewhere")
        squatter = s.client("owner")
        assert any("IDENTIFY first" in l for l in ns(squatter, "REGAIN owner"))
        other = register(s, "other", "other", "password2")
        assert any("do not own" in l for l in ns(other, "REGAIN owner")), "identified, but as someone else"
        c.drain()
        r = ns(c, "REGAIN owner")
        assert any("regained owner" in l for l in r), r
        assert squatter.saw(r"NICK :Guest\d+", 1)
        assert any(" 311 elsewhere owner " in l or " 311 owner owner " in l for l in c.say("WHOIS owner"))


def test_admin_suspend_unsuspend_saset_fdrop():
    # services admins are accounts listed in [nickserv] admins (the harness maps accounts.admins there)
    with Server(cfg={"accounts": {"enabled": True, "store_file": "acc.json", "admins": ["bossacct"]}, "operators": OPERS}) as s:
        v = register(s, "victim", "victim", "password1")
        h = register(s, "help1", "helpacct", "password2")
        h.say("OPER helper helperpw")
        assert any("Permission denied" in l for l in ns(h, "SUSPEND victim")), "an IRC oper is not a services admin"
        o = register(s, "boss1", "bossacct", "password3")
        v.drain()
        assert any("suspended account victim" in l for l in ns(o, "SUSPEND victim spamming"))
        assert v.saw(r" 901 ", 1), "suspension logs the account out"
        assert any("is suspended" in l for l in ns(v, "IDENTIFY password1"))
        assert not sasl_plain(s, "v2", "victim", "password1")
        assert any("Suspended by boss1: spamming" in l for l in ns(o, "INFO victim"))
        assert any("This account is suspended" in l for l in ns(h, "INFO victim")), "non-admins see only the fact"
        assert any("unsuspended" in l for l in ns(o, "UNSUSPEND victim"))
        assert sasl_plain(s, "v3", "victim", "password1")
        assert any("SASET PASSWORD on account victim" in l for l in ns(o, "SASET PASSWORD victim newpass99", 2.0))
        assert sasl_plain(s, "v4", "victim", "newpass99")
        assert any("force-dropped" in l for l in ns(o, "FDROP victim"))
        assert any("No such account" in l for l in ns(o, "INFO victim"))


def test_whois_nickserv_and_service_aliases():
    with Server(cfg={"accounts": {"enabled": True, "store_file": "acc.json"}}) as s:
        c = s.client("al1")
        r = c.say("WHOIS NickServ")
        assert any(" 311 al1 NickServ NickServ " in l and "Account Service" in l for l in r), r
        assert any(" 313 al1 NickServ :is a Network Service" in l for l in r) and any(" 318 " in l for l in r), r
        c.drain()
        c.send("NS INFO")
        assert c.saw(r"NickServ.*not identified", 1)
        c.send("NICKSERV HELP")
        assert c.saw(r"NickServ.*REGAIN", 1)
    with Server() as s:
        c = s.client("al2")
        assert any(" 401 " in l for l in c.say("WHOIS NickServ")), "no NickServ without the services daemon"

def test_service_shortcuts_are_not_echoed():
    """/NS is not a PRIVMSG of the client's: an echo of one opens a private chat (The Lounge), password and all."""
    n = Network(cfg={"accounts": {"enabled": True, "store_file": "acc.json"}, "security": {"reserved_nicks": []}})
    n.add("hub")
    n.add("leaf", parent="hub")
    with n:
        users = [n["hub"].client("ec1", caps=["echo-message", "batch", "labeled-response"]),
                 n["leaf"].client("ec2", caps=["echo-message", "batch", "labeled-response"])]
        for c in users:
            c.drain(0.5)  # the welcome
            for cmd, bot in (("NS HELP", "NickServ"), ("CHANSERV HELP", "ChanServ"), ("MS HELP", "MemoServ")):
                got = c.say(cmd, 0.8)
                assert got and all(l.startswith(f":{bot}!") and " NOTICE " in l for l in got), (cmd, got)
            c.send("@label=ns NS HELP")
            assert c.saw(r"^@label=ns :.* ACK", 1), "a label is answered all the same"
            c.drain(0.6)
            got = c.say("PRIVMSG NickServ :HELP", 0.8)  # this one is a PRIVMSG, and the client asked to have it back
            assert any(" PRIVMSG NickServ :HELP" in l for l in got) and any(" NOTICE " in l for l in got), got

        n["hub"].services.stop()
        time.sleep(1)
        fake = n["hub"].client("NickServ")
        for c in users:
            got = c.say("NS IDENTIFY hunter22", 0.6)
            assert any(f" 440 {c.nick} NickServ :Services are currently down" in l for l in got), got
        assert not any("hunter22" in l for l in fake.drain(0.4)), "a password for NickServ went to a user with its nick"


def test_last_login_note_on_identify_and_sasl():
    import base64
    with Server(cfg={"accounts": {"enabled": True, "store_file": "acc.json"}}) as s:
        register(s, "ll0", "llacct", "password1")
        first = ns(s.client("ll1", user="first"), "IDENTIFY llacct password1")
        assert any("identified" in l for l in first) and not any("Last login" in l for l in first), first
        second = ns(s.client("ll2", user="second"), "IDENTIFY llacct password1")
        assert any(re.search(r"Last login from: ~?first@\S+ on \w{3} \d\d \d\d:\d\d:\d\d \d{4} \+0000\.", l) for l in second), second
        assert any("Last login from: " in l and "second@" in l for l in ns(s.client("ll2b"), "INFO llacct")) is False, "hidden from others"
        c = s.client("ll3", register=False, user="third", extra=["CAP REQ :sasl"])
        c.send("AUTHENTICATE PLAIN")
        c.expect(r"AUTHENTICATE \+")
        c.send("AUTHENTICATE " + base64.b64encode(b"\0llacct\0password1").decode())
        c.expect(r" 903 ")
        c.send("CAP END"); c.send("NICK ll3"); c.send("USER third 0 * :x")
        c.expect(r" 001 ")
        c.expect(r"Last login from: ~?second@", 3)
        assert any(re.search(r"Last login from: ~?third@", l) for l in ns(c, "INFO")), "INFO shows the current login to the owner"


def test_status_acc_listlogins_listchans():
    with Server(cfg={"accounts": {"enabled": True, "store_file": "acc.json"}}) as s:
        c = register(s, "stu", "stu", "password1")
        other = s.client("nobody")
        assert any("STATUS stu 3 stu" in l for l in ns(other, "STATUS stu"))
        assert any("stu ACC 3" in l for l in ns(other, "ACC stu"))
        assert any("nobody ACC 0" in l for l in ns(other, "ACC nobody")), "unregistered nick"
        c.say("NICK stu2", 0.3)
        sq = s.client("stu")
        assert any("STATUS stu 1 *" in l for l in ns(other, "STATUS stu")), "online, not logged in to its owner"
        assert any("IDENTIFY first" in l for l in ns(sq, "LISTLOGINS"))
        c3 = s.client("stu3")
        assert any("identified" in l.lower() for l in ns(c3, "IDENTIFY stu password1")), "second login"
        r = ns(c, "LISTLOGINS")
        assert any("2 connections logged in as stu" in l for l in r) and any("this connection" in l for l in r), r
        c.say("JOIN #lc1", 0.3)
        c.say("PRIVMSG ChanServ :REGISTER #lc1 pw12345", 1.5)
        o = register(s, "own2", "own2", "password2")
        o.say("JOIN #lc2", 0.3)
        o.say("PRIVMSG ChanServ :REGISTER #lc2 pw12345", 1.5)
        o.say("PRIVMSG ChanServ :ACCESS #lc2 ADD =stu o pw12345", 1.0)
        r = " ".join(ns(c, "LISTCHANS"))
        assert "#lc1" in r and "founder" in r and "#lc2" in r and "2 channels" in r, r
        assert any("not founder of" in l for l in ns(register(s, "nochan", "nochan", "password3"), "LISTCHANS"))
