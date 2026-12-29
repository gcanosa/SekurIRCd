"""ChanServ against Anope and Atheme (2026-12-29): the successor, expiry by use, AKICK reasons, who asked for what, the limit on
channels, and the network staff's SUSPEND / UNSUSPEND / FDROP / FTRANSFER / NOEXPIRE."""
import json
import os
import time

from harness import Network, Services
from test_chanserv2 import PW, account_client, cs, net, ns, setup


def has(lines, text):
    return any(text in l for l in lines)


def names(c, chan):
    return " ".join(l for l in c.say(f"NAMES {chan}", 0.5) if " 353 " in l).split(":")[-1].split()


def svc(s, extra="", admins='admins = ["rootacct"]'):
    return Services(s, s.link_port, password=PW, extra=extra, nickserv=admins)


def bare():
    """The hub without services of its own: a test starts them, with the settings it needs."""
    s = net()
    s.auto_services = False
    return s


def test_successor_inherits_only_when_the_founders_account_is_gone():
    s = bare()
    with s, svc(s) as c:
        f = setup(s, c)
        suc = account_client(s, "suc", "sucacct")
        assert has(cs(f, "SUCCESSOR #cs SET *!*@host.example"), "one NickServ account")
        assert has(cs(f, "SUCCESSOR #cs SET founder1"), "is the founder already")
        assert has(cs(f, "SUCCESSOR #cs SET sucacct"), "sucacct becomes the founder of #cs if the account founder1")
        suc.say("JOIN #cs", 0.6)
        f.send("QUIT")  # offline is not gone
        time.sleep(0.5)
        assert has(cs(suc, "SUCCESSOR #cs CLAIM stolenpw1"), "nothing to claim")
        assert has(cs(suc, "SET #cs FOUNDER sucacct"), "You need founder access")
        assert has(cs(suc, "INFO #cs"), "Founder account: founder1") and "@suc" not in names(suc, "#cs")
        f = s.client("fnd")
        ns(f, "IDENTIFY founder1 password1", 1.0)
        assert has(ns(f, "DROP password1", 1.2), "has been dropped")
        r = cs(suc, "INFO #cs")
        assert has(r, "Founder account: sucacct") and not has(r, "Successor"), r
        assert "@suc" in names(suc, "#cs"), "the new founder gets the mode without rejoining"
        assert has(cs(f, "SET #cs DESC mine chanpass1", 1.3), "Password incorrect"), "the old password went with the old founder"
        assert has(suc.say("PRIVMSG MemoServ :READ LAST", 0.8), "You are now the founder of #cs")


def test_expiry_goes_by_use_and_spares_the_noexpire_and_the_suspended():
    s = bare()
    c = svc(s)
    with s:
        try:
            c.start()
            f = setup(s, c, chan="#busy")  # its founder stays in it without a word to ChanServ
            root = account_client(s, "root", "rootacct")
            for ch in ("#idle", "#kept", "#shut", "#back"):
                root.say(f"JOIN {ch}", 0.3)
                assert has(cs(root, f"REGISTER {ch} chanpass1", 0.8), "is now registered")
                root.say(f"PART {ch}", 0.2)
            assert has(cs(root, "NOEXPIRE #kept ON", 0.5), "never expires now")
            assert has(cs(root, "SUSPEND #shut for good", 0.5), "is closed")
            c.proc.terminate()
            c.proc.wait(5)
            path = os.path.join(c.dir, "cs.json")
            store = json.load(open(path))
            for rec in store.values():
                rec["last_used"] = time.time() - 40 * 86400
            json.dump(store, open(path, "w"))
            c.body = c.body.replace("[chanserv]\n", "[chanserv]\nexpire_days = 30\n")
            c.write()
            c.start()
            time.sleep(1.0)
            root.say("JOIN #back", 0.5)  # someone on the list joins: used again
            time.sleep(34)
            left = {k for k in ("#busy", "#idle", "#kept", "#shut", "#back") if not has(cs(root, f"INFO {k}", 0.4), "isn't registered")}
            assert left == {"#busy", "#kept", "#shut", "#back"}, (left, c.output()[-1500:])
            assert "#idle expired after 30 days without use" in c.output()
            assert has(cs(f, "INFO #busy"), "Expires after 30 days without anyone") and has(cs(root, "INFO #kept"), "Never expires")
        finally:
            c.stop()


def test_akick_keeps_its_reason_and_who_added_it():
    s = bare()
    with s, svc(s) as c:
        f = setup(s, c)
        assert has(cs(f, "AKICK #cs ADD bad!*@127.0.0.1 spamming all day chanpass1"), "AKICK list: spamming all day")
        cs(f, "AKICK #cs ADD *!*@203.0.113.*")
        r = cs(f, "AKICK #cs LIST")
        day = time.strftime("%Y-%m-%d", time.gmtime())
        assert has(r, f"bad!*@127.0.0.1 -- spamming all day (by founder1, {day})") and has(r, "*!*@203.0.113.* (by founder1,"), r
        assert not has(r, "chanpass1"), r
        bad = s.client("bad")
        bad.send("JOIN #cs")
        assert "(AKICK): spamming all day" in bad.expect(r" KICK #cs bad ", 3)
        assert has(cs(f, "AKICK #cs ADD bad!*@127.0.0.1"), "already on the AKICK list")
        assert has(cs(f, "AKICK #cs ADD bad!*@127.0.0.1 and flooding"), "is changed: -- and flooding")
        assert has(cs(f, "AKICK #cs LIST"), "-- and flooding (by")
        assert has(cs(f, "AKICK #cs DEL bad!*@127.0.0.1"), "removed")
        # beside the list, which stays as older versions read it (a rollback still enforces it)
        time.sleep(1.2)
        rec = json.load(open(os.path.join(c.dir, "cs.json")))["#cs"]
        assert rec["akick"] == ["*!*@203.0.113.*"] and list(rec["akick_info"]) == rec["akick"], rec


def test_kicks_are_signed_and_the_log_says_who_did_what():
    s = bare()
    with s, svc(s) as c:
        f = setup(s, c)
        bob = account_client(s, "bob", "bobacct")
        x = s.client("victim")
        for u in (bob, x):
            u.say("JOIN #cs", 0.5)
        cs(f, "ACCESS #cs ADD =bobacct o")
        assert has(cs(f, "ACCESS #cs LIST"), "=bobacct -- o (by founder1, ")
        cs(bob, "KICK #cs victim enough now")
        assert has(x.drain(0.3), "KICK #cs victim :enough now (bob)")
        x.say("JOIN #cs", 0.5)
        cs(bob, "BAN #cs victim")
        assert has(x.drain(0.3), "KICK #cs victim :Banned (bob)")
        cs(bob, "VOICE #cs bob")
        cs(f, "SET #cs MLOCK +k hushhush")
        cs(f, "SET #cs DESC a channel chanpass1", 1.2)  # right after a command without the password: still cut off
        assert has(cs(f, "INFO #cs"), "Description: a channel") and not has(cs(f, "INFO #cs"), "chanpass1")
        cs(f, "SETPASS #cs newsecret1", 1.2)
        cs(f, "ACCESS #cs DEL =bobacct")
        log = c.output()
        for want in ("#cs: fnd (account founder1) ACCESS ADD =bobacct o", "#cs: bob (account bobacct) Kicked victim from #cs: enough now (bob)",
                     "#cs: bob (account bobacct) Banned victim", "#cs: bob (account bobacct) #cs: +v bob", "SET mlock +k", "SET desc a channel",
                     "SETPASS: changed", "ACCESS DEL =bobacct"):
            assert want in log, (want, log[-2500:])
        assert not any(secret in log for secret in ("hushhush", "chanpass1", "newsecret1")), "no key and no password in the log"


def test_register_needs_a_login_and_has_a_limit():
    s = bare()
    with s, svc(s, extra="max_channels = 2") as c:
        g = s.client("guest")
        g.say("JOIN #g0", 0.3)
        assert has(cs(g, "REGISTER #g0 chanpass1", 0.8), "Log in first")
        f, root = account_client(s, "fnd", "founder1"), account_client(s, "root", "rootacct")
        for who, chans, most in ((f, ("#a", "#b", "#c"), 2), (root, ("#r1", "#r2", "#r3"), 3)):  # staff: no limit
            for i, ch in enumerate(chans):
                who.say(f"JOIN {ch}", 0.3)
                r = cs(who, f"REGISTER {ch} chanpass1", 0.8)
                assert has(r, "is now registered" if i < most else "already founded 2 channels"), (ch, r)
        assert has(cs(root, "SET #r1 FOUNDER founder1"), "already founded the most")
        cs(f, "DROP #a")
        assert has(cs(root, "SET #r1 FOUNDER founder1"), "Founder account for #r1 is now founder1")


def test_suspend_closes_a_channel_until_its_time_is_up():
    s = bare()
    c = svc(s)
    with s:
        try:
            c.start()
            f = setup(s, c)
            u, root = s.client("usr"), account_client(s, "root", "rootacct")
            u.say("JOIN #cs", 0.4)
            cs(f, "SET #cs MLOCK +nt-i")
            f.say("MODE #cs +e *!*@127.0.0.1", 0.3)  # no exception lets anybody past it
            for cmd in ("SUSPEND #cs x", "UNSUSPEND #cs", "FDROP #cs", "FTRANSFER #cs founder1", "NOEXPIRE #cs ON"):
                assert has(cs(f, cmd, 0.4), "Permission denied"), cmd
            assert not has(cs(f, "HELP", 0.5), "(admin)") and has(cs(root, "HELP", 0.5), "(admin) close a channel")
            assert has(cs(root, "SUSPEND #cs illegal downloads"), "Suspended by root on")
            for who, nick in ((f, "fnd"), (u, "usr")):
                assert has(who.drain(0.3) + who.lines, f"KICK #cs {nick} :This channel is suspended: illegal downloads"), nick
                assert has(who.say("JOIN #cs", 0.5), " 474 "), nick
            for cmd in ("ACCESS #cs LIST", "OP #cs", "SET #cs PRIVATE ON", "DROP #cs chanpass1", "IDENTIFY #cs chanpass1"):
                assert has(cs(f, cmd, 0.5), "#cs is suspended by network staff: illegal downloads"), cmd
            assert has(f.say("PRIVMSG BotServ :KICK #cs CAPS ON", 0.5), "access")
            r = cs(u, "INFO #cs", 0.5)
            assert has(r, "Suspended by network staff: illegal downloads") and not has(r, "root"), r
            c.proc.terminate()  # and it stays closed over a restart
            c.proc.wait(5)
            c.start()
            time.sleep(1.0)
            assert has(u.say("JOIN #cs", 0.5), " 474 ")
            assert has(cs(root, "LIST * SUSPENDED", 0.5), "#cs [suspended]")
            assert has(cs(root, "SUSPEND #cs +4s shorter"), "until 2")
            time.sleep(9)
            assert "its suspension is over" in c.output(), c.output()[-800:]
            f.say("JOIN #cs", 1.0)
            assert "@fnd" in names(f, "#cs"), names(f, "#cs")
            assert not has(f.say("MODE #cs +b", 0.4), " 367 ")
            u.say("JOIN #cs", 0.5)
            assert "usr" in names(f, "#cs")
            modes = " ".join(l for l in f.say("MODE #cs", 0.4) if " 324 " in l)
            assert "n" in modes.split()[4] and "t" in modes.split()[4], modes
        finally:
            c.stop()


def test_staff_transfer_and_drop():
    s = bare()
    with s, svc(s) as c:
        f = setup(s, c)
        new, root = account_client(s, "new", "newacct"), account_client(s, "root", "rootacct")
        new.say("JOIN #cs", 0.5)
        cs(f, "SUCCESSOR #cs SET newacct", 0.5)
        assert has(cs(root, "FTRANSFER #cs nobodyhere", 0.5), "no account called nobodyhere")
        assert has(cs(root, "FTRANSFER #cs newacct"), "#cs belongs to newacct now, it was founder1")
        nm = names(new, "#cs")
        assert "@new" in nm and "fnd" in nm, ("the modes follow", nm)
        assert has(cs(f, "SET #cs DESC still mine", 1.2), "Password incorrect"), "neither the old account..."
        time.sleep(3)
        assert has(cs(f, "SET #cs DESC still mine chanpass1", 1.2), "Password incorrect"), "...nor the old password"
        r = cs(new, "INFO #cs")
        assert has(r, "Founder account: newacct") and not has(r, "Successor"), r
        assert has(cs(new, "SETPASS #cs freshpass1", 1.2), "Password changed")
        assert has(cs(root, "FDROP #cs"), "#cs is no longer registered")
        assert has(cs(new, "INFO #cs"), "isn't registered")
        assert "r" not in " ".join(l for l in new.say("MODE #cs", 0.4) if " 324 " in l).split()[4]
        assert "#cs: root (account rootacct) FTRANSFER:" in c.output() and "#cs: root (account rootacct) FDROP:" in c.output()


def test_suspend_and_rename_reach_the_other_servers():
    with Network(cfg={"accounts": {"enabled": True, "store_file": "acc.json", "admins": ["rootacct"]}}) as n:
        n.add("hub")
        n.add("leaf", parent="hub")
        n.start()
        f, root = account_client(n["leaf"], "fnd", "founder1"), account_client(n["hub"], "root", "rootacct")
        f.say("JOIN #far", 0.5)
        assert has(cs(f, "REGISTER #far chanpass1"), "It belongs to your account founder1")
        f.say("NICK fnd2", 0.4)
        ns(f, "GROUP", 0.6)
        root.drain()
        r = f.say("PRIVMSG NickServ :SET ACCOUNTNAME fnd2", 1.0)
        assert has(r, "is called fnd2 now") and has(r, " 900 "), r
        assert any(" 330 " in l and " fnd2 fnd2 " in l for l in root.say("WHOIS fnd2", 0.6)), "the hub hears the new name"
        assert has(cs(f, "INFO #far"), "Founder account: fnd2")
        cs(root, "SUSPEND #far +5s testing")
        assert has(f.drain(0.4) + f.lines, "KICK #far fnd2 :This channel is suspended: testing")
        assert has(f.say("JOIN #far", 0.6), " 474 ")
        time.sleep(9)
        f.say("JOIN #far", 1.0)
        assert "@fnd2" in names(f, "#far"), names(f, "#far")
