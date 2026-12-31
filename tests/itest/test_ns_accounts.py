"""NickServ against Anope and Atheme (2026-12-29): several certificates, renaming an account, nick protection per account, RESEND,
timed suspensions, LIST, NOTE, SASET EMAIL, max_accounts_per_email and max_logins."""
import base64
import hashlib
import json
import os
import socket
import ssl
import time

from harness import Client, Server
from test_accounts import register
from test_accounts2 import ns as _ns, sasl_plain
from test_chanserv2 import cs
from test_history import fetch, texts
from test_nickserv import last_mail, mail_script
from test_svc_opers import make_cert


def ns(c, line, wait=0.5):
    return [l.replace("\x02", "") for l in _ns(c, line, wait)]


def has(lines, text):
    return any(text in l for l in lines)


def server(**accounts):
    return Server(cfg={"accounts": {"enabled": True, "store_file": "acc.json", **accounts}})


def edit_store(s, change):
    """Services stopped, their account file changed, and started again."""
    s.services.proc.terminate()
    s.services.proc.wait(5)
    path = os.path.join(s.dir, "acc.json")
    d = json.load(open(path))
    change(d)
    json.dump(d, open(path, "w"))
    s.services.start()
    s.wait_services()


def test_several_certificates():
    import tempfile
    d = tempfile.mkdtemp(prefix="itest-certs-")
    scrt, skey = make_cert(d)
    os.mkdir(os.path.join(d, "phone"))
    pcrt, pkey = make_cert(os.path.join(d, "phone"))
    phone = hashlib.sha256(ssl.PEM_cert_to_DER_cert(open(pcrt).read())).hexdigest()
    colons = ":".join(phone[i:i + 2] for i in range(0, 64, 2)).upper()  # as openssl prints it
    laptop, third = "ab" * 32, "cd" * 32
    s = server()
    s.cfg["tls"] = {"enabled": True, "port": s.tls_port, "cert_file": scrt, "key_file": skey, "request_client_cert": True}

    def external(nick):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        ctx.load_cert_chain(pcrt, pkey)
        sock = ctx.wrap_socket(socket.create_connection(("127.0.0.1", s.tls_port), timeout=3), server_hostname="x")
        c = Client(0, nick, register=False, sock=sock, extra=["CAP REQ :sasl"])
        c.send("AUTHENTICATE EXTERNAL")
        c.expect(r"AUTHENTICATE \+")
        c.send("AUTHENTICATE +")
        return c.saw(r" 900 \S+ \S+ alice ", 2)

    with s:
        a, b = register(s, "alice", "alice", "password1"), register(s, "bob", "bob", "password2")
        assert has(ns(a, "CERT DEL"), "No certificate") and has(ns(a, "CERT ADD nothex"), "64 hex digits")
        assert has(ns(a, "CERT ADD"), "isn't presenting")
        assert has(ns(a, f"CERT ADD {laptop}"), f"{laptop} bound to alice")
        assert not external("ph1")
        assert has(ns(a, f"CERT ADD {colons}"), f"{phone} bound to alice")
        assert external("ph2"), "the second one logs in too"
        assert has(ns(a, f"CERT ADD {phone}"), "on your account already")
        assert has(ns(b, f"CERT ADD {phone}"), "belongs to another account"), "or bob would catch alice's logins"
        # /CERT is /msg NickServ CERT, what follows included: it bound the certificate of the connection, whichever one was named
        assert has(a.say(f"CERT ADD {third}", 0.5), f"{third} bound to alice") and has(a.say("CERT DEL 4", 0.5), "no certificate with that number")
        r = ns(a, "CERT INFO")
        assert has(r, f"1. {laptop}") and has(r, f"2. {phone}") and has(r, f"3. {third}"), r
        assert has(ns(a, "CERT DEL"), "several certificates") and has(ns(a, "CERT DEL 4"), "no certificate with that number")
        time.sleep(1.2)
        rec = json.load(open(os.path.join(s.dir, "acc.json")))["alice"]
        assert rec["cert_fp"] == laptop and rec["cert_fps"] == [phone, third], "the first stays where older versions read it"
        assert has(ns(a, "CERT DEL 1"), f"{laptop} removed")
        assert external("ph3")
        assert has(ns(a, f"CERT DEL {colons}"), f"{phone} removed")
        assert not external("ph4")
        assert has(ns(a, "CERT DEL"), "SASL EXTERNAL is now disabled") and has(ns(a, "CERT INFO"), "No certificate")


def test_rename_takes_everything_along():
    with server(admins=["root"]) as s:
        a, bob, root = register(s, "alice", "alice", "password1"), register(s, "bob", "bob", "password2"), register(s, "root", "root", "password3")
        a2 = s.client("second")
        ns(a2, "IDENTIFY alice password1")
        for c, ch in ((a, "#a"), (bob, "#b")):
            c.say(f"JOIN {ch}", 0.3)
            assert has(cs(c, f"REGISTER {ch} chanpass1", 0.8), "is now registered")
        cs(bob, "ACCESS #b ADD =alice o", 0.4)
        cs(bob, "SUCCESSOR #b SET alice", 0.4)
        cs(bob, "AKICK #b ADD =alice for later", 0.4)
        bob.say("PRIVMSG GroupServ :REGISTER !team", 0.4)
        bob.say("PRIVMSG GroupServ :ADD !team alice", 0.4)
        bob.say("PRIVMSG MemoServ :IGNORE ADD alice", 0.4)
        root.say("PRIVMSG BotServ :BOT ADD helper help bots/helper A bot", 0.6)
        root.say("PRIVMSG BotServ :BOT ALLOW helper alice", 0.6)
        assert has(ns(a, "SET ACCOUNTNAME bob"), "not one of your grouped nicks")
        assert has(ns(a, "SET ACCOUNTNAME Alicia"), "not one of your grouped nicks")
        assert has(ns(root, "SET ACCOUNTNAME x"), "not one of your grouped nicks")
        for c, nick in ((a, "Alicia"), (root, "root2")):
            c.say(f"NICK {nick}", 0.3)
            assert has(ns(c, "GROUP"), "is now part of")
        assert has(ns(root, "SET ACCOUNTNAME root2"), "named in services.toml")
        a2.drain()
        assert has(ns(a, "SET ACCOUNTNAME Alicia", 1.0), "Your account is called Alicia now")
        assert a2.saw(r" 900 .* Alicia ", 1), "every session follows"
        r = ns(a, "INFO")
        assert has(r, "Account Alicia") and has(r, "Grouped nicks: alice"), r
        assert has(cs(a, "SET #a DESC still mine"), "is now") and has(cs(a, "INFO #a"), "Founder account: Alicia")
        r = cs(bob, "ACCESS #b LIST")
        assert has(r, "=Alicia -- o (by bob") and not has(r, "=alice "), r
        assert has(cs(bob, "INFO #b"), "Successor: =Alicia")
        assert has(cs(bob, "AKICK #b LIST"), "=Alicia -- for later (by bob")
        assert has(bob.say("PRIVMSG GroupServ :INFO !team", 0.5) + bob.say("PRIVMSG GroupServ :LIST !team", 0.5), "Alicia")
        assert has(root.say("PRIVMSG BotServ :INFO helper", 0.5), "Alicia")
        assert has(bob.say("PRIVMSG MemoServ :IGNORE LIST", 0.5), "Alicia")
        for i, name in enumerate(("alice", "Alicia")):
            assert sasl_plain(s, f"again{i}", name, "password1"), "logs in with either name"
        # and once the old name is free, whoever takes it gets nothing of hers
        ns(a, "UNGROUP alice")
        thief = register(s, "alice", "alice", "password9")
        assert has(ns(thief, "INFO"), "Account alice") and has(cs(thief, "SET #a DESC mine"), "Password incorrect")
        time.sleep(1.2)
        store = json.load(open(os.path.join(s.dir, "acc.json")))
        assert {"alice", "alicia", "bob", "root"} == set(store) and store["alicia"]["name"] == "Alicia"


def test_a_name_taken_again_does_not_come_with_its_private_messages():
    caps = ["batch", "draft/chathistory", "message-tags"]
    every = "CHATHISTORY TARGETS timestamp=2000-01-01T00:00:00.000Z timestamp=2100-01-01T00:00:00.000Z 10"
    with server() as s:
        a = s.client("alice", caps=caps)
        a.say("REGISTER alice password1", 1.2)
        b = register(s, "bob", "bob", "password2")
        b.send("PRIVMSG alice :my secret")
        time.sleep(0.4)
        assert texts(fetch(a, "CHATHISTORY LATEST bob * 10")) == ["my secret"]
        time.sleep(1.1)  # registration times are in seconds
        assert has(ns(a, "DROP password1", 1.0), "has been dropped")
        a.send("QUIT")
        time.sleep(0.4)
        n = s.client("alice", caps=caps)
        n.say("REGISTER alice password9", 1.2)
        assert texts(fetch(n, "CHATHISTORY LATEST bob * 10")) == []
        assert not has(fetch(n, every), "TARGETS bob")
        b.send("PRIVMSG alice :hello you")
        time.sleep(0.4)
        assert texts(fetch(n, "CHATHISTORY LATEST bob * 10")) == ["hello you"] and has(fetch(n, every), "TARGETS bob")


def test_protect_is_each_accounts_choice():
    with server(enforce_grace=5) as s:  # the network doesn't enforce
        a = register(s, "alice", "alice", "password1")
        a.say("NICK alice2", 0.3)
        assert has(ns(a, "SET PROTECT"), "Nick protection is off")
        sq = s.client("alice")
        assert not has(sq.drain(0.5), "This nickname is registered")
        assert has(ns(a, "SET PROTECT ON"), "Nick protection is on")
        assert has(sq.drain(0.3) + sq.lines, "This nickname is registered"), "who sits on it now is told at once"
        assert sq.saw(r"NICK :?Guest\d+", 8)
        assert has(ns(a, "INFO"), "Nick protection: on") and has(ns(a, "SET PROTECT maybe"), "Syntax")
    with server(enforce_nicks=True, enforce_grace=5) as s:
        a = register(s, "alice", "alice", "password1")
        assert has(ns(a, "SET PROTECT OFF"), "Nick protection is off")
        a.say("NICK alice2", 0.3)
        sq = s.client("alice")
        assert not has(sq.drain(0.8), "This nickname is registered"), "an account can also choose not to be"


def test_resend_mails_a_new_code():
    script, out = mail_script()
    with server(email_command=script, require_email=True, verify_window_hours=2) as s:
        n = s.client("newbie")
        assert has(ns(n, "REGISTER password1 nb@example.org", 1.2), "A code was sent")
        first = last_mail(out)[1]
        mails = lambda: len(open(out).read().splitlines())
        same = ns(n, "RESEND")
        assert has(same, "If newbie is waiting") and mails() == 1, "not twice in five minutes"
        other = s.client("nosy")
        assert has(ns(other, "RESEND nobodyhere"), "If nobodyhere is waiting"), "the answer doesn't say who is registered"

        def later(d):
            d["newbie"]["verify_sent"] -= 400
        edit_store(s, later)
        ns(n, "RESEND", 0.8)
        to, code = last_mail(out, 2)[:2]
        assert mails() == 2 and to == "nb@example.org" and code != first
        assert has(ns(n, f"VERIFY {first}"), "wrong or has expired") and has(ns(n, f"VERIFY {code}", 1.0), "is active")
        ns(n, "SET EMAIL other@example.org", 0.8)
        assert last_mail(out, 3)[0] == "other@example.org"
        assert mails() == 3 and has(ns(n, "SET EMAIL typo@example.org"), "wait a minute") and mails() == 3


def test_staff_suspend_for_a_time_list_note_and_email():
    script, out = mail_script()
    with server(admins=["root"], email_command=script) as s:
        v, root = register(s, "victim", "victim", "password1"), register(s, "root", "root", "password3")
        for cmd in ("LIST *", "NOTE victim ADD x", "SASET EMAIL victim me@example.org", "SUSPEND victim +1d"):
            assert has(ns(v, cmd, 0.4), "Permission denied"), cmd
        r = ns(root, "SUSPEND victim +6s flooding again")
        assert has(r, "root suspended account victim until 2") and has(r, "UTC: flooding again"), r
        assert has(ns(v, "IDENTIFY password1"), "is suspended until 2")
        assert has(ns(root, "LIST * SUSPENDED"), "victim [suspended]") and not has(ns(root, "LIST * SUSPENDED"), "  root")
        assert has(ns(root, "NOTE victim ADD warned about flooding twice"), "Note 1 added")
        ns(root, "NOTE victim ADD second one")
        r = ns(root, "INFO victim")
        assert has(r, "Staff note 1 (root, 2") and has(r, "warned about flooding twice") and has(r, "Staff note 2"), r
        assert has(ns(root, "NOTE victim DEL 1"), "removed") and has(ns(root, "NOTE victim"), "Staff note 1 (root, ")
        time.sleep(11)
        assert has(ns(v, "IDENTIFY password1", 1.0), "now identified"), "its time was up"
        assert not has(ns(v, "INFO"), "Staff note"), "its owner doesn't see them"
        assert has(ns(root, "SASET EMAIL victim new@example.org"), "set the email of account victim to new@example.org")
        assert has(ns(v, "INFO"), "new@example.org (verified)")
        ns(s.client("lost"), "RESETPASS victim")
        assert last_mail(out)[0] == "new@example.org"
        r = ns(root, "LIST *@example.org")
        assert has(r, "victim -- new@example.org, last used 2") and has(r, "1 account matches"), r
        assert not has(ns(root, "LIST *"), "last used never"), "registering counts"
        assert has(ns(root, "LIST vic*"), "  victim") and has(ns(root, "LIST zzz*"), "0 accounts match")
        assert has(ns(root, "SASET EMAIL victim OFF"), "to none") and has(ns(v, "INFO"), "Email: (none)")


def test_limits_per_email_and_per_account():
    with server(max_accounts_per_email=1, max_logins=2) as s:
        a = register(s, "alice", "alice", "password1")
        ns(a, "SET EMAIL Me@example.org")
        assert has(ns(a, "SET EMAIL me@example.org"), "Email saved"), "one's own doesn't count"
        b = s.client("bob")
        assert has(ns(b, "REGISTER password2 me@example.org", 0.8), "already has the most accounts")
        assert has(b.say("REGISTER bob me@example.org password2", 0.8), "already has the most accounts")
        assert has(ns(b, "REGISTER password2 b@example.org", 1.2), "now logged in")
        assert has(ns(b, "SET EMAIL me@example.org"), "already has the most accounts")
        c, d = s.client("two"), s.client("three")
        assert has(ns(c, "IDENTIFY alice password1", 0.8), "now identified")
        assert has(ns(d, "IDENTIFY alice password1", 0.8), "already has 2 connections")
        # SASL logs in before anybody knows how many there are: they are logged out as they arrive
        e = s.client("four", register=False, extra=["CAP REQ :sasl"])
        e.send("AUTHENTICATE PLAIN")
        e.expect(r"AUTHENTICATE \+")
        e.send("AUTHENTICATE " + base64.b64encode(b"\0alice\0password1").decode())
        e.expect(r" 903 ")
        for l in ("CAP END", "NICK four", "USER four 0 * :x"):
            e.send(l)
        e.expect(r" 001 ")
        e.expect(r"already has 2 connections logged in", 3)
        assert has(ns(e, "INFO"), "not identified")
        c.send("QUIT")
        time.sleep(0.4)
        assert has(ns(d, "IDENTIFY alice password1", 0.8), "now identified")
