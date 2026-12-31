import json, os, time
from harness import Server
from test_accounts import register
from test_accounts2 import ns

ACC = {"accounts": {"enabled": True, "store_file": "acc.json"}}


def ms(c, line, wait=0.8):
    c.drain(0.05)
    c.send(f"PRIVMSG MemoServ :{line}")
    time.sleep(wait)
    return [l.replace("\x02", "") for l in c.drain(0.2) if "MemoServ" in l]


def cs(c, line, wait=1.2):
    c.drain(0.05)
    c.send(f"PRIVMSG ChanServ :{line}")
    time.sleep(wait)
    return [l for l in c.drain(0.2) if "ChanServ" in l]


def has(lines, text):
    return any(text in l for l in lines)


def test_memo_send_read_delete_cancel_ignore():
    s = Server(cfg=ACC)
    s.services_tail = "[memoserv]\nmax_memos = 3\n"
    with s:
        alice = register(s, "alice", "alice", "alicepass1")
        bob = register(s, "bob", "bob", "bobpass123")
        bob.send("QUIT :bye")
        anon = s.client("anon")
        assert has(ms(anon, "SEND bob hi"), "must be logged in"), "unregistered users can't send"
        assert has(ms(anon, "HELP"), "SEND"), "HELP works for anyone"
        assert has(ms(anon, "HELP SEND"), "Example"), "per-command help with examples"
        assert has(ms(alice, "SEND nobodyhere hi"), "not a registered nick")
        assert has(ms(alice, "SEND bob " + "x" * 400), "too long")
        assert has(ms(alice, "SEND bob hello bob, call me"), "Memo sent to bob"), "a refused SEND just before doesn't start the delay"
        assert has(ms(alice, "SEND bob again"), "wait 3 seconds"), "send delay"

        bob = s.client("bob")
        bob.send("PRIVMSG NickServ :IDENTIFY bobpass123")
        assert bob.saw(r"MemoServ.*You have 1 new memo", 2), "told at login"
        r = ms(bob, "LIST")
        assert has(r, "*  1") and has(r, "alice") and has(r, "hello bob"), r
        r = ms(bob, "READ NEW")
        assert has(r, "Memo 1 from alice") and has(r, "  hello bob, call me"), r
        assert has(ms(bob, "READ NEW "), "no new memos"), "a space after the last word means nothing"

        time.sleep(3.1)
        alice.send("PRIVMSG MemoServ :SEND bob second note")
        assert bob.saw(r"MemoServ.*new memo \(#2\) from alice", 2), "online recipient told at once"
        assert has(ms(alice, "CANCEL bob"), "cancelled")
        assert has(ms(bob, "LIST"), "1, 0 new"), "the cancelled memo is gone"
        assert has(ms(bob, "READ 5"), "No memo 5")
        assert has(ms(bob, "DEL READ"), "Deleted 1 memo")
        assert has(ms(bob, "LIST"), "no memos")

        assert has(ms(bob, "IGNORE ADD alice"), "refused")
        time.sleep(3.1)
        assert has(ms(alice, "SEND bob ignored?"), "not accepting memos from you")
        assert has(ms(bob, "IGNORE DEL alice"), "accepted again")
        for i in range(3):
            time.sleep(3.1)
            assert has(ms(alice, f"SEND bob n{i}"), "Memo sent"), i
        time.sleep(3.1)
        assert has(ms(alice, "SEND bob overflow"), "memo box is full"), "max_memos = 3"
        assert has(ms(bob, "SET NOTIFY OFF"), "notices are off")
        bob.drain(0.05)
        bob.send("MS INFO")  # the /MS alias
        assert bob.saw(r"MemoServ.*3 memos \(3 new\); your box holds 3\. New-memo notices are OFF", 2)

        time.sleep(1.5)  # flushed by the 1-second tick at the latest
        data = json.load(open(os.path.join(s.dir, "acc.json")))
        rec = next(v for k, v in data.items() if k.lower() == "bob")
        assert [m["text"] for m in rec["memos"]] == ["n0", "n1", "n2"] and rec["memo_notify"] is False, rec
        assert has(ns(bob, "HELP"), "REGISTER")


def test_channel_memo_reaches_op_access():
    with Server(cfg=ACC) as s:
        fnd = register(s, "fnd", "fndacct", "fndpass123")
        opr = register(s, "opr", "opracct", "oprpass123")
        vce = register(s, "vce", "vceacct", "vcepass123")
        out = register(s, "out", "outacct", "outpass123")
        fnd.say("JOIN #memo")
        assert has(cs(fnd, "REGISTER #memo chanpass1"), "registered")
        assert has(cs(fnd, "ACCESS #memo ADD =opracct o"), "o access")
        assert has(cs(fnd, "ACCESS #memo ADD =vceacct v"), "v access")
        assert has(ms(out, "SEND #memo hi ops"), "Only the founder and accounts on")
        assert has(ms(fnd, "SEND #nosuch hi"), "not registered")
        assert has(ms(vce, "SEND #memo the topic link is dead"), "Memo sent to 2 of #memo")  # founder + op, not the voice
        assert opr.saw(r"MemoServ.*new memo \(#1\) from vceacct to #memo", 2)
        assert has(ms(opr, "READ 1"), "from vceacct to #memo")
        assert has(ms(vce, "CANCEL #memo"), "taken back from 1 unread box")  # the founder hadn't read it
        assert has(ms(fnd, "LIST"), "no memos")


def test_offline_hint_for_registered_nicks_only():
    from harness import Network
    net = Network(cfg=ACC)
    net.add("hub")
    net.add("leaf", parent="hub")
    with net:
        bob = register(net["hub"], "bob", "bob", "bobpass123")
        bob.send("QUIT :bye")
        time.sleep(0.5)
        far = net.client("leaf", "far")  # not logged in: the hint is for anyone
        far.drain(0.05)
        far.send("PRIVMSG bob :are you there?")
        assert far.saw(r" 401 far bob ", 2)
        assert far.saw(r"MemoServ.*bob is not online, but the nick is registered.*SEND bob <message>", 3), "relayed from the leaf"
        far.send("PRIVMSG bob :hello??")
        assert far.saw(r" 401 far bob ", 2) and not far.saw(r"MemoServ", 1.5), "once per nick every 10 minutes"
        far.send("PRIVMSG nosuchnick :hi")
        assert far.saw(r" 401 far nosuchnick ", 2) and not far.saw(r"MemoServ", 1.5), "never for an unregistered nick"
        near = net.client("hub", "near")
        near.drain(0.05)
        near.send("NOTICE bob :fyi")
        assert not near.saw(r"MemoServ", 1.5), "never for a NOTICE"
        near.send("PRIVMSG bob :hi")
        assert near.saw(r"MemoServ.*bob is not online", 3), "and locally on the services' own server"


def test_offline_hint_can_be_turned_off():
    s = Server(cfg=ACC)
    s.services_tail = "[memoserv]\noffline_hint = false\n"
    with s:
        bob = register(s, "bob", "bob", "bobpass123")
        bob.send("QUIT :bye")
        time.sleep(0.5)
        c = s.client("someone")
        c.drain(0.05)
        c.send("PRIVMSG bob :hi")
        assert c.saw(r" 401 someone bob ", 2) and not c.saw(r"MemoServ", 1.5)


def test_long_number_list_is_not_cut_to_another_memo():
    # the list was read through a 200-byte buffer: "...,12" cut after the 1 deleted memo 1
    with Server(cfg=ACC) as s:
        alice = register(s, "alice", "alice", "alicepass1")
        bob = register(s, "bob", "bob", "bobpass123")
        assert has(ms(alice, "SEND bob keep me"), "Memo sent")
        r = ms(bob, "DEL " + "," * 198 + "12")
        assert has(r, "No memo 12"), r
        assert has(ms(bob, "LIST"), "keep me")
