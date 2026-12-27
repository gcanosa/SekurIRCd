import json, os, time
from harness import Server
from test_accounts import register

ACC = {"accounts": {"enabled": True, "store_file": "acc.json"}}


def bot(c, who, line, wait=0.8):
    c.drain(0.05)
    c.send(f"PRIVMSG {who} :{line}")
    time.sleep(wait)
    return [l.replace("\x02", "") for l in c.drain(0.2) if who in l]


def gs(c, line, wait=0.8):
    return bot(c, "GroupServ", line, wait)


def cs(c, line, wait=1.2):
    return bot(c, "ChanServ", line, wait)


def has(lines, text):
    return any(text in l for l in lines)


def test_group_gives_channel_access_and_memos():
    with Server(cfg=ACC) as s:
        alice = register(s, "alice", "alice", "alicepass1")
        bob = register(s, "bob", "bob", "bobpass123")
        fnd = register(s, "fnd", "fndacct", "fndpass123")
        out = register(s, "out", "outacct", "outpass123")
        anon = s.client("anon")
        assert has(gs(anon, "REGISTER !x"), "must be logged in")
        assert has(gs(anon, "HELP"), "REGISTER") and has(gs(anon, "HELP ADD"), "Example")
        assert has(gs(alice, "REGISTER staff"), "A group name is !")
        assert has(gs(alice, "REGISTER !staff Network staff"), "Group !staff registered")
        assert has(gs(bob, "REGISTER !staff"), "already registered")
        assert has(gs(out, "ADD !staff out"), "Only the founder and the group's managers")
        assert has(gs(alice, "ADD !staff nosuchacct"), "not a registered nick")
        bob.drain(0.05)
        assert has(gs(alice, "ADD !staff bob"), "bob is now a member of !staff")
        assert bob.saw(r"GroupServ.*alice made you a member of !staff", 2), "the new member is told"
        assert has(gs(bob, "ADD !staff out"), "Only the founder and the group's managers"), "members can't add"

        fnd.say("JOIN #gs")
        assert has(cs(fnd, "REGISTER #gs chanpass1"), "registered")
        assert has(cs(fnd, "ACCESS #gs ADD !nosuch o"), "No such group")
        assert has(cs(fnd, "ACCESS #gs ADD !staff o"), "!staff now has o access")
        assert has(cs(fnd, "AKICK #gs ADD !staff"), "A group can't be AKICKed")
        bob.drain(0.05)
        bob.send("JOIN #gs")
        assert bob.saw(r"MODE #gs \+o bob", 3), "a member gets the group's level on join"
        assert has(bot(bob, "NickServ", "LISTCHANS", 1.2), "o (via !staff)")
        assert has(gs(bob, "LISTCHANS !staff"), "#gs")
        r = gs(out, "LISTCHANS !staff")
        assert has(r, "Only members of !staff") and not has(r, "#gs"), r
        assert has(gs(anon, "LISTCHANS !staff"), "must be logged in")
        assert has(gs(bob, "LEAVE"), "LEAVE !group") and has(gs(alice, "SET !staff FOUNDER"), "Syntax: SET !staff FOUNDER")

        r = gs(bob, "INFO !staff")
        assert has(r, "founder alice, 2 members") and has(r, "alice (founder)") and has(r, "bob (member)"), r
        assert not has(gs(out, "INFO !staff"), "Members:"), "the member list is for members"
        bob.drain(0.05)
        bob.send("GS MYGROUPS")  # the /GS alias
        assert bob.saw(r"GroupServ.*!staff\s+member", 2)

        alice.drain(0.05)
        assert has(bot(bob, "MemoServ", "SEND !staff meeting at 18:00"), "Memo sent to 1 of !staff's members")
        assert alice.saw(r"MemoServ.*new memo \(#1\) from bob to !staff", 2)
        assert has(bot(out, "MemoServ", "SEND !staff hi"), "Only members of !staff")

        assert has(gs(bob, "LEAVE !staff"), "You left !staff")
        bob.say("PART #gs")
        bob.drain(0.05)
        bob.send("JOIN #gs")
        assert not bob.saw(r"MODE #gs \+o bob", 2), "no group, no access"

        assert has(gs(out, "DROP !staff"), "Only the group's founder")
        assert has(gs(alice, "DROP !staff"), "Group !staff dropped")
        assert not has(cs(fnd, "ACCESS #gs LIST"), "!staff"), "a dropped group leaves the access lists"
        assert has(cs(fnd, "ACCESS #gs ADD !staff o"), "No such group")


def test_founder_drop_passes_the_group_on():
    with Server(cfg=ACC) as s:
        alice = register(s, "alice", "alice", "alicepass1")
        bob = register(s, "bob", "bob", "bobpass123")
        carol = register(s, "carol", "carol", "carolpass1")
        assert has(gs(alice, "REGISTER !team"), "registered")
        assert has(gs(alice, "ADD !team carol"), "member")
        assert has(gs(alice, "ADD !team bob manager"), "bob is now a manager of !team")
        assert has(gs(bob, "DEL !team alice"), "The founder can't be removed")
        assert has(bot(alice, "NickServ", "DROP alicepass1", 1.5), "dropped")
        assert has(gs(carol, "INFO !team"), "founder bob"), "the oldest manager takes over"
        assert has(bot(bob, "NickServ", "DROP bobpass123", 1.5), "dropped")
        assert has(gs(carol, "INFO !team"), "founder carol, 1 member"), "else the oldest member"
        assert has(bot(carol, "NickServ", "DROP carolpass1", 1.5), "dropped")
        other = register(s, "dave", "dave", "davepass12")
        assert has(gs(other, "LIST"), "(none)"), "the last member gone: the group goes"
        time.sleep(1.5)  # the 1-second flush
        assert json.load(open(os.path.join(s.services.dir, "groupserv.json"))) == {}


def test_groupserv_can_be_turned_off():
    s = Server(cfg=ACC)
    s.services_tail = "[groupserv]\nenabled = false\n"
    with s:
        fnd = register(s, "fnd", "fndacct", "fndpass123")
        assert any(" 401 " in l for l in fnd.say("WHOIS GroupServ", 1.0)), "no GroupServ bot"
        fnd.say("JOIN #off")
        cs(fnd, "REGISTER #off chanpass1")
        assert has(cs(fnd, "ACCESS #off ADD !staff o"), "No such group")
