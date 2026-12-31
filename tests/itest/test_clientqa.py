"""Regressions found live-testing iSekur against SekurIRCd (1.3.2)."""
import re
from harness import Network, Server


def test_remote_server_sends_no_join_burst():
    n = Network()
    n.add("a")
    n.add("b", parent="a")
    with n:
        far = n.client("b", "far")
        far.say("JOIN #rb")
        near = n.client("a", "near")
        got = near.say("JOIN #rb", 1.0)
        assert sum(" 366 " in l for l in got) == 1, got
        assert all(not l.startswith(":b.test.net 3") for l in got), "b's own 331/353/366 reached a user on a"


def test_multiline_history_keeps_lines_and_length():
    with Server() as s:
        snd = s.client("mls", caps=["draft/multiline", "batch", "message-tags"])
        snd.say("JOIN #mh")
        a, b, c = "a" * 300, "b" * 300, "c" * 290 + "END"
        snd.send("BATCH +r draft/multiline #mh")
        snd.send(f"@batch=r PRIVMSG #mh :{a}")
        snd.send(f"@batch=r PRIVMSG #mh :{b}")
        snd.send(f"@batch=r;draft/multiline-concat PRIVMSG #mh :{c}")
        snd.send("BATCH -r")
        snd.drain(0.5)
        cap = s.client("mlc", caps=["draft/multiline", "batch", "message-tags", "draft/chathistory", "server-time"])
        cap.say("JOIN #mh")
        h = cap.say("CHATHISTORY LATEST #mh * 10", 0.6)
        assert any(re.search(r"BATCH \+hml\d+ draft/multiline #mh", l) and "msgid=" in l for l in h), h
        assert any(l.endswith(f"PRIVMSG #mh :{a}") for l in h) and any(l.endswith(f"PRIVMSG #mh :{b}") for l in h), h
        assert any("draft/multiline-concat" in l and l.endswith(f":{c}") for l in h), "the concat fragment, whole: " + str(h)
        plain = s.client("mlp", caps=["batch", "draft/chathistory", "server-time", "message-tags"])
        plain.say("JOIN #mh")
        p = [l for l in plain.say("CHATHISTORY LATEST #mh * 10", 0.6) if " PRIVMSG " in l]
        assert len(p) == 3 and all(l.endswith(f":{t}") for l, t in zip(p, (a, b, c))), "b and c don't fit in one message: all of it, in two lines" + str(p)


def test_ident_tilde_consistent_everywhere():
    with Server() as s:
        u = s.client("tid", user="tid")
        w = s.client("watch", caps=["userhost-in-names"])
        u.say("JOIN #id")
        joined = w.say("JOIN #id", 0.5)
        assert any("tid!~tid@" in l for l in joined if " 353 " in l), joined
        assert any(" 311 watch tid ~tid " in l for l in w.say("WHOIS tid", 0.5))
        assert any(" 352 watch #id ~tid " in l for l in w.say("WHO #id", 0.5))
        assert any(l.endswith(" 354 watch 1 ~tid") for l in w.say("WHO #id %tu,1", 0.5))
        u.send("QUIT :bye")
        assert w.saw(r":tid!~tid@\S+ QUIT", 2)
        assert any(" 314 watch tid ~tid " in l for l in w.say("WHOWAS tid", 0.5))
        v = s.client("welc", register=False)
        v.send("NICK welc")
        v.send("USER welc 0 * :x")
        assert v.saw(r" 001 welc .*welc!~welc@")


def test_register_reply_carries_its_label():
    with Server(cfg={"accounts": {"enabled": True, "store_file": "acc.json"}}) as s:
        c = s.client("lbl", caps=["labeled-response", "batch", "message-tags", "draft/account-registration", "standard-replies"])
        got = c.say("@label=r1 REGISTER * * :Secretpass123", 2.0)
        assert not any(" ACK" in l for l in got), got
        assert any("label=r1" in l and "REGISTER SUCCESS" in l for l in got) or \
            any("label=r1" in l and "BATCH +" in l for l in got), got


def test_cap_gated_commands_answer_without_the_cap():
    with Server() as s:
        c = s.client("nocap")
        c.say("JOIN #g")
        assert any("FAIL CHATHISTORY INVALID" in l for l in c.say("CHATHISTORY LATEST #g * 5", 0.4))
        assert any("FAIL MARKREAD INVALID #g" in l for l in c.say("MARKREAD #g", 0.4))


def test_no_line_goes_over_512_bytes():
    """LINELEN=512, tags aside: a client that keeps to it would take the rest for a line of its own."""
    with Server() as s:
        nick, chan = "n" * 30, "#" + "c" * 49
        a = s.client(nick, user="u" * 10, realname="\u20ac" * 130)
        b = s.client("bob", caps=["message-tags", "server-time"])
        a.say("JOIN " + chan); b.say("JOIN " + chan)
        a.say(f"PRIVMSG {chan} :" + "\u20ac" * 133)
        got = b.drain()
        for line in ("WHO " + nick, "WHOIS " + nick, "USERHOST " + " ".join([nick] * 5), "WHOIS " + "x" * 480, "BATCH " + "x" * 480):
            got += b.say(line)
        bodies = [l.split(" ", 1)[1] if l[0] == "@" else l for l in got]
        assert max(len(l.encode()) for l in bodies) in range(508, 511), "cut there, and not in the middle of a character"
        assert not any("\ufffd" in l for l in bodies)
        assert any("FAIL BATCH INVALID xxx" in l for l in bodies), "a refusal keeps what it is about"


def test_liststart_and_default_modes():
    with Server() as s:
        c = s.client("lst")
        c.say("JOIN #new")
        assert any(" 324 lst #new +nt" in l for l in c.say("MODE #new", 0.4)), "default_modes defaults to nt"
        assert any(l.endswith(" 321 lst Channel :Users  Name") for l in c.say("LIST", 0.4))


def test_multiline_crosses_linked_servers():
    n = Network()
    n.add("a")
    n.add("b", parent="a")
    n.add("c", parent="b")
    with n:
        caps = ["draft/multiline", "batch", "message-tags", "draft/chathistory", "server-time"]
        snd = n.client("a", "mlsnd", caps=caps)
        far = n.client("c", "mlfar", caps=caps)          # two hops away: relayed through b
        old = n.client("c", "mlold")                      # no multiline cap
        for c in (snd, far, old):
            c.say("JOIN #ml2", 0.5)
        far.drain(0.5), old.drain(0.2)
        a, b = "x" * 300, "y" * 300
        snd.send("BATCH +r draft/multiline #ml2")
        snd.send(f"@batch=r PRIVMSG #ml2 :{a}")
        snd.send(f"@batch=r;draft/multiline-concat PRIVMSG #ml2 :{b}")
        snd.send("@batch=r PRIVMSG #ml2 :last line")
        snd.send("BATCH -r")
        got = far.drain(1.0)
        assert any(re.search(r"BATCH \+ml\d+ draft/multiline #ml2", l) for l in got), got
        assert any(l.endswith(f"PRIVMSG #ml2 :{a}") for l in got) and any("multiline-concat" in l and l.endswith(f":{b}") for l in got), got
        assert any(l.endswith("PRIVMSG #ml2 :last line") for l in got), got
        plain = [l for l in old.drain(0.5) if " PRIVMSG " in l]
        assert len(plain) == 3 and all(l.endswith(f":{t}") for l, t in zip(plain, (a, b, "last line"))), "nothing of a long line is lost without the cap: " + str(plain)
        h = far.say("CHATHISTORY LATEST #ml2 * 5", 0.6)
        assert any("BATCH +hml" in l for l in h) and any(l.endswith(":last line") for l in h), "history on c keeps the batch: " + str(h)
        snd.send("BATCH +p draft/multiline mlfar")
        snd.send("@batch=p PRIVMSG mlfar :pm one")
        snd.send("@batch=p PRIVMSG mlfar :pm two")
        snd.send("BATCH -p")
        pm = far.drain(1.0)
        assert any(re.search(r"BATCH \+ml\d+ draft/multiline mlfar", l) for l in pm) and any(l.endswith("PRIVMSG mlfar :pm two") for l in pm), pm


def test_live_motd_is_made_from_its_template_and_never_overwritten():
    import os
    s = Server(cfg={"messages": {"motd": "m.motd"}, "operators": [{"name": "op", "password": "oppw", "hosts": ["*@*"]}]})
    open(os.path.join(s.dir, "m.template.motd"), "w").write("from the template\n")
    with s:
        live = os.path.join(s.dir, "m.motd")
        assert open(live).read() == "from the template\n", "a missing live MOTD is created from its template"
        c = s.client("mo")
        assert any("from the template" in l for l in c.say("MOTD", 0.4))
        open(live, "w").write("edited by the admin\n")
        c.say("OPER op oppw", 0.5)
        c.say("REHASH", 1.0)
        assert open(live).read() == "edited by the admin\n", "an existing live file is never replaced"
        assert any("edited by the admin" in l for l in c.say("MOTD", 0.4))


def test_short_motd_on_connect_full_on_request():
    import os
    s = Server(cfg={"messages": {"motd": "m.motd"}, "operators": [{"name": "op", "password": "oppw", "hosts": ["*@*"]}]})
    open(os.path.join(s.dir, "m.motd"), "w").write("the full motd\n")
    open(os.path.join(s.dir, "m.smotd"), "w").write("the short motd\n")
    open(os.path.join(s.dir, "bot.motd"), "w").write("hello bot\n")
    with s:
        c = s.client("sm")
        reg = c.drain(0.4)
        assert any("the short motd" in l for l in reg) and not any("the full motd" in l for l in reg), reg
        assert any("the full motd" in l for l in c.say("MOTD", 0.4))
        assert any("hello bot" in l for l in c.say("MODE sm +B", 0.4)), "+B shows bot.motd"
        assert not any("hello bot" in l for l in c.say("MODE sm +B", 0.4)), "already +B: not again"
        os.remove(os.path.join(s.dir, "m.motd"))
        c.say("OPER op oppw", 0.5)
        c.say("REHASH", 1.0)
        assert any("the short motd" in l for l in c.say("MOTD", 0.4)), "only the short one left: /MOTD shows it"
