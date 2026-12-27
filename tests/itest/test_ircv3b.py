import re, time
from harness import Server

ACC = {"accounts": {"enabled": True, "store_file": "acc.json"}}


def test_channel_rename_with_and_without_cap():
    with Server() as s:
        op = s.client("op", caps=["draft/channel-rename"])
        old = s.client("plain")
        op.say("JOIN #before")
        old.say("JOIN #before")
        op.say("TOPIC #before :keep me")
        op.drain(); old.drain()
        op.send("RENAME #before #after :new home")
        assert op.saw(r":op!.* RENAME #before #after :new home")
        assert old.saw(r":plain!.* PART #before :new home"), "no cap: sees itself part"
        assert old.saw(r":plain!.* JOIN #after")
        assert old.saw(r" 332 plain #after :keep me"), "topic survives the rename"
        assert old.saw(r" 353 plain = #after :")
        # the old name is gone; the new one works
        assert any(" 403 " in l for l in op.say("MODE #before"))
        assert any(" 324 " in l for l in op.say("MODE #after"))


def test_rename_rejects_taken_name_and_non_ops():
    with Server() as s:
        a, b = s.client("a1"), s.client("b1")
        a.say("JOIN #one")
        b.say("JOIN #two")
        r = a.say("RENAME #one #two")
        assert any("FAIL RENAME CHANNEL_NAME_IN_USE" in l for l in r), r
        b.say("JOIN #one")
        r = b.say("RENAME #one #three")
        assert any(" 482 " in l for l in r), r


def test_multiline_batch_delivery():
    with Server() as s:
        sender = s.client("snd", caps=["draft/multiline", "batch", "message-tags", "echo-message"])
        cap = s.client("capr", caps=["draft/multiline", "batch", "message-tags"])
        plain = s.client("plainr")
        for c in (sender, cap, plain):
            c.say("JOIN #ml")
        for c in (sender, cap, plain):
            c.drain()
        sender.send("BATCH +r1 draft/multiline #ml")
        sender.send("@batch=r1 PRIVMSG #ml :first line")
        sender.send("@batch=r1 PRIVMSG #ml :second ")
        sender.send("@batch=r1;draft/multiline-concat PRIVMSG #ml :half")
        sender.send("BATCH -r1")
        assert cap.saw(r"BATCH \+ml\d+ draft/multiline #ml")
        assert cap.saw(r"^@batch=ml\d+ :snd!.* PRIVMSG #ml :first line")
        assert cap.saw(r"^@batch=ml\d+ :snd!.* PRIVMSG #ml :second ")
        assert cap.saw(r"^@batch=ml\d+;draft/multiline-concat :snd!.* PRIVMSG #ml :half")
        assert cap.saw(r"BATCH -ml\d+")
        assert plain.saw(r"PRIVMSG #ml :first line")
        assert plain.saw(r"PRIVMSG #ml :second half"), "concat fragments are glued for clients without the cap"
        assert sender.saw(r"BATCH \+ml\d+"), "echo-message echoes the batch"


def test_a_multiline_message_is_not_a_flood_but_many_are():
    with Server(cfg={"security": {"flood_max_msgs": 20, "flood_window": 1.0}}) as s:  # the default limit; 24 lines are what we advertise
        caps = ["draft/multiline", "batch", "message-tags"]
        rcpt = s.client("rcpt", caps=caps)
        rcpt.say("JOIN #ml")

        def batch(ref):
            return [f"BATCH +{ref} draft/multiline #ml", *[f"@batch={ref} PRIVMSG #ml :line {i}" for i in range(24)], f"BATCH -{ref}"]

        a = s.client("one", caps=caps)
        a.say("JOIN #ml", 1.2)
        a.send("\r\n".join(batch("a") + ["PING still-here"]))  # and what follows it at once
        assert a.saw("PONG .*still-here"), "one full message"
        assert rcpt.saw("PRIVMSG #ml :line 23")
        time.sleep(3)
        a.send("PING later")
        assert a.saw("PONG .*later")

        b = s.client("many", caps=caps)
        b.say("JOIN #ml", 1.2)
        b.send("\r\n".join(sum((batch(f"b{i}") for i in range(4)), [])))
        assert b.saw("Excess Flood"), "one after another is a flood"
        c = s.client("plain", caps=caps)
        c.say("JOIN #ml", 1.2)
        c.send("\r\n".join(f"PRIVMSG #ml :plain {i}" for i in range(45)))
        assert c.saw("Excess Flood"), "ordinary lines have the ordinary limit"


def test_multiline_limits_and_errors():
    with Server() as s:
        c = s.client("ml1", caps=["draft/multiline", "batch", "message-tags"])
        c.say("JOIN #e")
        c.send("BATCH +x draft/multiline #e")
        for i in range(25):
            c.send(f"@batch=x PRIVMSG #e :l{i}")
        assert c.saw(r"FAIL BATCH MULTILINE_MAX_LINES 24 :")
        c.send("BATCH +y draft/multiline #e")
        c.send("BATCH -y")
        assert c.saw(r"FAIL BATCH MULTILINE_INVALID")
        c.send("@batch=nope PRIVMSG #e :x")
        assert c.saw(r"FAIL BATCH INVALID_REFTAG")


def test_read_marker_syncs_account_sessions():
    with Server(cfg=ACC) as s:
        a = s.client("rm1", caps=["draft/read-marker"])
        a.say("REGISTER rmuser password1", 1.5)
        a.say("JOIN #rm")
        b = s.client("rm2", register=False, caps=["draft/read-marker", "sasl"])
        a.drain()
        a.send("MARKREAD #rm")
        assert a.saw(r"MARKREAD #rm timestamp=\*")
        a.send("MARKREAD #rm timestamp=2026-01-02T03:04:05.000Z")
        assert a.saw(r"MARKREAD #rm timestamp=2026-01-02T03:04:05.000Z")
        a.send("MARKREAD #rm timestamp=2025-01-01T00:00:00.000Z")  # older: marker only moves forward
        assert a.saw(r"MARKREAD #rm timestamp=2026-01-02T03:04:05.000Z")
        a.send("MARKREAD #nochan timestamp=2026-01-02T03:04:05.000Z")
        assert a.saw(r"FAIL MARKREAD INVALID_PARAMS")
        anon = s.client("anon", caps=["draft/read-marker"])
        anon.send("MARKREAD #rm")
        assert anon.saw(r"FAIL MARKREAD ACCOUNT_REQUIRED")


def test_read_marker_follows_rename():
    with Server(cfg=ACC) as s:
        a = s.client("rmr", caps=["draft/read-marker", "draft/channel-rename"])
        a.say("REGISTER rmruser password1", 1.5)
        a.say("JOIN #before")
        a.send("MARKREAD #before timestamp=2026-01-02T03:04:05.000Z")
        assert a.saw(r"MARKREAD #before timestamp=2026-01-02T03:04:05.000Z")
        a.say("RENAME #before #after")
        a.send("MARKREAD #after")
        assert a.saw(r"MARKREAD #after timestamp=2026-01-02T03:04:05.000Z")


RCAPS = ["draft/message-redaction", "message-tags", "batch", "draft/chathistory", "echo-message"]


def _msgid(lines, text):
    line = next(l for l in lines if text in l)
    return re.search(r"msgid=([^; ]+)", line).group(1)


def test_redact_own_and_by_chanop():
    with Server() as s:
        op = s.client("rop", caps=RCAPS)
        op.say("JOIN #rd")
        u = s.client("ru", caps=RCAPS)
        u.say("JOIN #rd")
        plain = s.client("rplain")
        plain.say("JOIN #rd")
        mid = _msgid(u.say("PRIVMSG #rd :oops"), "PRIVMSG #rd :oops")
        u.send(f"REDACT #rd {mid} :typo")
        assert op.saw(rf"REDACT #rd {mid} :typo") and u.saw(rf"REDACT #rd {mid}")
        assert not plain.saw(r"REDACT", 0.3)                         # no cap: nothing to show
        h = op.say("CHATHISTORY LATEST #rd * 10", 0.6)
        assert not any(":oops" in l for l in h), h                    # history forgot it
        mid2 = _msgid(op.say("PRIVMSG #rd :op says"), "PRIVMSG #rd :op says")
        assert any("FAIL REDACT REDACT_FORBIDDEN #rd" in l for l in u.say(f"REDACT #rd {mid2}"))
        mid3 = _msgid(u.say("PRIVMSG #rd :spam"), "PRIVMSG #rd :spam")
        op.send(f"REDACT #rd {mid3}")                                 # chanops may redact anyone's
        assert u.saw(rf"REDACT #rd {mid3}")
        assert any("FAIL REDACT UNKNOWN_MSGID #rd nope" in l for l in u.say("REDACT #rd nope"))
        assert any("FAIL REDACT INVALID_TARGET #nochan" in l for l in u.say("REDACT #nochan x"))
