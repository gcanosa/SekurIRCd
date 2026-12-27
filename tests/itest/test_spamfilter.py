"""SPAMFILTER: a rule that is too long is refused, not cut; one that is there already isn't added twice; a multiline message is checked
to its end; DEL keeps the permissions and comments of the filters file."""
import os
from harness import Client, Server

CFG = {"operators": [{"name": "boss", "password": "bosspw", "hosts": ["*@*"]}],
       "spam": {"enabled": True, "filters_enabled": True, "filters_file": "sf.conf", "new_user_period": "0s"}}


def test_spamfilter_rules_and_file():
    s = Server(cfg=CFG); s.auto_services = False
    f = os.path.join(s.dir, "sf.conf")
    with open(f, "w") as fh: fh.write("# my own comment\npc block - \"first\" first_word\n")
    os.chmod(f, 0o640)
    s.start()
    try:
        o = Client(s.port, "boss"); o.send("OPER boss bosspw"); o.expect(" 381 ")
        assert any("regex too long" in l for l in o.say("SPAMFILTER ADD p block - long " + "x" * 300 + "secret"))
        assert any("filter added" in l for l in o.say("SPAMFILTER ADD pc block - dup badword"))
        assert any("already there" in l for l in o.say("SPAMFILTER ADD pc block - dup badword"))
        a, b = Client(s.port, "ann", caps=["batch", "draft/multiline", "message-tags"]), Client(s.port, "bob")
        a.say("JOIN #s"); b.say("JOIN #s"); b.drain(0.2)
        for last, passes in (("badword at the end", False), ("nothing at the end", True)):
            a.send("BATCH +1 draft/multiline #s")
            for i in range(3): a.send(f"@batch=1 PRIVMSG #s :{'filler ' * 40}{i}")
            a.send(f"@batch=1 PRIVMSG #s :{last}"); a.send("BATCH -1")
            assert any(last in l for l in b.drain(0.6)) == passes, last
        assert any("removed" in l for l in o.say("SPAMFILTER DEL 1"))
        with open(f) as fh: assert fh.read() == "# my own comment\npc block - \"dup\" badword\n"
        assert os.stat(f).st_mode & 0o777 == 0o640
    finally:
        s.stop()
