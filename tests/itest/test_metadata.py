"""Avatars, i.e. IRCv3 draft/metadata-2 with the one key `avatar`: off by default, set/get/list/clear, pushed to
subscribers on SUB, JOIN and MONITOR, relayed over links (through a server that has it off too), kept by always-on
sessions, removable by opers, and switched on and off by /REHASH."""
import time
from harness import Network, Server
from test_accounts2 import ACC, ns
from test_alwayson import register, sasl_connect

OPERS = {"operators": [{"name": "boss", "password": "bosspw", "hosts": ["*@*"]}]}
ON = {**OPERS, "metadata": {"enabled": True}}
CAPS = ["batch", "draft/metadata-2"]
URL = "https://example.com/a.png"


def sub(c):
    r = c.say("METADATA * SUB avatar")
    assert any(f" 770 {c.nick} avatar" in l for l in r), r
    return r


def test_off_by_default():
    with Server(cfg=OPERS) as s:
        c = s.client("alice")
        assert not any("metadata" in l for l in c.say("CAP LS 302")), "offered while off"
        assert any(" NAK " in l for l in c.say("CAP REQ :draft/metadata-2"))
        assert any(" 421 alice METADATA " in l for l in c.say(f"METADATA * SET avatar :{URL}"))


def test_set_get_list_clear():
    with Server(cfg=ON) as s:
        a = s.client("alice", caps=CAPS)
        ls = " ".join(a.say("CAP LS 302"))
        assert "draft/metadata-2=max-keys=1,max-subs=20,max-value-bytes=300" in ls, ls
        r = a.say(f"METADATA * SET avatar :{URL}")
        assert any(l.endswith(f" 761 alice alice avatar * :{URL}") for l in r), r
        b = s.client("bob", caps=CAPS)
        b.drain()
        r = b.say("METADATA alice GET avatar display-name")
        assert " BATCH +" in r[0] and r[0].endswith(" metadata alice") and " BATCH -" in r[-1], r
        assert any(l.startswith("@batch=") and l.endswith(f" 761 bob alice avatar * :{URL}") for l in r), r
        assert any(" 766 bob alice display-name :" in l for l in r), r
        assert any(" 761 bob alice avatar " in l for l in b.say("METADATA alice LIST"))
        plain = s.client("carol", caps=["draft/metadata-2"])  # no batch: no BATCH lines, no tags
        plain.drain()
        r = plain.say("METADATA alice LIST")
        assert len(r) == 1 and r[0].startswith(":") and " 761 " in r[0], r
        r = a.say("METADATA * CLEAR")
        assert any(" 766 alice alice avatar :" in l for l in r), r
        assert any(" 766 bob alice avatar :" in l for l in b.say("METADATA alice GET avatar"))
        assert any("FAIL METADATA KEY_NOT_SET alice avatar" in l for l in a.say("METADATA * SET avatar"))


def test_refusals():
    with Server(cfg=ON) as s:
        a, b = s.client("alice", caps=CAPS), s.client("bob", caps=CAPS)
        a.say("JOIN #m")
        for bad in ("http://example.com/a.png", "javascript:alert(1)", "https://", "https:///x", "https://e.com/a b",
                    'https://e.com/"onerror=x', "https://e.com/" + "a" * 300, "https://e.com/\u00e9"):
            r = a.say(f"METADATA * SET avatar :{bad}", 0.2)
            assert any("FAIL METADATA VALUE_INVALID" in l for l in r), (bad, r)
        for line, want in ((f"METADATA bob SET avatar :{URL}", "KEY_NO_PERMISSION bob avatar"),
                           (f"METADATA #m SET avatar :{URL}", "KEY_NO_PERMISSION #m avatar"),
                           ("METADATA * SET display-name :Al", "KEY_NO_PERMISSION alice display-name"),
                           ("METADATA * SET Bad$Key :x", "KEY_INVALID Bad$Key"),
                           ("METADATA bob CLEAR", "KEY_NO_PERMISSION bob *"),
                           ("METADATA bob SUB avatar", "INVALID_TARGET bob"),
                           ("METADATA nobody GET avatar", "INVALID_TARGET nobody"),
                           ("METADATA * FROB", "SUBCOMMAND_INVALID FROB")):
            r = a.say(line, 0.2)
            assert any("FAIL METADATA " + want in l for l in r), (line, r)
        assert any("INVALID_TARGET #m" in l for l in b.say("METADATA #m SYNC")), "an outsider must not list a channel"
        assert any(" 461 " in l for l in a.say("METADATA * SET"))
        a.say(f"METADATA * SET avatar :{URL}")
        r = a.say(f"METADATA * SET avatar :{URL}?2")
        assert any("FAIL METADATA RATE_LIMITED alice avatar " in l for l in r), r
        assert any(" 761 " in l for l in a.say(f"METADATA * SET avatar :{URL}")), "the same value again is no change"


def test_subscribers_are_told():
    with Server(cfg=ON) as s:
        a, b, c = s.client("alice", caps=CAPS), s.client("bob", caps=CAPS), s.client("carol")
        for x in (a, b, c):
            x.say("JOIN #m")
        sub(b)
        b.drain(), c.drain()
        a.send(f"METADATA * SET avatar :{URL}")
        assert b.saw(rf"^:\S+ METADATA alice avatar \* :{URL}$")
        assert not any("METADATA" in l for l in c.drain()), "a client without the cap must see nothing"

        d = s.client("dave", caps=CAPS)  # joins later: gets what is there, in a batch
        sub(d)
        r = d.say("JOIN #m")
        i = next(i for i, l in enumerate(r) if " 366 " in l)
        assert any("BATCH +" in l and l.endswith(" metadata #m") for l in r[i:]), r
        assert any(l.startswith("@batch=") and l.endswith(f" METADATA alice avatar * :{URL}") for l in r[i:]), r
        d.say("PART #m")
        a.say("PART #m"); b.drain()
        a.send("JOIN #m")  # and those inside get the avatar of whoever joins, after the JOIN
        b.expect(r":alice!\S+ JOIN #m")
        assert b.saw(rf" METADATA alice avatar \* :{URL}")

        m = s.client("mona", caps=CAPS)  # no channel in common, only MONITOR
        sub(m)
        assert any(f" METADATA alice avatar * :{URL}" in l for l in m.say("MONITOR + alice"))
        a.send("METADATA * CLEAR")
        assert m.saw(r" METADATA alice avatar \* :$") and b.saw(r" METADATA alice avatar \* :$")

        b.say("METADATA * UNSUB avatar")
        time.sleep(5.1)  # one change per 5 seconds
        a.send(f"METADATA * SET avatar :{URL}")
        assert m.saw(" METADATA alice avatar ") and not b.saw("METADATA")


def test_subscriptions():
    with Server(cfg=ON) as s:
        a = s.client("alice", caps=CAPS)
        a.say(f"METADATA * SET avatar :{URL}")
        b = s.client("bob", caps=CAPS)
        b.say("JOIN #m"), a.say("JOIN #m")
        assert any(f" METADATA alice avatar * :{URL}" in l for l in sub(b)), "SUB sends what was missed"
        b.say("METADATA * SUB display-name url")
        r = b.say("METADATA * SUBS")
        assert r[0].endswith(" metadata-subs") and [l.split()[-1] for l in r if " 772 " in l] == ["avatar", "display-name", "url"], r
        assert any(" 771 bob url" in l for l in b.say("METADATA * UNSUB url"))
        assert not any(" url" in l for l in b.say("METADATA * SUBS"))
        r = b.say("METADATA * SUB " + " ".join(f"k{i}" for i in range(12))) + b.say("METADATA * SUB " + " ".join(f"j{i}" for i in range(12)))
        assert any("TOO_MANY_SUBS j6" in l for l in r) and sum(" 770 " in l for l in r) == 18, r
        r = b.say("METADATA #m SYNC")
        assert "BATCH +" in r[0] and any(" METADATA alice avatar " in l for l in r) and "BATCH -" in r[-1], r
        b.say("CAP REQ :-draft/metadata-2")
        a.send("METADATA * CLEAR")
        assert not b.saw("METADATA"), "cap dropped: no more notifications"


def test_delayed_join_does_not_leak():
    with Server(cfg=ON) as s:
        op, a, b = s.client("op"), s.client("alice", caps=CAPS), s.client("bob", caps=CAPS)
        op.say("JOIN #m"), op.say("MODE #m +D")
        sub(b), b.say("JOIN #m")
        a.say(f"METADATA * SET avatar :{URL}")
        a.say("JOIN #m")
        assert not any("alice" in l for l in b.drain() + b.say("METADATA #m SYNC")), "a hidden member must stay hidden"
        a.send("PRIVMSG #m :hi")
        b.expect(r":alice!\S+ JOIN #m")
        assert b.saw(rf" METADATA alice avatar \* :{URL}")


def test_links_even_through_a_server_with_it_off():
    n = Network(cfg=OPERS)
    n.add("a", cfg={"metadata": {"enabled": True}})
    n.add("b", parent="a")
    n.add("c", parent="b", cfg={"metadata": {"enabled": True}})
    with n:
        a, c = n.client("a", "alice", caps=CAPS), n.client("c", "carol", caps=CAPS)
        a.say("JOIN #m", 0.4), c.say("JOIN #m", 0.4)
        sub(c), sub(a)
        a.send(f"METADATA * SET avatar :{URL}")
        assert c.saw(rf"^:c.test.net METADATA alice avatar \* :{URL}$", 2)

        n["c"].restart()  # a fresh link: the burst carries it
        n.wait_converged()
        c = n.client("c", "carol", caps=CAPS)
        assert any(f" 761 carol alice avatar * :{URL}" in l for l in c.say("METADATA alice GET avatar", 0.6))

        assert any("KEY_NO_PERMISSION alice" in l for l in c.say("METADATA alice CLEAR"))
        c.say("OPER boss bosspw")
        c.send("METADATA alice CLEAR")  # an oper elsewhere
        assert a.saw(r" METADATA alice avatar \* :$", 2), "the user is told"
        assert c.saw(r" 766 carol alice avatar :", 2), "the oper gets the answer back"
        assert any(" 766 " in l for l in c.say("METADATA alice GET avatar", 0.5))


def test_allowed_extensions():
    with Server(cfg=ON) as s:
        a, b = s.client("alice", caps=CAPS), s.client("bob", caps=CAPS)
        a.say("JOIN #m"), b.say("JOIN #m"), sub(a), sub(b)
        for bad in ("https://e.com/a.svg", "https://e.com/a.pdf", "https://e.com/a.svg?.png", "https://e.com/a"):
            r = a.say(f"METADATA * SET avatar :{bad}", 0.2)
            assert any(l.endswith("FAIL METADATA VALUE_INVALID :the address of an avatar must end in .png, .jpg, .jpeg, .gif or .webp") for l in r), (bad, r)
        assert any(" 761 " in l for l in a.say("METADATA * SET avatar :https://e.com/a.GIF?v=2"))
        assert b.saw(r" METADATA alice avatar \* :https://e.com/a.GIF")
        b.say(f"METADATA * SET avatar :{URL}")

        s.cfg["metadata"] = {"enabled": True, "allowed_extensions": [".png"]}  # a rehash drops what no longer fits, and only that
        s.reload()
        assert a.saw(r" METADATA alice avatar \* :$", 1), "the user is told"
        assert b.saw(r" METADATA alice avatar \* :$", 1), "and so is the channel"
        assert any(" 766 " in l for l in b.say("METADATA alice GET avatar"))
        assert any(f" 761 bob bob avatar * :{URL}" in l for l in b.say("METADATA * GET avatar"))

        s.cfg["metadata"]["allowed_extensions"] = ["p/ng"]  # refused: the old list stays
        s.reload()
        assert "metadata.allowed_extensions: entry 1 is not a file extension" in s.output()
        assert any("must end in .png" in l for l in a.say("METADATA * SET avatar :https://e.com/a.gif"))

        s.cfg["metadata"]["allowed_extensions"] = []  # anything goes
        s.reload()
        time.sleep(5)  # one change per 5 seconds
        assert any(" 761 alice alice avatar * :https://e.com/u/1?v=4" in l for l in a.say("METADATA * SET avatar :https://e.com/u/1?v=4"))


def test_allowed_extensions_are_for_a_servers_own_users():
    n = Network(cfg=OPERS)
    n.add("a", cfg={"metadata": {"enabled": True, "allowed_extensions": []}})
    n.add("b", parent="a", cfg={"metadata": {"enabled": True}})
    with n:
        a, b = n.client("a", "alice", caps=CAPS), n.client("b", "bob", caps=CAPS)
        a.say("JOIN #m", 0.4), b.say("JOIN #m", 0.4), sub(b)
        a.send("METADATA * SET avatar :https://e.com/u/1")
        assert b.saw(r" METADATA alice avatar \* :https://e.com/u/1$", 2)
        n["b"].reload()
        assert any(" 761 bob alice avatar * :https://e.com/u/1" in l for l in b.say("METADATA alice GET avatar")), "a rehash leaves the others' alone"


def test_rehash_on_and_off():
    with Server(cfg=OPERS) as s:
        w = s.client("walt", caps=["batch", "cap-notify"])
        s.cfg["metadata"] = {"enabled": True}
        s.reload()
        assert w.saw(r" CAP walt NEW :draft/metadata-2", 1)
        w.say("CAP REQ :draft/metadata-2")
        sub(w)
        w.say(f"METADATA * SET avatar :{URL}")
        s.cfg["metadata"] = {"enabled": False}
        s.reload()
        assert w.saw(r" CAP walt DEL :draft/metadata-2", 1)
        assert any(" 421 " in l for l in w.say("METADATA * GET avatar"))
        s.cfg["metadata"] = {"enabled": True}
        s.reload()
        assert any(" 766 " in l for l in w.say("METADATA * GET avatar")), "turning it off drops the avatars"


def test_always_on_keeps_it():
    with Server(cfg={**ACC, **ON}) as s:
        a = register(s, "aonick", "aoacct", "password1")
        ns(a, "SET ALWAYS-ON ON")
        a.say(f"METADATA * SET avatar :{URL}")
        a.close()
        time.sleep(0.5)
        s.restart()
        b = s.client("bob", caps=CAPS)
        assert any(f" 761 bob aonick avatar * :{URL}" in l for l in b.say("METADATA aonick GET avatar"))
        a = sasl_connect(s, "aotemp", "aoacct", "password1", caps=CAPS)
        lines = a.drain()
        own = next(i for i, l in enumerate(lines) if l.endswith(f" METADATA aonick avatar * :{URL}"))
        assert own < next(i for i, l in enumerate(lines) if " 376 " in l or " 422 " in l), "own metadata comes before the end of the MOTD"
        a.close()
        s.cfg["metadata"] = {"enabled": True, "allowed_extensions": ["gif"]}  # the list changed while the server was down
        s.write_config()
        s.restart()
        assert any(" 766 " in l for l in s.client("bob", caps=CAPS).say("METADATA aonick GET avatar"))
