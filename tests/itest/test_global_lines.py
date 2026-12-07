"""ZLINE GLOBAL, ELINE GLOBAL and DEFCON GLOBAL: set on one server, held by every linked one, lifted from any."""
import time
from test_netsync import chain, unlinked_pair, link_now


def oper(n, server, nick):
    c = n.client(server, nick)
    c.say("OPER boss bosspw", 0.8)
    return c


def lines(c, cmd):
    return [l for l in c.say(cmd, 0.6) if "-line " in l]  # the listing, not server notices


def test_global_zline_and_eline_reach_every_server_and_lift_from_any():
    with chain() as n:
        a, c = oper(n, "a", "opa"), oper(n, "c", "opc")
        a.say("ZLINE 198.51.100.7 1h local only", 0.5)
        a.say("ZLINE GLOBAL 203.0.113.0/24 1h botnet", 0.5)
        a.say("ELINE GLOBAL 203.0.113.5 1h our bouncer", 0.8)
        held = lines(c, "ZLINE")
        assert any("Z-line 203.0.113.0/24 [global]" in l for l in held), held
        assert any("E-line 203.0.113.5 [global]" in l for l in held), held
        assert not any("198.51.100.7" in l for l in held), "a plain Z-line stays on its server"
        r = c.say("TESTLINE nobody@203.0.113.9", 0.6)
        assert any("Z-line" in l for l in r), r
        c.say("UNZLINE 203.0.113.0/24", 0.5)  # lifted on c: gone everywhere
        c.say("UNELINE 203.0.113.5", 0.8)
        for who in (a, oper(n, "b", "opb")):
            left = lines(who, "ZLINE")
            assert not any("203.0.113" in l for l in left), left
        assert any("198.51.100.7" in l for l in lines(a, "ZLINE")), "the local Z-line is untouched"


def test_a_server_that_links_later_gets_the_global_lines():
    n = unlinked_pair()
    try:
        b = oper(n, "b", "opb")
        b.say("ZLINE GLOBAL 192.0.2.0/24 1h before the link", 0.5)
        link_now(n)
        time.sleep(0.5)
        held = lines(oper(n, "a", "opa"), "ZLINE")
        assert any("192.0.2.0/24 [global]" in l for l in held), held
    finally:
        n.stop()


def test_defcon_global():
    with chain() as n:
        a, b, c = oper(n, "a", "opa"), oper(n, "b", "opb"), oper(n, "c", "opc")  # connected before DEFCON 3 refuses new ones
        a.say("DEFCON 4", 0.5)
        assert any("DEFCON 5" in l for l in c.say("DEFCON", 0.5)), "plain DEFCON stays on its server"
        r = a.say("DEFCON GLOBAL 3 10m", 0.8)
        assert any("on every server" in l for l in r), r
        assert any("DEFCON 3" in l and "until" in l for l in c.say("DEFCON", 0.5))
        assert any("DEFCON 3" in l for l in b.say("DEFCON", 0.5))
        c.say("DEFCON GLOBAL 5", 0.8)
        assert any("DEFCON 5" in l for l in a.say("DEFCON", 0.5)), "lifted from another server"


def test_global_flag_survives_a_restart():
    from harness import Server
    from test_netsync import OPERS
    with Server(cfg={**OPERS, "security": {"klines_file": "klines.json"}}) as s:
        c = s.client("op1")
        c.say("OPER boss bosspw", 0.8)
        c.say("ZLINE GLOBAL 203.0.113.0/24 1h kept", 0.5)
        time.sleep(1.5)  # the klines file is written on the next tick
        s.restart()
        c = s.client("op2")
        c.say("OPER boss bosspw", 0.8)
        assert any("203.0.113.0/24 [global]" in l for l in lines(c, "ZLINE")), "still global after the restart"
