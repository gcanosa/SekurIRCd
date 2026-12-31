import re
import time

from harness import Server, ChanServ

LINK_PW = "svcsecret"


def net(extra=""):
    s = Server(cfg={"links": {"enabled": True, "mode": "hub", "bind": "127.0.0.1", "port": 0}})
    s.cfg["links"]["port"] = s.link_port
    s.cfg["links.peers"] = [{"name": "services.test.net", "password": LINK_PW}]
    return s


def test_register_access_levels_and_owner_prefix():
    s = net()
    with s:
        with ChanServ(s, s.link_port, password=LINK_PW):
            f = s.client("fnd")
            f.say("JOIN #rk")
            f.say("PRIVMSG ChanServ :REGISTER #rk pw12345", 1.2)
            f.say("PRIVMSG ChanServ :JOIN #rk pw12345", 1.0)
            r = f.say("PRIVMSG ChanServ :ACCESS #rk ADD *!*@127.0.0.1 q pw12345", 1.0)
            assert any("now has q access" in l for l in r), r
            v = s.client("vip")
            v.say("JOIN #rk", 1.2)
            names = " ".join(f.say("NAMES #rk"))
            assert "~vip" in names, names  # ACCESS q auto-grants owner; the channel creator keeps @
            assert "@fnd" in names, names


def test_admin_owner_commands_and_founder_mode():
    s = net()
    with s:
        with ChanServ(s, s.link_port, password=LINK_PW, extra='founder_mode = "q"'):
            f = s.client("fnd")
            f.say("JOIN #fm")
            f.say("PRIVMSG ChanServ :REGISTER #fm pw12345", 1.2)
            f.say("PRIVMSG ChanServ :IDENTIFY #fm pw12345", 1.0)
            assert "~fnd" in " ".join(f.say("NAMES #fm"))
            u = s.client("usr")
            u.say("JOIN #fm")
            f.say("PRIVMSG ChanServ :ADMIN #fm usr pw12345", 1.0)
            assert "&usr" in " ".join(f.say("NAMES #fm"))
            f.say("PRIVMSG ChanServ :DEADMIN #fm usr pw12345", 1.0)
            assert "&usr" not in " ".join(f.say("NAMES #fm"))


def test_akick_dedupe_and_access_case_insensitive():
    s = net()
    with s:
        with ChanServ(s, s.link_port, password=LINK_PW):
            f = s.client("fnd")
            f.say("JOIN #ak")
            f.say("PRIVMSG ChanServ :REGISTER #ak pw12345", 1.2)
            r1 = f.say("PRIVMSG ChanServ :AKICK #ak ADD bad!*@x.y pw12345", 1.0)
            r2 = f.say("PRIVMSG ChanServ :AKICK #ak ADD BAD!*@x.y pw12345", 1.0)
            assert any("added" in l for l in r1) and any("already" in l for l in r2), (r1, r2)


def test_recreated_registered_channel_gets_r_back():
    s = net()
    with s:
        with ChanServ(s, s.link_port, password=LINK_PW):
            f = s.client("fnd")
            f.say("JOIN #rn")
            f.say("PRIVMSG ChanServ :REGISTER #rn pw12345", 1.2)
            f.say("PART #rn", 0.5)  # channel dies, +r is gone
            f.say("JOIN #rn", 1.2)  # recreated: ChanServ must reassert +r
            r = " ".join(f.say("MODE #rn"))
            assert re.search(r"324 fnd #rn \+\w*r", r), r


def test_recreated_channel_creator_loses_op_unless_authorized():
    s = net()
    with s:
        with ChanServ(s, s.link_port, password=LINK_PW):
            f = s.client("fnd")
            f.say("JOIN #so")
            f.say("PRIVMSG ChanServ :REGISTER #so pw12345", 1.2)
            f.say("PART #so", 0.5)
            x = s.client("intruder")
            x.say("JOIN #so", 1.5)  # recreated by someone with no access: ChanServ strips the creator op
            names = " ".join(x.say("NAMES #so"))
            assert "@intruder" not in names and "intruder" in names, names


def test_services_reconnect_strips_unearned_ops():
    s = net()
    with s:
        cs = ChanServ(s, s.link_port, password=LINK_PW)
        cs.start()
        f = s.client("fnd")
        f.say("JOIN #sr")
        f.say("PRIVMSG ChanServ :REGISTER #sr pw12345", 1.2)
        f.say("PART #sr", 0.5)
        cs.proc.terminate(); cs.proc.wait()
        x = s.client("intruder")
        x.say("JOIN #sr", 1.0)  # services are down: creator keeps @
        assert "@intruder" in " ".join(x.say("NAMES #sr"))
        cs.start()
        assert "@intruder" not in " ".join(x.say("NAMES #sr", 1.5))
        assert re.search(r"324 intruder #sr \+\w*r", " ".join(x.say("MODE #sr")))
        cs.stop()


def test_access_change_applies_to_members_already_in_channel():
    s = net()
    with s:
        with ChanServ(s, s.link_port, password=LINK_PW):
            f = s.client("fnd")
            f.say("JOIN #live")
            f.say("PRIVMSG ChanServ :REGISTER #live pw12345", 1.2)
            u = s.client("usr")
            u.say("JOIN #live", 0.5)
            f.say("PRIVMSG ChanServ :ACCESS #live ADD usr!*@127.0.0.1 v pw12345", 1.0)
            assert "+usr" in " ".join(f.say("NAMES #live")), "ADD did not voice a present member"
            f.say("PRIVMSG ChanServ :ACCESS #live ADD usr!*@127.0.0.1 o pw12345", 1.0)
            names = " ".join(f.say("NAMES #live"))
            assert "@usr" in names and "+usr" not in names, names  # upgraded, the voice ChanServ gave is taken back
            f.say("PRIVMSG ChanServ :ACCESS #live DEL usr!*@127.0.0.1 pw12345", 1.0)
            names = " ".join(f.say("NAMES #live"))
            assert "@usr" not in names and "+usr" not in names, names
            assert "@fnd" in names, names  # the channel creator's own op is untouched


def _reg(s, chan):
    f = s.client("fnd")
    f.say(f"JOIN {chan}")
    f.say(f"PRIVMSG ChanServ :REGISTER {chan} pw12345", 1.2)  # no ChanServ JOIN: the settings below must guard on their own
    return f


def test_topiclock_reverts_other_topics_and_takes_the_live_one():
    s = net()
    with s:
        with ChanServ(s, s.link_port, password=LINK_PW):
            f = _reg(s, "#tl")
            f.say("TOPIC #tl :the original", 0.3)
            f.say("PRIVMSG ChanServ :TOPICLOCK #tl ON pw12345", 1.2)
            f.say("TOPIC #tl :vandalised", 1.0)
            assert "the original" in " ".join(f.say("TOPIC #tl")), "a /TOPIC under TOPICLOCK is put back"
            f.say("PRIVMSG ChanServ :TOPIC #tl new official pw12345", 1.0)
            f.say("TOPIC #tl :vandalised again", 1.0)
            assert "new official" in " ".join(f.say("TOPIC #tl")), "ChanServ TOPIC moves the lock"



def test_topicappend_prepend_swap():
    s = net()
    with s:
        with ChanServ(s, s.link_port, password=LINK_PW):
            f = _reg(s, "#tp")
            topic = lambda: " ".join(l for l in f.say("TOPIC #tp") if " 332 " in l)
            f.say("PRIVMSG ChanServ :TOPICAPPEND #tp first pw12345", 1.0)
            assert topic().endswith(":first"), "append onto an empty topic is just the text"
            f.say("PRIVMSG ChanServ :TOPICAPPEND #tp news here pw12345", 1.0)
            f.say("PRIVMSG ChanServ :TOPICPREPEND #tp Welcome pw12345", 1.0)
            assert topic().endswith(":Welcome | first | news here"), topic()
            f.say("PRIVMSG ChanServ :TOPICSWAP #tp news here:no news pw12345", 1.0)
            assert topic().endswith(":Welcome | first | no news"), topic()
            r = " ".join(f.say("PRIVMSG ChanServ :TOPICSWAP #tp nothere:x pw12345", 1.0))
            assert "isn't in the topic" in r, r
            r = " ".join(f.say("PRIVMSG ChanServ :TOPICAPPEND #tp %s pw12345" % ("x" * 290), 1.0))
            assert "the limit is 307" in r, r
            f.say("PRIVMSG ChanServ :TOPIC #tp %s pw12345" % ("y" * 306 + "\u20ac"), 1.0)
            assert topic().endswith(":" + "y" * 306), "as long as /TOPIC takes it, without half a character: " + topic()
            f.say("PRIVMSG ChanServ :TOPIC #tp Welcome | first | no news pw12345", 1.0)
            s.client("stranger").say("PRIVMSG ChanServ :TOPICAPPEND #tp x wrongpw", 1.0)
            assert topic().endswith(":Welcome | first | no news"), "a bad password changes nothing"

def test_mlock_enforced_without_guard_join():
    s = net()
    with s:
        with ChanServ(s, s.link_port, password=LINK_PW):
            f = _reg(s, "#ml")
            f.say("PRIVMSG ChanServ :SET #ml MLOCK +nt pw12345", 1.2)
            f.say("MODE #ml -n", 1.0)
            modes = " ".join(l for l in f.say("MODE #ml") if " 324 " in l)
            assert "n" in modes.split(" #ml ")[-1], modes


def test_akick_restricted_secureops_hit_present_members():
    s = net()
    with s:
        with ChanServ(s, s.link_port, password=LINK_PW):
            f = _reg(s, "#pm")
            f.say("PRIVMSG ChanServ :SET #pm SECUREOPS OFF pw12345", 1.0)  # on by default; turned back on below
            b = s.client("bad")
            b.say("JOIN #pm", 0.4)
            f.say("PRIVMSG ChanServ :AKICK #pm ADD bad!*@127.0.0.1 pw12345", 1.2)
            assert "bad" not in " ".join(f.say("NAMES #pm")), "AKICK ADD kicks a matching member"
            o = s.client("opd")
            o.say("JOIN #pm", 0.4)
            f.say("MODE #pm +o opd", 0.4)
            n = s.client("nobody")
            n.say("JOIN #pm", 0.4)
            f.say("PRIVMSG ChanServ :ACCESS #pm ADD fnd!*@127.0.0.1 o pw12345", 1.0)
            f.say("PRIVMSG ChanServ :SET #pm RESTRICTED ON pw12345", 1.2)
            names = " ".join(f.say("NAMES #pm"))
            assert "nobody" not in names, names       # not on the list: kicked now
            assert "opd" in names and "@fnd" in names, names  # current ops are left in
            f.say("PRIVMSG ChanServ :SET #pm SECUREOPS ON pw12345", 1.2)
            names = " ".join(f.say("NAMES #pm"))
            assert "@opd" not in names and "@fnd" in names, names  # an op ChanServ didn't grant loses it now


def test_drop_reregister_and_reload_keep_the_index_in_step():
    s = net()
    with s:
        cs = ChanServ(s, s.link_port, password=LINK_PW)
        with cs:
            f = s.client("fnd")
            f.say("JOIN #dx")
            f.say("PRIVMSG ChanServ :REGISTER #dx pw12345", 1.2)
            r = f.say("PRIVMSG ChanServ :DROP #DX pw12345", 1.0)  # casefolded lookup
            assert any("dropped" in l for l in r), r
            r = f.say("PRIVMSG ChanServ :INFO #dx", 1.0)
            assert any("isn't registered" in l for l in r), r
            f.say("PRIVMSG ChanServ :REGISTER #dx newpw123", 1.2)
            cs.proc.terminate()  # flushes the store; a fresh process must find #dx through the rebuilt index
            cs.proc.wait(5)
            cs.start()
            time.sleep(1.0)  # relink (NickServ is off, so wait_services has nothing to probe)
            r = f.say("PRIVMSG ChanServ :INFO #dx", 1.0)
            assert any("#dx" in l and "isn't" not in l for l in r), r
            r = f.say("PRIVMSG ChanServ :IDENTIFY #dx newpw123", 1.0)
            assert any("Password correct" in l for l in r), r


def test_rename_onto_registered_channel_goes_through_chanserv():
    s = net()
    with s:
        with ChanServ(s, s.link_port, password=LINK_PW):
            f = s.client("fnd")
            f.say("JOIN #rr")
            f.say("PRIVMSG ChanServ :REGISTER #rr pw12345", 1.2)
            f.say("PART #rr", 0.5)  # registered, now empty
            x = s.client("intruder", caps=["draft/channel-rename"])
            x.say("JOIN #tmp")
            x.say("RENAME #tmp #rr :mine now", 1.5)  # used to skip ChanServ entirely: no +r, op kept
            assert re.search(r"324 intruder #rr \+\w*r", " ".join(x.say("MODE #rr"))), "renamed-onto registered name lost +r"
            names = " ".join(x.say("NAMES #rr"))
            assert "@intruder" not in names and "intruder" in names, names


def test_access_granted_on_login_after_join():
    """ACCESS by account: logging in after joining still gets the mode, no rejoin needed."""
    from test_accounts import register
    from test_accounts2 import ns
    with Server(cfg={"accounts": {"enabled": True, "store_file": "acc.json"}}) as s:
        register(s, "acctmaker", "hopacct", "hoppass123").send("QUIT")
        f = s.client("fnd")
        f.say("PRIVMSG NickServ :REGISTER founderpw", 1.2)  # REGISTER needs an account
        f.say("JOIN #late")
        f.say("PRIVMSG ChanServ :REGISTER #late pw12345", 1.2)
        f.say("PRIVMSG ChanServ :ACCESS #late ADD =hopacct h pw12345", 1.0)
        h = s.client("hopper")
        h.say("JOIN #late", 1.0)
        assert "%hopper" not in " ".join(f.say("NAMES #late"))
        assert any("identified" in l for l in ns(h, "IDENTIFY hopacct hoppass123", 2.0))
        assert "%hopper" in " ".join(f.say("NAMES #late", 1.0))
