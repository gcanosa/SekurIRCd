"""Behaviour popular clients depend on (irssi/WeeChat/HexChat usernames, gamja/Kiwi cap requests, MONITOR lists)."""
import re
from harness import Server

ALL_CAPS = ("away-notify multi-prefix userhost-in-names setname chghost account-notify extended-join echo-message "
            "message-tags server-time account-tag invite-notify standard-replies cap-notify batch labeled-response "
            "draft/no-implicit-names draft/pre-away extended-monitor draft/channel-rename draft/multiline "
            "draft/read-marker draft/chathistory draft/message-redaction").split()


def test_os_style_username_is_sanitised_not_refused():
    with Server() as s:
        c = s.client("dotty", user="john.doe")
        assert any("johndoe" in l for l in c.say("WHOIS dotty")), "dots are dropped, connection survives"


def test_one_long_cap_req_is_acked():
    with Server() as s:
        c = s.client("capall", register=False)
        c.send("CAP LS 302")
        c.send("CAP REQ :" + " ".join(ALL_CAPS))
        assert c.saw(r"CAP \* ACK :away-notify .*draft/chathistory"), "a ~360-byte REQ must not be NAKed"


def test_monitor_lists_split_instead_of_truncating():
    with Server() as s:
        c = s.client("mon")
        nicks = [f"watched_nick_{i:03d}" for i in range(100)]
        c.drain()
        for i in range(0, 100, 25):  # 25 per line keeps each MONITOR + under 512 bytes
            c.send("MONITOR + " + ",".join(nicks[i:i + 25]))
        c.drain(0.5)
        got = []
        for l in c.say("MONITOR L", 0.5):
            if " 732 " in l:
                assert len(l) <= 512
                got += l.split(" :", 1)[1].split(",")
        assert got == nicks, f"{len(got)} of 100"


def test_join_zero_parts_everything():
    with Server() as s:
        c = s.client("jz")
        c.say("JOIN #a,#b,#c")
        out = c.say("JOIN 0")
        assert sum(" PART #" in l for l in out) == 3, out


def test_statusmsg_is_echoed():
    with Server() as s:
        op = s.client("sop", caps=["echo-message"])
        op.say("JOIN #st")
        op.drain()
        op.send("PRIVMSG @#st :ops only")
        assert op.saw(r":sop!.* PRIVMSG @#st :ops only")


def test_statusmsg_with_several_prefixes_goes_to_the_lowest_rank():
    with Server() as s:
        op, voiced, plain = s.client("mop"), s.client("mvo"), s.client("mpl")
        for c in (op, voiced, plain):
            c.say("JOIN #st")
        op.say("MODE #st +v mvo")
        for c in (op, voiced, plain):
            c.drain()
        op.send("NOTICE @+#st :ops and voices")
        assert voiced.saw(r":mop!.* NOTICE \+#st :ops and voices")
        assert not any("ops and voices" in l for l in plain.drain(0.3))
        voiced.send("PRIVMSG +@#st :either order")
        assert op.saw(r":mvo!.* PRIVMSG \+#st :either order")


def test_labeled_chathistory_keeps_one_batch_tag_per_line():
    with Server() as s:
        c = s.client("lab", caps=["batch", "labeled-response", "message-tags", "draft/chathistory"])
        c.say("JOIN #lh")
        c.say("PRIVMSG #lh :one")
        c.say("PRIVMSG #lh :two")
        out = c.say("@label=L1 CHATHISTORY LATEST #lh * 10", 0.6)
        tagged = [l for l in out if " PRIVMSG #lh " in l]
        assert len(tagged) == 2, out
        assert all(l.split(" ", 1)[0].count("batch=") == 1 for l in tagged), tagged
        assert any(l.startswith("@label=L1") and " BATCH +" in l for l in out), out


ACC = {"accounts": {"enabled": True, "store_file": "acc.json"}}


def whos(c, cmd):
    """Which of the two users under test a WHO reply lists (the nick column)."""
    return {l.split()[7] for l in c.say(cmd, 0.4) if " 352 " in l} & {"visible1", "hidden1"}


def test_who_mask_and_invisible_users():
    with Server() as s:
        vis, inv = s.client("visible1"), s.client("hidden1")
        inv.say("MODE hidden1 +i")
        vis.say("JOIN #w")
        inv.say("JOIN #w")
        out = s.client("outsider")
        assert whos(out, "WHO *1") == {"visible1"}, "a mask skips +i users you share no channel with"
        assert whos(out, "WHO #w") == {"visible1"}, "so does WHO #chan from outside"
        assert whos(out, "WHO hidden1") == {"hidden1"}, "an exact nick still answers"
        assert whos(vis, "WHO *1") == {"visible1", "hidden1"}, "sharing a channel makes +i users visible"
        assert whos(out, "WHO * o") == set(), "o: opers only"
        names = lambda c: " ".join(l for l in c.say("NAMES #w") if " 353 " in l)
        assert "visible1" in names(out) and "hidden1" not in names(out), "NAMES from outside hides them too"
        assert "hidden1" in names(vis) and "hidden1" in names(inv)


def test_pass_logs_into_an_account():
    with Server(cfg=ACC) as s:
        s.client("owner").say("REGISTER passacct password1", 1.5)
        # many at once, so that some still wait for services at the next one-second tick, which took them for lost
        many = [s.client(f"pt{i}", register=False) for i in range(16)]
        for i, c in enumerate(many):
            c.sock.sendall(f"PASS passacct:password1\r\nNICK pt{i}\r\nUSER pt{i} 0 * :x\r\n".encode())
        got = []
        for _ in range(12):
            got += [l for c in many for l in c.drain(0.05)]
            if len([l for l in got if " 001 " in l]) == 16:
                break
        assert len([l for l in got if " 900 " in l]) == 16 and not any("timed out" in l for l in got), got
        good = s.client("pa1", extra=["PASS passacct:password1"])
        assert any(" 330 " in l and "passacct" in l for l in good.say("WHOIS pa1")), "PASS account:password logs in"
        bad = s.client("pa2", extra=["PASS passacct:wrong"])
        assert not any(" 330 " in l for l in bad.say("WHOIS pa2", 0.5)), "a wrong PASS still connects, unidentified"


def test_cap_list_shows_sasl_and_bad_subcommands_are_answered():
    with Server(cfg=ACC) as s:
        c = s.client("cl1", register=False)
        assert any(" 461 * PASS " in l for l in c.say("PASS", 0.3))
        assert any(" 410 * FOO :" in l for l in c.say("CAP FOO", 0.3))
        assert any(" ACK :sasl draft/account-registration" in l for l in c.say("CAP REQ :sasl draft/account-registration", 0.3))
        assert any(l.endswith(" LIST :draft/account-registration sasl") for l in c.say("CAP LIST", 0.3))
        c.send("CAP END")
        c.send("NICK cl1")
        c.send("USER cl1 0 * :x")
        c.expect(" 001 ")
        d = s.client("cl2", register=False)
        d.send("CAP LIST")  # only asks: it must not hold the registration
        d.send("NICK cl2")
        d.send("USER cl2 0 * :x")
        d.expect(" 001 ")
        r = d.say("REGISTER cl2 * :abc", 1.5)
        assert any("6-199" in l for l in r), r
        d.say("CAP REQ :standard-replies")
        assert any("FAIL REGISTER TEMPORARILY_UNAVAILABLE cl2 :" in l for l in d.say("REGISTER cl2 * :abcdefgh", 0.5))


def test_rename_keeps_history():
    with Server() as s:
        c = s.client("rh", caps=["batch", "draft/chathistory", "message-tags", "draft/channel-rename"])
        c.say("JOIN #oldname")
        c.say("PRIVMSG #oldname :before the rename")
        c.say("RENAME #oldname #newname")
        out = c.say("CHATHISTORY LATEST #newname * 10", 0.6)
        assert any("PRIVMSG #newname :before the rename" in l for l in out), out


def test_cap_notify_values_only_for_302():
    with Server(cfg={"accounts": {"enabled": True, "store_file": "acc.json"}}) as s:
        new = s.client("cn302", caps=["cap-notify"])  # harness sends CAP LS 302
        old = s.client("cn301", register=False)
        old.send("CAP LS")
        old.send("CAP REQ :cap-notify")
        old.send("CAP END")
        old.send("NICK cn301")
        old.send("USER cn301 0 * :x")
        old.expect(" 001 ")
        s.services.stop()  # account services leave the network: sasl goes away...
        assert new.saw(r"CAP cn302 DEL :draft/account-registration sasl", 3)
        assert old.saw(r"CAP cn301 DEL :draft/account-registration sasl", 1)
        s._start_services()  # ...and comes back with them, values only for 302
        assert new.saw(r"CAP cn302 NEW :draft/account-registration=custom-account-name,min-password-length=6,max-password-length=199 sasl=PLAIN,SCRAM-SHA-256", 3)
        assert old.saw(r"CAP cn301 NEW :draft/account-registration sasl$", 1)


def test_privmsg_to_several_targets():
    with Server() as s:
        a, b, c = s.client("mta"), s.client("mtb"), s.client("mtc")
        c.say("JOIN #mt")
        a.say("JOIN #mt")
        r = a.say("PRIVMSG mtb,#mt,MTB,nobody :hi all", 0.5)
        assert b.saw(r"PRIVMSG mtb :hi all") and c.saw(r"PRIVMSG #mt :hi all")
        assert not b.saw(r"hi all", 0.3)                       # the repeat (MTB) was dropped
        assert any(" 401 mta nobody " in l for l in r), r      # each target answers for itself
        r = a.say("PRIVMSG t1,t2,t3,t4,t5 :x")
        assert any(" 407 mta t5 " in l for l in r), r          # TARGMAX=PRIVMSG:4
        assert "TARGMAX=PRIVMSG:4,NOTICE:4" in " ".join(a.say("VERSION"))  # VERSION repeats the 005 lines


def test_whois_real_address_is_in_the_form_clients_parse():
    """irc-framework (The Lounge, KiwiIRC) reads 378 with this pattern and silently drops any other wording."""
    form = re.compile(r".*@([^ ]+) ([^ ]+).*$")
    with Server(cfg={"operators": [{"name": "boss", "password": "bosspw", "hosts": ["*@*"], "privileges": ["all"]}],
                     "security": {"host_masking": True}}) as s:
        boss, vic, other = s.client("boss"), s.client("vic"), s.client("other")
        boss.say("OPER boss bosspw", 0.8)
        for line in ("WHOIS vic", "WHOIS vic vic"):
            got = [l for l in boss.say(line) if " 378 " in l]
            assert len(got) == 1, got
            m = form.match(got[0].split(" :", 1)[1])
            assert m and m.group(2) == "127.0.0.1", got
        assert any(" 378 vic vic " in l for l in vic.say("WHOIS vic")), "you see your own"
        assert not any(" 378 " in l for l in other.say("WHOIS vic")), "others don't"
