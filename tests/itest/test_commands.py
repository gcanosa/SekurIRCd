"""Channel and user commands answer as other ircds do: words without a ':', mode parameters, bans, and who/whowas/watch."""
from harness import Network, Server


def got(lines, *parts):
    assert any(all(p in l for p in parts) for l in lines), (parts, lines)


def test_text_keeps_every_word_without_a_colon():
    with Server() as s:
        op, al, bo = s.client("op"), s.client("al"), s.client("bo")
        op.say("JOIN #c")
        for c in (al, bo):
            c.say("JOIN #c")
        op.send("TOPIC #c two words")
        assert al.saw(r" TOPIC #c :two words$")
        al.send("PRIVMSG #c hello there :-) you")
        assert op.saw(r" PRIVMSG #c :hello there -\) you$")
        al.send("NOTICE op,bo a b c")
        assert op.saw(r" NOTICE op :a b c$") and bo.saw(r" NOTICE bo :a b c$")
        bo.say("AWAY gone out now")
        got(al.say("PRIVMSG bo :yo"), " 301 al bo :gone out now")
        al.say("SETNAME New Real Name")
        got(op.say("WHOIS al"), " 311 op al ", ":New Real Name")
        got(al.say("SETNAME :"), " 461 al SETNAME ")
        op.send("KICK #c al get out now")
        assert al.saw(r" KICK #c al :get out now$")
        bo.send("PART #c no colon here")
        assert op.saw(r" PART #c :no colon here$")
        bo.say("JOIN #c")
        bo.send("QUIT leaving you all")
        assert op.saw(r" QUIT :Quit: leaving you all$")


def test_minus_k_with_other_modes_crosses_links():
    """-k went out with no parameter, so another server read "-ko bob" as key "bob" and kept bob's op."""
    with Network() as n:
        n.add("hub"); n.add("leaf", parent="hub"); n.start()
        op, bob, far = n.client("hub", "op"), n.client("hub", "bob"), n.client("leaf", "far")
        op.say("JOIN #c"); bob.say("JOIN #c"); far.say("JOIN #c")
        op.say("MODE #c +ko sekrit bob")
        far.drain(0.3)
        op.send("MODE #c -ko * bob")
        assert far.saw(r" MODE #c -ko \* bob$"), far.lines[-3:]
        assert op.saw(r" MODE #c -ko \* bob$")
        got(far.say("NAMES #c"), " 353 far = #c :", " bob")
        assert not any("@bob" in l for l in far.say("NAMES #c"))


def test_bad_mode_parameters_are_answered():
    with Server() as s:
        op, al = s.client("op"), s.client("al")
        op.say("JOIN #c"); al.say("JOIN #c")
        for bad, letter in (("+k a,b", "k"), ("+k ::x", "k"), ("+k " + "x" * 64, "k"), ("+l abc", "l"), ("+l 0", "l"),
                            ("+f junk", "f"), ("+j 5", "j"), ("+o", "o"), ("+k", "k"), ("+b ~zz:joe", "b"), ("+b ~m:~zz:joe", "b")):
            r = op.say("MODE #c " + bad, 0.15)
            got(r, f" 696 op #c {letter} ")
            assert not any(" MODE #c " in l for l in r), r
        got(op.say("MODE #c +b ~zz:joe"), " 696 op #c b ~zz:joe :Unknown extended ban type")
        assert len(op.say("MODE #c +" + "o" * 200)) == 1, "one answer, however many letters"
        for good in ("~a:joe", "~quiet:~account:joe", "~t:5:x!*@*", "~f:#d:x!*@*", "~z", "~S:ab"):
            got(op.say("MODE #c +b " + good, 0.15), " MODE #c +b ~")
        got(op.say("MODE #c +b ~joe@host.x", 0.15), " MODE #c +b *!~joe@host.x")  # an unconfirmed ident, not an extban
        r = op.say("MODE #c bebb")
        assert len([l for l in r if " 368 " in l]) == 1 and len([l for l in r if " 349 " in l]) == 1, r
        got(op.say("MODE op +iX"), " 501 op ")
        got(op.say("MODE nosuch"), " 401 op nosuch ")


def test_voice_talks_through_a_ban_and_a_banned_nick_cannot_change():
    with Server() as s:
        op, al = s.client("op"), s.client("al")
        op.say("JOIN #c"); al.say("JOIN #c")
        op.say("MODE #c +b al!*@*")
        got(al.say("PRIVMSG #c :x"), " 404 al #c ")
        got(al.say("NICK al2"), " 447 al #c ")
        op.say("MODE #c +v al")
        al.send("PRIVMSG #c :voiced")
        assert op.saw(r" PRIVMSG #c :voiced$")
        got(al.say("NICK al2"), " NICK :al2")


def test_who_whowas_and_server_queries():
    with Network() as n:
        n.add("hub"); n.add("leaf", parent="hub"); n.start()
        a, far = n.client("hub", "al"), n.client("leaf", "far")
        a.say("JOIN #c"); far.say("JOIN #c"); far.say("JOIN #s"); far.say("MODE #s +s")
        r = a.say("WHO #c")
        got(r, " 352 al #c ", " far H :1 "); got(r, " 352 al #c ", " al H@ :0 ")
        got(a.say("WHO #c %nd"), " 354 al far 1")
        assert [l.replace("#s", "#x") for l in a.say("WHO #s")] == a.say("WHO #x"), "a secret channel looks like none"
        far.say("NICK far2"); far.say("NICK far3")
        got(a.say("WHOWAS far"), " 314 al far "); got(a.say("WHOWAS far2"), " 314 al far2 ")
        got(a.say("WHOWAS far"), " 312 al far leaf.test.net :")
        a.say("NICK al2")
        got(far.say("WHOWAS al"), " 314 far3 al ")
        for c in ("TIME", "VERSION", "ADMIN", "INFO", "MOTD"):
            r = a.say(c + " nosuch.net", 0.15)
            assert len(r) == 1 and " 402 al2 nosuch.net " in r[0], r
        got(a.say("TIME leaf.test.net"), ":leaf.test.net 391 ")
        got(a.say("TIME hub.*"), ":hub.test.net 391 ")
        for mask, names in (("hub.*", ["hub.test.net"]), ("nosuch*", []), ("hub.test.net *", ["hub.test.net", "leaf.test.net"])):
            r = a.say(f"LINKS {mask}")
            assert sorted(l.split()[3] for l in r if " 364 " in l) == names, r
            got(r, f" 365 al2 {mask.split()[-1]} :")


def test_help_explains_every_mode():
    """HELPOP is HELP, and its topics have a line for each letter the server advertises (004, EXTBAN=)."""
    with Server() as s:
        a = s.client("al")
        welcome = a.lines + a.drain()
        umodes, cmodes = next(l for l in welcome if " 004 " in l).split()[5:7]
        extbans = next(l for l in welcome if " EXTBAN=" in l).split("EXTBAN=~,")[1].split()[0]

        def texts(line, topic):
            r = a.say(line)
            assert all(len(l.encode()) <= 510 for l in r), [l for l in r if len(l.encode()) > 510]
            assert f" 704 al {topic} :" in r[0] and f" 706 al {topic} :" in r[-1], r
            return [l.split(" :", 1)[1] for l in r[1:-1]]

        def letters(lines, sign):
            return sorted(l[1] for l in lines if l[0] == sign)

        assert letters(texts("HELPOP CHMODES", "CHMODES"), "+") == sorted(cmodes)
        assert letters(texts("HELPOP ?umodes", "umodes"), "+") == sorted(umodes)
        assert letters(texts("HELP EXTBANS", "EXTBANS"), "~") == sorted(extbans)
        general = texts("HELP", "*")
        assert texts("HELPOP", "*") == texts("HELPOP ?", "*") == general and any("CHMODES" in l for l in general)
        assert texts("HELP HELPOP", "HELPOP") == texts("HELPOP HELP", "HELP")
        assert any("BotServ" in l for l in texts("HELP NS", "NS"))
        got(a.say("HELPOP nosuch"), " 524 al nosuch ")
        a.say("JOIN #c")
        got(a.say("MODE #c +b ~t:60:~m:~a:alice"), " MODE #c +b ~t:60:~m:~a:alice")  # the example in HELP EXTBANS


def test_small_answers():
    with Server() as s:
        a, b = s.client("al"), s.client("bo")
        b.drain()
        got(a.say("PRIVMSG bo :"), " 412 al ")
        assert not b.drain(0.2)
        got(a.say("PING tok irc.test.net"), " PONG irc.test.net :tok")
        got(a.say("NAMES :"), " 366 al * "); got(a.say("WHOIS :"), " 431 al ")
        got(a.say("PASS x"), " 462 al ")
        got(a.say("PART #none"), " 403 al #none ")
        a.say("JOIN #c")
        got(a.say("KICK #c nosuch"), " 401 al nosuch ")
        a.say("WATCH +bo +ghost"); b.say("WATCH +al")
        r = a.say("WATCH l")
        got(r, " 604 al bo "); got(r, " 607 al :End of WATCH l"); assert not any(" 605 " in l for l in r), r
        got(a.say("WATCH L"), " 605 al ghost ")
        r = a.say("WATCH S")
        got(r, " 603 al :You have 2 and are on 1 WATCH"); got(r, " 606 al :bo ghost")
        got(a.say("SILENCE +bo"), " SILENCE :+bo!*@*")
        assert a.say("SILENCE +bo -zz") == [], "neither changed anything"
        a.say("ACCEPT bo")
        got(a.say("ACCEPT bo,-zz"), " 457 al bo :"); got(a.say("ACCEPT -zz"), " 458 al zz :")
        b.say("NICK bo2")
        got(a.say("ACCEPT *"), " 281 al bo2")  # the entry is the person, under the nick they have now
        assert not any(" 458 " in l for l in a.say("ACCEPT -bo2")); b.say("NICK bo")
        got(a.say("HELP CS"), "NS <command>"); got(a.say("HELP UNQLINE"), "QLINE")
        got(a.say("SILENCE -bo"), " SILENCE :-bo!*@*")
        for mask, full in (("~bo@127.0.0.1", "*!~bo@127.0.0.1"), ("127.0.0.0/8", "*!*@127.0.0.0/8")):
            got(a.say("SILENCE +" + mask), " SILENCE :+" + full)
            b.say("PRIVMSG al :psst"); assert not any("psst" in l for l in a.drain()), mask
            got(a.say("SILENCE -" + mask), " SILENCE :-" + full)
        b.say("PRIVMSG al :psst"); got(a.drain(), "psst")
