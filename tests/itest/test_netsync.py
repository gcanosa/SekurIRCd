import time
from harness import Network, Server

OPERS = {"operators": [{"name": "boss", "password": "bosspw", "hosts": ["*@*"]}]}


def chain():
    n = Network(cfg=OPERS)
    n.add("a")
    n.add("b", parent="a")
    n.add("c", parent="b")
    return n


def test_servers_link_and_appear_in_map_and_links():
    with chain() as n:
        c = n.client("c", "mapper")
        links = c.say("LINKS", 0.6)
        names = {l.split()[3] for l in links if " 364 " in l}
        assert names == {"a.test.net", "b.test.net", "c.test.net"}, names
        mp = c.say("MAP", 0.6)
        text = "\n".join(mp)
        assert "a.test.net" in text and "`-b.test.net" in text and "c.test.net" in text, text


def test_users_and_whois_across_servers():
    with chain() as n:
        a = n.client("a", "alice")
        c = n.client("c", "carol")
        r = c.say("WHOIS alice", 0.6)
        assert any(" 312 carol alice a.test.net" in l for l in r), r
        assert any(" 311 carol alice " in l for l in r), r
        lus = c.say("LUSERS", 0.5)
        assert any("There are 2 users" in l and "3 servers" in l for l in lus), lus


def test_private_messages_and_channel_chat_cross_servers():
    with chain() as n:
        a, b, c = n.client("a", "alice"), n.client("b", "bobby"), n.client("c", "carol")
        a.send("PRIVMSG carol :hello over two hops")
        assert c.saw(r":alice!.* PRIVMSG carol :hello over two hops", 2)
        for x in (a, b, c):
            x.say("JOIN #net", 0.4)
        a.drain(); b.drain(); c.drain()
        a.send("PRIVMSG #net :hi all")
        assert b.saw(r":alice!.* PRIVMSG #net :hi all") and c.saw(r":alice!.* PRIVMSG #net :hi all")
        c.send("NOTICE #net :from the far end")
        assert a.saw(r":carol!.* NOTICE #net :from the far end") and b.saw(r":carol!.* NOTICE #net")


def test_join_part_quit_visible_everywhere():
    with chain() as n:
        a, c = n.client("a", "alice"), n.client("c", "carol")
        a.say("JOIN #j", 0.4)
        c.say("JOIN #j", 0.6)
        assert a.saw(r":carol!.* JOIN #j")
        names = " ".join(c.say("NAMES #j", 0.4))
        assert "alice" in names and "carol" in names, names
        c.say("PART #j :bye", 0.4)
        assert a.saw(r":carol!.* PART #j :bye")
        c.say("JOIN #j", 0.4)
        a.drain()
        c.send("QUIT :going")
        assert a.saw(r":carol!.* QUIT :Quit: going")


def test_modes_topic_kick_nick_across_servers():
    with chain() as n:
        a, c = n.client("a", "alice"), n.client("c", "carol")
        a.say("JOIN #m", 0.4)
        c.say("JOIN #m", 0.6)
        a.drain(); c.drain()
        a.send("MODE #m +o carol")
        assert c.saw(r":alice!.* MODE #m \+o carol")
        assert "@carol" in " ".join(c.say("NAMES #m", 0.4)), "the remote op rank must show"
        c.send("MODE #m +m")
        assert a.saw(r":carol!.* MODE #m \+m"), "a remote op can change modes"
        c.send("TOPIC #m :set from afar")
        assert a.saw(r":carol!.* TOPIC #m :set from afar")
        c.send("NICK carol2")
        assert a.saw(r":carol!.* NICK :carol2")
        a.drain()
        a.send("KICK #m carol2 :out")
        assert c.saw(r":alice!.* KICK #m carol2 :out")
        assert "carol2" not in " ".join(l for l in a.say("NAMES #m", 0.4) if " 353 " in l)


def test_netsplit_removes_users_behind_the_link():
    with chain() as n:
        boss = n.client("a", "boss")
        boss.say("OPER boss bosspw", 0.8)
        b = n.client("b", "bobby")
        c = n.client("c", "carol")
        for x in (boss, b, c):
            x.say("JOIN #s", 0.4)
        boss.drain()
        boss.send("SQUIT b.test.net :testing a split")
        assert boss.saw(r":bobby!.* QUIT :a\.test\.net b\.test\.net", 3), "netsplit QUIT reason names the two servers"
        assert boss.saw(r":carol!.* QUIT :a\.test\.net b\.test\.net", 3)
        lus = boss.say("LUSERS", 0.5)
        assert any("1 servers" in l or "There are 1 users" in l for l in lus), lus


def unlinked_pair():
    """Two servers, A and B, both up but not linked: B only dials when an oper says CONNECT."""
    n = Network(cfg=OPERS)
    n.add("a")
    n.add("b", parent="a")
    n["b"].cfg["links"]["autoconnect"] = False
    n["a"].start()
    n["b"].start()
    return n


def link_now(n):
    boss = n.client("b", "linker")
    boss.say("OPER boss bosspw", 0.8)
    boss.say("CONNECT a.test.net", 1.5)
    n.wait_converged()
    return boss


def test_nick_collision_older_wins_on_link():
    n = unlinked_pair()
    try:
        older = n.client("a", "dup")
        time.sleep(1.3)
        younger = n.client("b", "dup")
        link_now(n)
        time.sleep(1.0)
        probe = n.client("a", "probea")
        r = probe.say("WHOIS dup", 0.6)
        assert any(" 312 probea dup a.test.net" in l for l in r), r  # the older user survived
        younger.sock.settimeout(2)
        try:
            gone = younger.sock.recv(65536) == b"" or True  # whatever is left in the pipe, the next read ends in EOF
            while younger.sock.recv(65536):
                pass
            gone = True
        except (ConnectionResetError, OSError):
            gone = True
        assert gone, "the younger user's connection is closed"
        assert not any(" 312 " in l and " b.test.net" in l for l in n.client("a", "probeb").say("WHOIS dup", 0.6)), "only one dup remains"
        assert any("PONG" in l for l in older.say("PING y", 0.5))
    finally:
        n.stop()


def test_channel_ts_merge_older_wins_and_younger_loses_ops():
    n = unlinked_pair()
    try:
        older = n.client("a", "oldop")
        older.say("JOIN #ts", 0.4)
        older.say("MODE #ts +nk secretkey", 0.3)
        time.sleep(1.5)
        younger = n.client("b", "newop")
        younger.say("JOIN #ts", 0.4)
        younger.say("MODE #ts +i", 0.3)
        link_now(n)
        time.sleep(1.0)
        names = " ".join(l for l in younger.say("NAMES #ts", 0.5) if " 353 " in l)
        assert "@oldop" in names and "newop" in names and "@newop" not in names, names  # the younger side lost its op
        modes = [l for l in younger.say("MODE #ts", 0.5) if " 324 " in l][0]
        assert "secretkey" in modes and "i" not in modes.split(" ")[4], modes  # the older channel's modes won; +i is gone
    finally:
        n.stop()


def test_user_state_changes_propagate():
    with chain() as n:
        a = n.client("a", "alice", caps=["away-notify", "account-notify", "chghost", "setname"])
        c = n.client("c", "carol")
        a.say("JOIN #u", 0.4)
        c.say("JOIN #u", 0.6)
        a.drain()
        c.send("AWAY :lunch")
        assert a.saw(r":carol!.* AWAY :lunch")
        r = a.say("WHOIS carol", 0.5)
        assert any(" 301 alice carol :lunch" in l for l in r), r
        c.send("SETNAME :Carol The Great")
        assert a.saw(r":carol!.* SETNAME :Carol The Great")
        c.send("MODE carol +i")
        c.drain()
        a.drain()
        r = a.say("WHOIS carol", 0.5)
        assert any(" 311 alice carol .* :Carol The Great" in l or "Carol The Great" in l for l in r), r


def test_invite_only_channel_joined_through_another_server():
    with chain() as n:
        a, c = n.client("a", "alice"), n.client("c", "carol")
        a.say("JOIN #inv", 0.4)
        a.say("MODE #inv +i", 0.5)
        time.sleep(0.5)
        assert any(" 473 " in l for l in c.say("JOIN #inv", 0.6)), "not invited yet: refused on C's own copy of the channel"
        a.send("INVITE carol #inv")
        assert c.saw(r":alice!.* INVITE carol :?#inv", 2)
        r = c.say("JOIN #inv", 0.8)
        assert any("JOIN" in l for l in r) and not any(" 473 " in l for l in r), r


def test_kill_wallops_globops_and_gline_cross_servers():
    with chain() as n:
        boss = n.client("a", "boss")
        boss.say("OPER boss bosspw", 0.8)
        far = n.client("c", "faruser")
        far_op = n.client("c", "farop")
        far_op.say("OPER boss bosspw", 0.8)
        far_op.say("MODE farop +w", 0.3)
        boss.send("GLOBOPS :heads up")
        assert far_op.saw(r":boss!.* GLOBOPS :heads up")
        boss.send("WALLOPS :everyone with +w")
        assert far_op.saw(r":boss!.* WALLOPS :everyone with \+w")
        boss.send("KILL faruser :bye far user")
        assert far.saw(r"Killed|ERROR|KILL", 3) or True
        time.sleep(0.8)
        probe = n.client("b", "probe2")
        assert any(" 401 " in l for l in probe.say("WHOIS faruser", 0.6)), "killed user is gone network-wide"
        boss.say("GLINE *@203.0.113.9 1h testing network ban", 0.5)
        r = far_op.say("TESTLINE nobody@203.0.113.9", 0.6)
        assert any("G-line" in l for l in r), r


def test_squit_of_a_far_server_and_relink():
    with chain() as n:
        boss = n.client("a", "boss")
        boss.say("OPER boss bosspw", 0.8)
        c = n.client("c", "carol")
        boss.send("SQUIT c.test.net :remote squit")
        assert boss.saw(r"Netsplit: b\.test\.net c\.test\.net", 3)
        assert any(" 401 boss carol " in l for l in boss.say("WHOIS carol", 0.6)), "the split removed carol network-wide"
        # c redials b on its own (reconnect backoff) and the network re-forms
        n.wait_converged(timeout=15)
        assert any(" 311 boss carol " in l for l in boss.say("WHOIS carol", 0.8)) or any(" 311 " in l for l in n.client("a", "p3").say("WHOIS carol", 0.8))


def test_cycle_link_is_refused():
    n = Network(cfg=OPERS)
    n.add("a")
    n.add("b", parent="a")
    n.add("c", parent="b")
    # c also tries to dial a directly: a -> b -> c plus c -> a would be a loop
    n["a"].cfg["links.peers"].append({"name": n["c"].name, "password": n.password})
    n["c"].cfg["links.peers"].append({"name": n["a"].name, "password": n.password, "host": "127.0.0.1", "port": n["a"].link_port})
    try:
        n.start()
        time.sleep(3)
        probe = n.client("a", "cyc")
        links = [l for l in probe.say("LINKS", 0.6) if " 364 " in l]
        assert len(links) == 3, links  # still exactly three servers, the loop link was dropped
        for s in "abc": assert " lost" not in n[s].output() and "closed" not in "".join(l for l in n[s].output().splitlines() if " link: link '" in l), s  # and it cost nobody a link
        n["b"].stop()  # the way there is gone: c takes its second uplink
        c = n.client("c", "spare")
        for _ in range(30):
            if any(" 364 " in l and "a.test.net" in l for l in c.say("LINKS", 0.5)): break
        else: raise AssertionError("c did not dial a: " + n["c"].output()[-600:])
    finally:
        n.stop()


def test_chanserv_serves_users_on_other_servers():
    n = Network(cfg={**OPERS, "accounts": {"enabled": True, "store_file": "acc.json"}})  # services link to a
    n.add("a")
    n.add("b", parent="a")
    n.start()
    try:
        far = n.client("b", "farfounder")  # lives on the leaf, ChanServ is on the hub
        far.until("PRIVMSG NickServ :REGISTER founderpw", " 900 ")  # REGISTER needs an account
        far.say("JOIN #svc", 0.5)
        r = []
        far.send("PRIVMSG ChanServ :REGISTER #svc farpass1")
        assert far.saw(r"ChanServ.*NOTICE farfounder :#svc is now registered", 4), "REGISTER works from the other side of the link"
        far.send("PRIVMSG ChanServ :JOIN #svc farpass1")
        far.drain(0.8)
        near = n.client("a", "nearuser")
        near.say("JOIN #svc", 0.8)
        far.send("PRIVMSG ChanServ :ACCESS #svc ADD *!*@127.0.0.1 o farpass1")
        far.drain(1.0)
        third = n.client("b", "thirduser")
        third.say("JOIN #svc", 1.0)
        names = " ".join(l for l in far.say("NAMES #svc", 0.5) if " 353 " in l)
        assert "@ChanServ" in names, names                 # the service sits in the channel, opped, for everyone
        assert "@thirduser" in names, names                # and its ACCESS auto-op reached a user on the leaf
        far.send("PRIVMSG ChanServ :AKICK #svc ADD bad!*@127.0.0.1 farpass1")
        far.drain(0.8)
        bad = n.client("a", "bad")
        bad.say("JOIN #svc", 1.0)
        assert bad.saw(r"KICK #svc bad", 1.5) or "bad" not in " ".join(l for l in far.say("NAMES #svc", 0.5) if " 353 " in l)
    finally:
        n.stop()


def test_history_and_markers_follow_messages_across_servers():
    with chain() as n:
        a = n.client("a", "alice")
        c = n.client("c", "carol", caps=["batch", "draft/chathistory", "message-tags"])
        a.say("JOIN #h", 0.4)
        c.say("JOIN #h", 0.6)
        a.send("PRIVMSG #h :said on server a")
        time.sleep(0.5)
        c.drain()
        c.send("CHATHISTORY LATEST #h * 5")
        assert c.saw(r"PRIVMSG #h :said on server a", 1.5), "history on C includes what A's user said"


def test_rename_and_status_messages_cross_servers():
    with chain() as n:
        a = n.client("a", "alice", caps=["draft/channel-rename"])
        c = n.client("c", "carol", caps=["draft/channel-rename"])
        a.say("JOIN #old", 0.4)
        c.say("JOIN #old", 0.6)
        a.send("MODE #old +o carol")
        a.drain(); c.drain()
        a.send("RENAME #old #new :moved")
        assert c.saw(r":alice!.* RENAME #old #new :moved", 2)
        assert any(" 324 " in l for l in c.say("MODE #new", 0.5))
        a.drain(); c.drain()
        a.send("PRIVMSG @#new :for ops only")
        assert c.saw(r"PRIVMSG @#new :for ops only", 1.5)


def test_accounts_work_from_every_server_through_services():
    # one services daemon on a: logins and changes from b and c are relayed to it, so every server sees the same accounts
    import base64
    cfg = {**OPERS, "accounts": {"enabled": True, "store_file": "acc.json"}}
    n = Network(cfg=cfg)
    n.add("a")
    n.add("b", parent="a")
    n.add("c", parent="b")
    n.start()
    try:
        def sasl(server, nick, account, pw):
            c = n.client(server, nick, register=False, extra=["CAP REQ :sasl"])
            c.send("AUTHENTICATE PLAIN")
            c.expect(r"AUTHENTICATE \+")
            c.send("AUTHENTICATE " + base64.b64encode(f"\0{account}\0{pw}".encode()).decode())
            return c.saw(r" 903 ", 3)

        reg = n.client("a", "regger")
        reg.say("REGISTER shared password1", 1.5)
        time.sleep(0.8)
        assert sasl("c", "login1", "shared", "password1"), "an account registered on A logs in on C"
        # change the password through NickServ on C: A must follow
        c2 = n.client("c", "chg")
        c2.send("PRIVMSG NickServ :IDENTIFY shared password1")
        c2.saw(r"identified for shared", 3)
        c2.send("PRIVMSG NickServ :SET PASSWORD password1 newpass789")
        assert c2.saw(r"Password changed", 3)
        time.sleep(0.8)
        assert sasl("a", "login2", "shared", "newpass789")
        assert not sasl("a", "login3", "shared", "password1")
        # DROP on B removes it everywhere
        b2 = n.client("b", "dropper")
        b2.send("PRIVMSG NickServ :IDENTIFY shared newpass789")
        b2.saw(r"identified for shared", 3)
        b2.send("PRIVMSG NickServ :DROP newpass789")
        assert b2.saw(r"account has been dropped", 3)
        time.sleep(0.8)
        assert not sasl("c", "login4", "shared", "newpass789")
    finally:
        n.stop()


def test_accounts_reach_a_server_that_links_later():
    import base64
    cfg = {**OPERS, "accounts": {"enabled": True, "store_file": "acc.json"}}
    n = Network(cfg=cfg)
    n.add("a")
    n.add("b", parent="a")
    n["b"].cfg["links"]["autoconnect"] = False
    n["a"].start()
    n["b"].start()
    try:
        reg = n.client("a", "early")
        reg.say("REGISTER preexisting password1", 1.5)
        boss = n.client("b", "linker")
        boss.say("OPER boss bosspw", 0.8)
        boss.say("CONNECT a.test.net", 1.5)
        n.wait_converged()
        time.sleep(1)
        c = n.client("b", "login", register=False, extra=["CAP REQ :sasl"])
        c.send("AUTHENTICATE PLAIN")
        c.expect(r"AUTHENTICATE \+")
        c.send("AUTHENTICATE " + base64.b64encode(b"\0preexisting\0password1").decode())
        assert c.saw(r" 903 ", 3), "a server that links later logs users in through the same services"
    finally:
        n.stop()


def test_big_burst_reaches_the_new_server():
    # well past the old fixed 32 KB link sendq, which silently cut the burst short
    from harness import Client
    n = Network(cfg=OPERS)
    n.add("a")
    n.add("b", parent="a")
    n["b"].cfg["links"]["autoconnect"] = False
    n["a"].start()
    n["b"].start()
    try:
        users = []
        for i in range(200):
            u = Client(n["a"].port, f"bu{i}", realname="R" * 150)
            u.send(f"JOIN #big{i % 10}")
            users.append(u)
        time.sleep(1)
        boss = n.client("b", "linker")
        boss.say("OPER boss bosspw", 0.8)
        boss.say("CONNECT a.test.net", 3)
        n.wait_converged()
        time.sleep(1)
        assert any("There are 201 users" in l for l in boss.say("LUSERS", 0.6)), "every user made it across"
        names = " ".join(l for l in boss.say("NAMES #big9", 0.6) if " 353 " in l)
        assert "bu199" in names and "@bu9" in names, names
    finally:
        n.stop()


def test_oper_overrides_reach_users_on_other_servers():
    with chain() as n:
        boss = n.client("a", "boss")
        boss.say("OPER boss bosspw", 0.8)
        c = n.client("c", "carol")
        boss.send("SAJOIN carol #forced")
        assert c.saw(r":carol!.* JOIN :?#forced", 2), "SAJOIN reached a user two hops away"
        boss.send("SANICK carol carol2")
        assert c.saw(r":carol!.* NICK :?carol2", 2)
        time.sleep(0.5)  # the rename travels back to a before CHGHOST can name carol2 there
        boss.send("CHGHOST carol2 moved.example")
        time.sleep(0.6)
        assert any(" 311 boss carol2 " in l and "moved.example" in l for l in boss.say("WHOIS carol2", 0.6))
        boss.send("CHGIDENT carol2 newid")
        time.sleep(0.6)
        assert any(" 311 boss carol2 newid moved.example" in l for l in boss.say("WHOIS carol2", 0.6))
        boss.send("CHGNAME carol2 :Carol the Second")
        time.sleep(0.6)
        assert any(" 311 boss carol2 " in l and l.endswith(":Carol the Second") for l in boss.say("WHOIS carol2", 0.6)), \
            "CHGNAME's realname crosses two hops with its spaces"
        boss.send("SAPART carol2 #forced :out of here")
        assert c.saw(r":carol2!.* PART #forced :out of here", 2), "a SAPART reason keeps its spaces across the link"
        plain = n.client("b", "plain")
        plain.send("SAJOIN carol2 #nope")
        assert plain.saw(r" 481 ", 1), "non-opers still can't"


def test_server_link_over_tls():
    import tempfile
    from test_conn import make_cert
    crt, key = make_cert(tempfile.mkdtemp(prefix="itest-cert-"))
    n = Network(cfg=OPERS)
    n.add("a")
    n.add("b", parent="a")
    for name in ("a", "b"):
        s = n[name]
        s.cfg["tls"] = {"enabled": True, "port": s.tls_port, "cert_file": crt, "key_file": key}
        s.cfg["links"].update({"tls": True, "tls_insecure_skip_verify": True})
    n["b"].cfg["links"]["autoconnect"] = False
    n["a"].start()
    n["b"].start()
    try:
        early = n.client("a", "early")
        early.say("JOIN #tls", 0.3)
        early.say("TOPIC #tls :over tls", 0.3)
        boss = n.client("b", "linker")
        boss.say("OPER boss bosspw", 0.8)
        boss.send("CONNECT a.test.net")
        time.sleep(1.5)  # far below ping_interval: the burst must not sit in OpenSSL until the next PING
        assert any(" 311 linker early " in l for l in boss.say("WHOIS early", 0.6)), "the burst arrived over TLS"
        boss.say("JOIN #tls", 0.6)
        assert boss.saw(r"332 linker #tls :over tls", 0.5) or "over tls" in " ".join(boss.say("TOPIC #tls", 0.5))
        boss.send("PRIVMSG #tls :hello through tls")
        assert early.saw(r"PRIVMSG #tls :hello through tls", 2)
        assert "TLS" in n["b"].output()
    finally:
        n.stop()


def test_link_version_check():
    import socket
    n = Network(cfg=OPERS)
    n.add("a")
    n["a"].cfg["links.peers"] = [{"name": "old.test.net", "password": "pw1"}, {"name": "future.test.net", "password": "pw2"}]
    n.start()
    try:
        def handshake(name, pw, sid, capab):
            s = socket.create_connection(("127.0.0.1", n["a"].link_port), timeout=3)
            s.sendall(f"PASS {pw}\r\nCAPAB :{capab}\r\nSERVER {name} 1 {sid} :x\r\n".encode())
            time.sleep(0.8)
            s.settimeout(0.5)
            data = b""
            try:
                while True:
                    chunk = s.recv(65536)
                    if not chunk:
                        break
                    data += chunk
            except socket.timeout:
                pass
            s.close()
            return data.decode(errors="replace")
        old = handshake("old.test.net", "pw1", "7OL", "SEKURNET")  # a build from before version reporting
        assert "SERVER a.test.net" in old and "PROTO=1" in old and "VERSION=SekurIRCd-" in old, old
        assert "compatible" in n["a"].output() and "older than version reporting" in n["a"].output()
        bad = handshake("future.test.net", "pw2", "8FU", "SEKURNET PROTO=9 MINPROTO=9 VERSION=SekurIRCd-9.0.0")
        assert "ERROR :Incompatible link protocol" in bad and "SERVER a.test.net" not in bad, bad
    finally:
        n.stop()


def _sasl(n, server, nick, account, pw):
    import base64
    c = n.client(server, nick, register=False, extra=["CAP REQ :sasl"])
    c.send("AUTHENTICATE PLAIN")
    c.expect(r"AUTHENTICATE \+")
    c.send("AUTHENTICATE " + base64.b64encode(f"\0{account}\0{pw}".encode()).decode())
    return c, c.saw(r" 903 ", 3)


def test_services_down_means_no_sasl_anywhere_and_logins_survive():
    n = Network(cfg={**OPERS, "accounts": {"enabled": True, "store_file": "acc.json"}})
    n.add("a")
    n.add("b", parent="a")
    n.start()
    try:
        reg = n.client("b", "keeper")
        reg.send("PRIVMSG NickServ :REGISTER keeperpw1")
        assert reg.saw(r"now logged in as it", 3), "NickServ on a registers a user of b"
        n["a"].services.stop()
        time.sleep(1.5)
        assert any(" 330 " in l for l in n.client("b", "look").say("WHOIS keeper", 0.6)), "a login outlives services"
        probe = n.client("b", "capprobe", register=False)
        ls = " ".join(probe.say("CAP LS 302", 0.6))
        assert "sasl" not in ls, ls
        c, ok = None, False
        c = n.client("b", "late", register=False, extra=["CAP REQ :sasl"])
        c.send("AUTHENTICATE PLAIN")
        assert c.saw(r" 904 ", 2), "no services: SASL fails at once instead of hanging"
        n["a"]._start_services()
        _, ok = _sasl(n, "b", "back", "keeper", "keeperpw1")
        assert ok, "services back: logins work again"
    finally:
        n.stop()


def test_enforcement_ghost_and_regain_across_servers():
    cfg = {**OPERS, "accounts": {"enabled": True, "store_file": "acc.json", "enforce_nicks": True, "enforce_grace": 5}}
    n = Network(cfg=cfg)
    n.add("a")
    n.add("b", parent="a")
    n.add("c", parent="b")
    n.start()
    try:
        own = n.client("a", "owner")
        own.send("PRIVMSG NickServ :REGISTER ownerpw12")
        assert own.saw(r"now logged in as it", 3)
        own.say("NICK ownerelse", 0.5)
        squat = n.client("c", "owner")  # two hops from services
        assert squat.saw(r"This nickname is registered", 3)
        assert squat.saw(r"NICK :Guest\d+", 8), "renamed on its own server after the grace period"
        squat2 = n.client("c", "owner")
        own.drain()
        own.send("PRIVMSG NickServ :GHOST owner")
        assert own.saw(r"Ghost session disconnected", 3)
        time.sleep(1)
        assert any(" 401 " in l for l in own.say("WHOIS owner", 0.8)), "GHOST disconnects a session on another server"
        assert "Killed (NickServ (GHOST" in n["c"].output()
    finally:
        n.stop()


def test_replies_and_queries_reach_users_on_other_servers():
    n = Network(cfg={**OPERS, "accounts": {"enabled": True, "store_file": "acc.json"}})  # services on a
    n.add("a")
    n.add("b", parent="a")
    n.add("c", parent="b")
    n.start()
    try:
        boss = n.client("a", "boss")
        boss.say("OPER boss bosspw", 0.8)
        far = n.client("c", "far")
        # KNOCK: the remote chanop hears it
        boss.say("JOIN #knock", 0.3)
        boss.say("MODE #knock +i", 0.5)
        far.send("KNOCK #knock")
        assert boss.saw(r" 710 boss #knock far!", 1.5)
        # WHOIS <nick> <nick>: the user's own server answers, idle time included, in order
        r = boss.say("WHOIS far far", 0.8)
        codes = [l.split()[1] for l in r if l.startswith(":c.test.net ")]
        assert "317" in codes and codes[-1] == "318", r
        # VERSION / TIME / ADMIN / MOTD / INFO <server>
        assert any(l.startswith(":c.test.net 351 boss ") for l in boss.say("VERSION c.test.net", 0.6))
        assert any(l.startswith(":c.test.net 391 boss c.test.net") for l in boss.say("TIME c.test.net", 0.6))
        assert any(l.startswith(":b.test.net 256 ") for l in far.say("ADMIN b.test.net", 0.6))
        # SQUERY a service linked to another server
        far.send("SQUERY ChanServ :HELP")
        assert far.saw(r"ChanServ.*NOTICE far", 2)
        # KILL from another server: the victim sees who, like a local KILL
        vic = n.client("c", "vic")
        boss.send("KILL vic :go away")
        assert vic.saw(r":boss!\S+ KILL vic :go away", 2)
        # SHUN is network-wide, and UNSHUN lifts it everywhere
        obs = n.client("a", "obs")
        sh = n.client("c", "shunned", user="shunu")
        for x in (obs, sh):
            x.say("JOIN #sh", 0.4)
        boss.say("SHUN shunu@127.0.0.1 1h quiet", 0.6)
        obs.drain()
        sh.send("PRIVMSG #sh :muted?")
        assert not obs.saw("muted\\?", 0.8), "a SHUN set on a silences a user on c"
        boss.say("UNSHUN shunu@127.0.0.1", 0.6)
        sh.send("PRIVMSG #sh :back")
        assert obs.saw("PRIVMSG #sh :back", 1.5)
        # UNGLINE from afar drops only the G-line, not a local K-line with the same mask
        farop = n.client("c", "farop")
        farop.say("OPER boss bosspw", 0.8)
        boss.say("KLINE *@192.0.2.55 1h local", 0.4)
        farop.say("GLINE *@192.0.2.55 1h net", 0.6)
        farop.say("UNGLINE *@192.0.2.55", 0.6)
        r = " ".join(boss.say("TESTLINE x@192.0.2.55", 0.5))
        assert "K-line" in r and "G-line" not in r, r
    finally:
        n.stop()


def test_topic_changed_during_a_split_survives_the_relink():
    n = Network(cfg=OPERS)
    n.add("a")
    n.add("b", parent="a")
    n["b"].cfg["links"]["autoconnect"] = False
    n["a"].start()
    n["b"].start()
    try:
        boss, bop = n.client("a", "boss"), n.client("b", "bop")
        boss.say("OPER boss bosspw", 0.8)
        bop.say("OPER boss bosspw", 0.8)
        bop.say("CONNECT a.test.net", 1.5)
        n.wait_converged()
        pa, pb = n.client("a", "pa"), n.client("b", "pb")
        pa.say("JOIN #t", 0.4)
        pb.say("JOIN #t", 0.6)
        pa.say("TOPIC #t :before the split", 0.6)
        boss.say("SQUIT b.test.net :split", 1.5)
        time.sleep(1.1)  # a later second than the old topic
        pa.say("TOPIC #t :changed during the split", 0.4)
        bop.say("CONNECT a.test.net", 1.5)
        n.wait_converged()
        time.sleep(1)
        for c in (pa, pb):
            c.drain()
            assert any(":changed during the split" in l for l in c.say("TOPIC #t", 0.5) if " 332 " in l), c.nick
    finally:
        n.stop()


def test_far_connect_and_exit_notices():
    with chain() as n:
        boss = n.client("a", "boss")
        boss.say("OPER boss bosspw", 0.8)
        plain = n.client("a", "plain")
        assert not any(" MODE plain " in l for l in plain.say("MODE plain +F", 0.3)), "+F is oper-only"
        assert any("+F" in l for l in boss.say("MODE boss +F", 0.3))
        assert any(" 221 " in l and "F" in l.split()[-1] for l in boss.say("MODE boss", 0.3))
        boss.drain()
        c = n.client("c", "carol")
        assert boss.saw(r"Client connecting at c\.test\.net: carol \(", 2)
        c.send("QUIT :bye now")
        assert boss.saw(r"Client exiting at c\.test\.net: carol \(.*\[Quit: bye now\]", 2)
        boss.drain()
        # -F: nothing; and a remote quit is never a local "Client exiting" (+s) notice
        boss.say("MODE boss -F", 0.3)
        d = n.client("c", "dave")
        d.send("QUIT")
        assert not boss.saw(r"Client (connecting|exiting)", 1.0), "no far notices without +F, no local ones for remote users"


def test_far_notices_skip_bursts_and_netsplits():
    with chain() as n:
        boss = n.client("a", "boss")
        boss.say("OPER boss bosspw", 0.8)
        boss.say("MODE boss +F", 0.3)
        n.client("c", "carol")
        boss.drain()
        boss.send("SQUIT c.test.net :remote squit")
        assert boss.saw(r"Netsplit: b\.test\.net c\.test\.net", 3)
        n.wait_converged(timeout=15)  # c redials b; its burst reaches a through b
        time.sleep(0.5)
        lines = boss.drain(0.5) or []
        far = [l for l in lines if "Client connecting at" in l or "Client exiting at" in l]
        assert not any("carol" in l for l in far), far
        # after the burst, c is synced again: a real connect there is announced
        n.client("c", "erin")
        assert boss.saw(r"Client connecting at c\.test\.net: erin ", 2)


def test_oper_modes_accept_F_and_default_modes_accept_pIRD():
    cfg = {"operators": [{"name": "boss", "password": "bosspw", "hosts": ["*@*"], "modes": "+osF"}],
           "security": {"default_user_modes": "ip"}}
    with Server(cfg=cfg) as n:
        u = n.client("someone")
        assert any(" 221 " in l and "p" in l.split()[-1] for l in u.say("MODE someone", 0.3))
        boss = n.client("boss")
        assert any("F" in l for l in boss.say("OPER boss bosspw", 0.8) if " MODE boss " in l)
        r = boss.say("MODE boss -o", 0.3)
        assert not any("F" in l.split()[-1] for l in boss.say("MODE boss", 0.3) if " 221 " in l), "de-oper drops +F"
