import base64, glob, os, socket, ssl, subprocess, time
from harness import Server, Client, ws_frame, ws_parse


def test_webirc_requires_host_and_password():
    cfg = {"webirc": [{"name": "gw", "password": "gwpass", "hosts": ["127.0.0.1"]}]}
    with Server(cfg=cfg) as s:
        c = s.client("w1", register=False, extra=["WEBIRC gwpass kiwi host.example.org 198.51.100.7"])
        c.send("NICK w1")
        c.send("USER w1 0 * :x")
        c.expect(r" 001 ")
        r = c.say("WHOIS w1")
        assert any(" 311 w1 w1 w1 198.51.100.7 " in l or "host.example.org" in l for l in r), r
        # one send: the server hangs up at the wrong password, and a second one could meet a closed socket
        bad = s.client("w2", register=False, extra=["WEBIRC wrong kiwi h.example.org 198.51.100.8\r\nNICK w2\r\nUSER w2 0 * :x"])
        assert not bad.saw(r" 001 ", 0.8)


def test_proxy_protocol_v1_and_enforcement():
    with Server(cfg={"server": {"proxy_protocol_hosts": ["127.0.0.1"]}}) as s:
        c = s.client("px", register=False, extra=["PROXY TCP4 198.51.100.9 10.0.0.1 40000 6667"])
        c.send("NICK px")
        c.send("USER px 0 * :x")
        c.expect(r" 001 ")
        assert any("198.51.100.9" in l for l in c.say("WHOIS px"))
        d = s.client("np", register=False)
        d.send("NICK np\r\nUSER np 0 * :x")  # one send, as above: the first line is enough to be dropped
        assert not d.saw(r" 001 ", 0.8), "a proxy peer without a PROXY line must be dropped"


def ws_connect(port, headers="", sock=None):
    s = sock or socket.create_connection(("127.0.0.1", port), timeout=3)
    key = base64.b64encode(os.urandom(16)).decode()
    s.sendall(f"GET / HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\n"
              f"Sec-WebSocket-Version: 13\r\n{headers}\r\n".encode())
    return s


def ws_read(s, wait=0.8):
    s.settimeout(0.2)
    buf, end = b"", time.time() + wait
    while time.time() < end:
        try:
            d = s.recv(65536)
            if not d:
                break
            buf += d
        except (socket.timeout, ssl.SSLWantReadError):
            pass
    return buf


def ws_session(sock, nick):
    buf = ws_read(sock)
    assert buf.startswith(b"HTTP/1.1 101"), buf[:80]
    sock.sendall(ws_frame(f"NICK {nick}") + ws_frame(f"USER {nick} 0 * :ws user"))
    frames, rest = ws_parse(buf[buf.index(b"\r\n\r\n") + 4:] + ws_read(sock, 1.2))
    return frames


def test_websocket_plain_and_forwarded_ip():
    cfg = {"websocket": {"enabled": True, "port": 0, "trusted_proxies": ["127.0.0.1"]}}
    s = Server(cfg=cfg)
    s.cfg["websocket"]["port"] = s.ws_port
    with s:
        sock = ws_connect(s.ws_port, "X-Forwarded-For: 203.0.113.77\r\n")
        frames = ws_session(sock, "wsu")
        assert any(" 001 " in t and "203.0.113.77" in t for o, t in frames), frames[:3]
        sock.sendall(ws_frame("PING :hi", 9))
        out, _ = ws_parse(ws_read(sock, 0.6))
        assert any(o == 10 for o, t in out), "ping frame must be answered with a pong frame"
        bad = socket.create_connection(("127.0.0.1", s.ws_port), timeout=2)
        bad.sendall(b"GET /nope HTTP/1.1\r\nHost: x\r\n\r\n")
        assert ws_read(bad, 0.6).startswith(b"HTTP/1.1 400")


def test_websocket_ircv3_subprotocols():
    # text.ircv3.net wins when both are offered (Kiwi IRC needs it); binary.ircv3.net alone gets binary frames both ways
    s = Server(cfg={"websocket": {"enabled": True, "port": 0}})
    s.cfg["websocket"]["port"] = s.ws_port
    with s:
        for i, (offered, answered, opcode) in enumerate([("binary.ircv3.net", "binary.ircv3.net", 2), ("text.ircv3.net", "text.ircv3.net", 1),
                                                         ("binary.ircv3.net, text.ircv3.net", "text.ircv3.net", 1), ("", None, 1)]):
            sock = ws_connect(s.ws_port, f"Sec-WebSocket-Protocol: {offered}\r\n" if offered else "")
            buf = ws_read(sock)
            head = buf[:buf.index(b"\r\n\r\n")].decode()
            assert head.startswith("HTTP/1.1 101"), head
            got = [l.split(": ", 1)[1] for l in head.split("\r\n") if l.lower().startswith("sec-websocket-protocol:")]
            assert got == ([answered] if answered else []), (offered, head)
            nick = f"sp{i}"
            sock.sendall(ws_frame(f"NICK {nick}", opcode) + ws_frame(f"USER {nick} 0 * :x", opcode))
            frames, _ = ws_parse(buf[buf.index(b"\r\n\r\n") + 4:] + ws_read(sock, 1.2))
            assert any(" 001 " in t for o, t in frames), (offered, frames[:3])
            assert {o for o, t in frames} == {opcode}, (offered, {o for o, t in frames})
            sock.close()


def test_websocket_frames_split_across_reads():
    # more frames in one read than the 4 KiB line buffer holds: the frame left for the next read must not come out garbled
    s = Server(cfg={"websocket": {"enabled": True, "port": 0}})
    s.cfg["websocket"]["port"] = s.ws_port
    with s:
        sock = ws_connect(s.ws_port)
        assert any(" 001 " in t for o, t in ws_session(sock, "wsbig"))
        tokens = [f"t{i:02d}" + "x" * 330 for i in range(14)]  # ~4.7 KB, each PONG still under 512 bytes
        sock.sendall(b"".join(ws_frame(f"PING :{t}") for t in tokens))
        frames, _ = ws_parse(ws_read(sock, 1.5))
        got = [t.rsplit(":", 1)[-1].strip() for o, t in frames if " PONG " in t]
        assert got == tokens, [(g[:4], len(g)) for g in got]


def test_websocket_survives_long_texts_in_any_alphabet():
    # cut at a number of bytes, the last character was left in half: no valid text frame, and a browser hangs up on it
    s = Server(cfg={"websocket": {"enabled": True, "port": 0}, "messages": {"utf8_only": False}})
    s.cfg["websocket"]["port"] = s.ws_port
    with s:
        a = s.client("alice", caps=["draft/multiline", "batch", "message-tags"])
        a.say("JOIN #u")
        a.say("TOPIC #u :" + "\u20ac" * 120)
        sock = ws_connect(s.ws_port)
        ws_session(sock, "webby")
        sock.sendall(ws_frame("JOIN #u"))
        got = ws_read(sock, 0.8)
        for i in range(3):  # wherever the limit falls in a three-byte character
            a.send("PRIVMSG #u :" + "x" * i + "\u20ac" * 150)
            a.send("AWAY :" + "x" * i + "\u20ac" * 150)
            a.send(f"BATCH +b{i} draft/multiline #u")
            a.send(f"@batch=b{i} PRIVMSG #u :" + "x" * i + "\u20ac" * 150)
            a.send(f"@batch=b{i};draft/multiline-concat PRIVMSG #u :" + "\u20ac" * 100)
            a.send(f"BATCH -b{i}")
            time.sleep(0.3)
        a.sock.sendall(b"PRIVMSG #u :caf\xe9\r\n")  # Latin-1: this server lets it in
        a.send("QUIT :" + "\u20ac" * 120)
        got += ws_read(sock, 1.2)
        frames, _ = ws_parse(got)
        text = "\n".join(t for o, t in frames)
        assert "\ufffd" not in text, [t for o, t in frames if "\ufffd" in t]
        assert " 332 webby #u :" + "\u20ac" * 102 in text and "PRIVMSG #u :caf?" in text, text
        assert ":alice!" in text and " QUIT :" in text, text
        assert text.count("PRIVMSG #u :") == 1 + 3 * 3, "each message, and both parts of each long one: " + text


def make_cert(d):
    crt, key = os.path.join(d, "t.crt"), os.path.join(d, "t.key")
    conf = os.path.join(d, "t.cnf")  # our own: NetBSD's openssl has no system openssl.cnf to read
    with open(conf, "w") as f:
        f.write("[req]\ndistinguished_name = dn\nprompt = no\nx509_extensions = v3\n[dn]\nCN = localhost\n"
                "[v3]\nsubjectAltName = DNS:localhost\nbasicConstraints = critical,CA:TRUE\n")  # newer OpenSSL matches names by SAN only
    r = subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", crt, "-days", "1",
                        "-config", conf], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    return crt, key


def test_websocket_over_tls_wss():
    import tempfile
    d = tempfile.mkdtemp(prefix="itest-cert-")
    crt, key = make_cert(d)
    s = Server(cfg={"tls": {"enabled": True, "port": 0, "cert_file": crt, "key_file": key},
                    "websocket": {"enabled": True, "port": 0, "tls": True}})
    s.cfg["tls"]["port"] = s.tls_port
    s.cfg["websocket"]["port"] = s.ws_port
    with s:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        raw = socket.create_connection(("127.0.0.1", s.ws_port), timeout=3)
        tls = ctx.wrap_socket(raw, server_hostname="localhost")
        ws_connect(0, sock=tls)
        frames = ws_session(tls, "wssu")
        assert any(" 001 " in t for o, t in frames), frames[:3]
        tls.sendall(ws_frame("MODE wssu"))
        out, _ = ws_parse(ws_read(tls, 0.8))
        assert any(" 221 " in t and "z" in t for o, t in out), out  # +z = secure connection


def test_connection_class_limits_clients():
    with Server(cfg={"classes": [{"name": "local", "hosts": ["127.0.0.*"], "max_clients": 2}]}) as s:
        socks = []
        for _ in range(4):
            sk = socket.create_connection(("127.0.0.1", s.port), timeout=2)
            sk.settimeout(0.6)
            socks.append(sk)
            time.sleep(0.15)
        verdicts = []
        for sk in socks:
            try:
                verdicts.append(b"ERROR" in sk.recv(400))
            except socket.timeout:
                verdicts.append(False)
        assert verdicts == [False, False, True, True], verdicts
        socks[0].close()
        time.sleep(0.5)
        again = socket.create_connection(("127.0.0.1", s.port), timeout=2)
        again.settimeout(0.6)
        assert b"ERROR" not in again.recv(400)


def test_link_allowed_ips_rejects_other_sources():
    cfg = {"links": {"enabled": True, "mode": "hub", "bind": "127.0.0.1", "port": 0},
           "links.peers": []}
    s = Server(cfg={"links": {"enabled": True, "mode": "hub", "bind": "127.0.0.1", "port": 0}})
    s.cfg["links"]["port"] = s.link_port
    s.cfg["links.peers"] = [{"name": "leaf1", "password": "pw", "allowed_ips": ["203.0.113.5"]}]
    with s:
        sk = socket.create_connection(("127.0.0.1", s.link_port), timeout=2)
        sk.settimeout(1.0)
        try:
            sk.sendall(b"PASS pw\r\nSERVER leaf1 1 :x\r\n")
            data = sk.recv(200)
        except socket.timeout:
            data = b"timeout"
        except ConnectionError:
            data = b""  # closed with our unread bytes still queued -> a reset (Cygwin: "aborted"): also a rejection
        assert data in (b"", b"timeout") and b"SERVER" not in data, data


def test_webirc_secure_and_forwarded_https_grant_z():
    cfg = {"webirc": [{"name": "gw", "password": "gwpass", "hosts": ["127.0.0.1"]}],
           "websocket": {"enabled": True, "port": 0, "trusted_proxies": ["127.0.0.1"]}}
    s = Server(cfg=cfg)
    s.cfg["websocket"]["port"] = s.ws_port
    with s:
        c = s.client("ws1", register=False, extra=["WEBIRC gwpass kiwi h.example.org 198.51.100.9 :secure"])
        c.send("NICK ws1")
        c.send("USER ws1 0 * :x")
        c.expect(r" 001 ")
        assert "z" in c.say("MODE ws1")[-1].split()[-1]
        p = s.client("plain")
        assert "z" not in p.say("MODE plain")[-1].split()[-1]
        sock = ws_connect(s.ws_port, "X-Forwarded-Proto: https\r\n")
        frames = ws_session(sock, "wsz")
        sock.sendall(ws_frame("MODE wsz"))
        out, _ = ws_parse(ws_read(sock, 0.8))
        assert any(" 221 wsz " in t and "z" in t.split()[-1] for o, t in frames + out), (frames + out)[-3:]


def test_wss_asks_for_client_cert_only_when_told():
    # [tls] request_client_cert asks on the TLS port; the WebSocket port shares that certificate but asks
    # only with [websocket] request_client_cert (Chrome fails a WebSocket that is asked for one)
    import tempfile
    d = tempfile.mkdtemp(prefix="itest-cert-")
    crt, key = make_cert(d)
    sub = os.path.join(d, "client"); os.mkdir(sub)
    ccrt, ckey = make_cert(sub)

    def wrap(port):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.load_cert_chain(ccrt, ckey)
        return ctx.wrap_socket(socket.create_connection(("127.0.0.1", port), timeout=3), server_hostname="localhost")

    def sent_cert(ws_ask, **tls_cfg):
        s = Server(cfg={"tls": {"enabled": True, "port": 0, "cert_file": crt, "key_file": key, **tls_cfg},
                        "websocket": {"enabled": True, "port": 0, "tls": True, "request_client_cert": ws_ask}})
        s.cfg["tls"]["port"] = s.tls_port
        s.cfg["websocket"]["port"] = s.ws_port
        with s:
            tls = wrap(s.ws_port)
            ws_connect(0, sock=tls)
            ws_session(tls, "wsc")
            tls.sendall(ws_frame("WHOIS wsc"))
            ws_out, _ = ws_parse(ws_read(tls, 0.8))
            irc = Client(0, "ircc", sock=wrap(s.tls_port))
            irc_out = irc.say("WHOIS ircc", 0.8)
        return any(" 276 " in t for o, t in ws_out), any(" 276 " in l for l in irc_out)

    assert sent_cert(False) == (False, True), "wss not asked, the TLS port asked by default"
    assert sent_cert(False, request_client_cert=False) == (False, False), "off: neither asked"
    assert sent_cert(True) == (True, True), "both asked"


def _tls_refusal_server(security):
    import tempfile
    crt, key = make_cert(tempfile.mkdtemp(prefix="itest-cert-"))
    s = Server(cfg={"tls": {"enabled": True, "port": 0, "cert_file": crt, "key_file": key},
                    "websocket": {"enabled": True, "port": 0}, "security": security})
    s.cfg["tls"]["port"] = s.tls_port
    s.cfg["websocket"]["port"] = s.ws_port
    return s


def _tls(port):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx.wrap_socket(socket.create_connection(("127.0.0.1", port), timeout=3), server_hostname="localhost")


def test_refusals_reach_tls_and_websocket_clients_after_their_handshake():
    # a refusal at accept went out as a plain line on every port: TLS clients saw "wrong version number" and
    # browsers a broken upgrade. Now (as UnrealIRCd) the line comes once the client can read it.
    with _tls_refusal_server({"max_connections_per_ip": 1, "connect_flood_max": 100}) as s:
        a = s.client("a")
        plain = socket.create_connection(("127.0.0.1", s.port), timeout=3)
        assert b"ERROR :Too many connections from your host" in ws_read(plain, 0.6)
        tls = _tls(s.tls_port)  # the handshake completes: before, it failed on the plain ERROR line
        assert b"ERROR :Too many connections from your host" in ws_read(tls, 0.8)
        ws = ws_connect(s.ws_port)
        buf = ws_read(ws, 0.8)
        assert buf.startswith(b"HTTP/1.1 101"), buf[:80]
        frames, _ = ws_parse(buf[buf.index(b"\r\n\r\n") + 4:])
        assert any("Too many connections from your host" in str(f) for f in frames), frames
        for k in (plain, tls, ws):
            k.close()
        assert any("keep" in l for l in a.say("PING keep", 0.3))
        a.close()
        time.sleep(0.3)
        assert s.client("b"), "the refused connections left no count behind"


def test_refused_tls_connection_that_never_handshakes_is_closed():
    with _tls_refusal_server({"max_connections_per_ip": 1, "connect_flood_max": 100}) as s:
        a = s.client("a")
        raw = socket.create_connection(("127.0.0.1", s.tls_port), timeout=3)  # no ClientHello: never readable
        raw.settimeout(14)
        t0 = time.time()
        assert raw.recv(100) == b"", "closed, and without a plain-text line"
        assert 9 < time.time() - t0 < 14, time.time() - t0
        assert a.say("PING keep", 0.3)


def test_turned_away_address_coming_back_fast_gets_the_cheap_close():
    # a full server holds no handshake open for an address over the connect rate (5 in 10 s by default)
    with _tls_refusal_server({"max_connections": 1, "connect_flood_max": 5, "connect_flood_window": 10}) as s:
        a = s.client("a")  # the one slot; one connection of the rate
        socks = [socket.create_connection(("127.0.0.1", s.tls_port), timeout=3) for _ in range(6)]
        time.sleep(0.5)
        for k in socks:
            k.settimeout(0.3)
        def closed(k):
            try:
                return k.recv(100) == b""
            except socket.timeout:
                return False
        state = [closed(k) for k in socks]
        # within the rate they wait for a handshake; past it (the harness's own port probe counts too) each is shut at once
        assert not state[0] and state[-1] and state == sorted(state), state
        assert b"ERROR :Too many connections" in ws_read(_tls_handshake_on(socks[0]), 0.8)
        for k in socks:
            k.close()
        assert a.say("PING keep", 0.3)


def _tls_handshake_on(raw):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    raw.settimeout(3)
    return ctx.wrap_socket(raw, server_hostname="localhost")


def test_per_host_refusals_give_back_their_class_slot():
    # the per-host refusal took a class slot and freed the client without returning it: each one leaked a slot,
    # until the class looked full and everyone in it got "Too many connections in your class"
    cfg = {"classes": [{"name": "local", "hosts": ["127.0.0.*"], "max_clients": 3}],
           "security": {"max_connections_per_ip": 1}}
    with Server(cfg=cfg) as s:
        a = s.client("a")
        for _ in range(4):
            k = socket.create_connection(("127.0.0.1", s.port), timeout=3)
            assert b"Too many connections from your host" in ws_read(k, 0.5)
            k.close()
        a.close()
        time.sleep(0.3)
        b = s.client("b")
        assert any("keep" in l for l in b.say("PING keep", 0.3)), "the class has room again"


def _strict_tls(port):
    """A TLS client that, like OpenSSL 3 clients, calls a close without close_notify an error (SSLEOFError)."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx.wrap_socket(socket.create_connection(("127.0.0.1", port), timeout=3), server_hostname="localhost",
                           suppress_ragged_eofs=False)


def _read_to_close(sock):
    """Everything until the server closes, and whether it closed cleanly (close_notify) -- else the error."""
    buf, end = b"", time.time() + 3
    while time.time() < end:
        try:
            d = sock.recv(4096)
        except ssl.SSLEOFError as e:
            return buf, f"no close_notify: {e}"
        except socket.timeout:
            continue
        if not d:
            return buf, "clean"
        buf += d
    return buf, "still open"


def test_tls_connections_the_server_ends_get_a_close_notify():
    # without one, OpenSSL 3 clients (irssi, WeeChat, HexChat, iSekur) print "unexpected eof" beside the real reason
    opers = [{"name": "boss", "password": "bosspw", "hosts": ["*@*"]}]
    s = _tls_refusal_server({"max_connections_per_ip": 2, "connect_flood_max": 100})
    s.cfg["operators"] = opers
    with s:
        o = s.client("op")
        assert any(" 381 " in l for l in o.say("OPER boss bosspw", 0.5))
        quitter = _strict_tls(s.tls_port)
        quitter.sendall(b"NICK q1\r\nUSER q1 0 * :q\r\n")
        time.sleep(0.5)
        quitter.sendall(b"QUIT :bye\r\n")
        out, how = _read_to_close(quitter)
        assert how == "clean", (how, out[-200:])
        assert out.rstrip().endswith(b"ERROR :Closing Link: 127.0.0.1 (Quit: bye)"), out[-200:]  # as other ircds say it

        victim = _strict_tls(s.tls_port)
        victim.sendall(b"NICK k1\r\nUSER k1 0 * :k\r\n")
        time.sleep(0.5)
        o.say("KILL k1 :go", 0.3)
        out, how = _read_to_close(victim)
        assert how == "clean", (how, out[-200:])
        assert b"ERROR :Closing Link: 127.0.0.1 (Killed (op (go)))" in out, out[-200:]

        keep = _strict_tls(s.tls_port)  # the oper and this one fill the per-host limit
        keep.sendall(b"NICK k2\r\nUSER k2 0 * :k\r\n")
        time.sleep(0.5)
        refused = _strict_tls(s.tls_port)
        out, how = _read_to_close(refused)
        assert how == "clean" and out == b"ERROR :Too many connections from your host\r\n", (how, out)  # one ERROR, not two
        keep.close()


def test_a_plain_connection_closed_by_the_server_is_told_why():
    with Server() as s:
        c = s.client("pq")
        c.send("QUIT :later")
        assert c.expect(r"^ERROR :Closing Link: 127\.0\.0\.1 \(Quit: later\)")


def test_full_server_holds_few_refused_connections():
    # each refused TLS connection waits up to 10 s for its handshake: without a ceiling a full server could be walked
    # out of file descriptors past max_connections
    with _tls_refusal_server({"max_connections": 1, "connect_flood_max": 1000}) as s:
        a = s.client("a")
        socks = [socket.create_connection(("127.0.0.1", s.tls_port), timeout=3) for _ in range(90)]
        time.sleep(1)
        held = 0
        for k in socks:
            k.setblocking(False)
            try:
                k.recv(100)
            except BlockingIOError:
                held += 1
            except OSError:
                pass
        for k in socks:
            k.close()
        assert 0 < held <= 64, held
        assert a.say("PING keep", 0.3)


def test_excess_flood_log_says_how_much_which_limit_and_which_command():
    s = Server(cfg={"security": {"rdns_enabled": False, "ident_enabled": False, "flood_max_msgs": 10, "flood_window": 5.0, "connect_flood_max": 1000}})
    s.start()

    def flood_line(nick, *lines):
        c = s.client(nick)
        c.send("\r\n".join(lines))  # in one write: the server may hang up before the last line
        end = time.time() + 5
        while time.time() < end:
            log = "".join(open(p, errors="replace").read() for p in glob.glob(os.path.join(s.dir, "logs", "*")))
            hit = [l for l in log.splitlines() if "flood from " + nick in l]
            if hit and "disconnecting " + nick in log:
                return hit
            time.sleep(0.05)
        raise AssertionError("no flood line for " + nick)

    try:
        hit = flood_line("fl1", *["@+x=y :fl1 who #secret-name"] * 12)
        assert len(hit) == 1 and "(127.0.0.1): 11 lines in " in hit[0] and "limit 10 in 5s, class none, last command WHO" in hit[0], hit
        assert "secret" not in hit[0]  # the command, never what was said
        s.cfg["classes"] = [{"name": "bots", "hosts": ["127.0.0.1"], "flood_max_msgs": 15, "flood_window": 6.0}]
        s.restart()
        hit = flood_line("fl2", *["PRIVMSG a,b,c,d,e :hello there"] * 6)  # each extra target counts as a line
        assert "16 lines in " in hit[0] and "limit 15 in 6s, class bots, last command PRIVMSG" in hit[0], hit
    finally:
        s.stop()
