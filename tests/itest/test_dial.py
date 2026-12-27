"""Dialing an uplink happens beside the main loop: one that takes the connection and never answers holds nobody up, the oper who typed
CONNECT hears how it went, and the link comes up once the real server is there."""
import re, socket, time
from harness import Client, Server

OPERS = {"operators": [{"name": "boss", "password": "bosspw", "hosts": ["*@*"]}]}


def silent(port=0):
    """An uplink that is up for TCP only: the system takes the connection, nobody reads it."""
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port)); s.listen(16)
    return s


def leaf(peers, **links):
    s = Server("leaf.test.net", cfg=dict(OPERS), sid="2LF")
    s.auto_services = False
    s.cfg["links"] = {"enabled": True, "mode": "leaf", "reconnect_delay": 1.0, "reconnect_delay_max": 1.0, **links}
    s.cfg["links.peers"] = [{"name": n, "password": "pw", "host": "127.0.0.1", "port": p} for n, p in peers]
    return s


def oper(s):
    c = Client(s.port, "boss"); c.send("OPER boss bosspw"); c.expect(" 381 ")
    return c


def slowest_ping(c, secs):
    worst, end = 0, time.time() + secs
    while time.time() < end:
        t = time.time(); c.send("PING :x"); c.expect(" PONG ", 15); worst = max(worst, time.time() - t); time.sleep(0.03)
    return worst


def stalled_uplink(tls):
    hub = Server("hub.test.net", cfg=dict(OPERS), sid="1HB"); hub.auto_services = False
    hub.cfg["links"] = {"enabled": True, "mode": "hub", "bind": "127.0.0.1", "port": hub.link_port}
    hub.cfg["links.peers"] = [{"name": "leaf.test.net", "password": "pw"}]
    dead = silent(hub.link_port)
    s = leaf([("hub.test.net", hub.link_port)], **({"tls": True, "tls_insecure_skip_verify": True} if tls else {}))
    s.start()
    try:
        c = Client(s.port, "ann")
        assert slowest_ping(c, 7) < 1.0  # it was 4 s, at every retry
        o = oper(s)
        o.send("CONNECT hub.test.net"); o.expect("Connecting to 1 peer")
        o.expect(r"Not connected to hub\.test\.net: " + ("TLS handshake .* no answer" if tls else "peer .* did not respond"), 10)
        assert any("Nothing to connect" in l for l in o.say("CONNECT nobody.test.net"))
        if tls: return
        dead.close(); hub.start()
        o.expect(r"Link with hub\.test\.net established", 15)
        assert any(" 364 " in l and "hub.test.net" in l for l in c.say("LINKS", 0.6))
        assert any("Nothing to connect" in l for l in o.say("CONNECT hub.test.net"))
    finally:
        s.stop(); dead.close()
        if hub.proc: hub.stop()


def test_an_uplink_that_never_answers_holds_nobody_up(): stalled_uplink(False)


def test_an_uplink_that_never_answers_tls_holds_nobody_up(): stalled_uplink(True)


def test_one_attempt_at_a_time_and_a_removed_peer_is_not_linked():
    dead = silent(); dead.settimeout(0.3)
    s = leaf([("hub.test.net", dead.getsockname()[1]), ("hub2.test.net", 1)], autoconnect=False)
    s.cfg["links"].update(mode="both", bind="127.0.0.1", port=s.link_port)  # "leaf" has one uplink only
    s.start()
    try:
        o = oper(s)
        for _ in range(3): o.send("CONNECT hub.test.net"); o.expect("Connecting to 1 peer")
        conn, _ = dead.accept()
        conn.settimeout(3)
        assert b"SERVER leaf.test.net 1 2LF" in conn.recv(2000)
        try: dead.accept(); raise AssertionError("a second connection while the first is under way")
        except socket.timeout: pass
        s.cfg["links.peers"].pop(0); s.reload()  # gone from the configuration before it answers
        try: conn.sendall(b"CAPAB :SEKURNET PROTO=2 MINPROTO=1\r\nSERVER hub.test.net 1 1HB :late\r\n")
        except OSError: pass  # a slow machine: it had given up already
        o.expect(r"Not connected to hub\.test\.net: ", 10)
        assert not any("hub.test.net" in l for l in o.say("LINKS", 0.5))
        conn.close()
        o.send("CONNECT hub2.test.net"); o.expect(r"Not connected to hub2\.test\.net: could not connect to 127\.0\.0\.1:1", 10)
    finally:
        s.stop(); dead.close()
