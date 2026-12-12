"""A collision removes a user of another server at the hub. Every other server must lose that user too: KILL only travels toward
the user's own server, and that server's QUIT stops at the hub, which no longer knows the user. A scripted peer picks the nick
timestamps, so ties and renames happen on demand."""
import time
from harness import Server, Client

PW = "ghostpw"
FAKE = "fake.test.net"


def tree():
    """A hub with leaves a (holds the users) and d (only watches), and a scripted third leaf."""
    hub = Server("hub.test.net", sid="1HB")
    a, d = Server("a.test.net", sid="2AA"), Server("d.test.net", sid="4DD")
    hub.cfg["links"] = {"enabled": True, "mode": "hub", "bind": "127.0.0.1", "port": hub.link_port}
    hub.cfg["links.peers"] = [{"name": n, "password": PW} for n in (a.name, d.name, FAKE)]
    for leaf in (a, d):
        leaf.cfg["links"] = {"enabled": True, "mode": "leaf", "reconnect_delay": 1.0}
        leaf.cfg["links.peers"] = [{"name": hub.name, "password": PW, "host": "127.0.0.1", "port": hub.link_port}]
    for s in (hub, a, d):
        s.start()
    return hub, a, d


def where(c, nick):
    """The server WHOIS names for `nick`, or None when there is no such user."""
    c.drain(0.1)
    lines = c.say(f"WHOIS {nick}", 0.6)
    return next((l.split()[4] for l in lines if " 312 " in l), None)


def scripted(hub):
    f = Client(hub.link_port, "fake", register=False)
    for line in (f"PASS {PW}", "CAPAB :SEKURNET PROTO=2 MINPROTO=1", f"SERVER {FAKE} 1 6FK :scripted"):
        f.send(line)
    return f


def introduce(f, nick, ts, n):
    f.send(f":6FK UID {nick} 1 {ts} +i u h.example h.example 192.0.2.7 6FKAAAAA{n} * 0 :{nick}")
    return f"6FKAAAAA{n}"


def test_collisions_leave_no_ghost_on_a_third_server():
    hub, a, d = tree()
    try:
        watcher = d.client("watcher")
        deadline = time.time() + 10
        probe = a.client("dup")
        while where(watcher, "dup") != a.name:
            assert time.time() < deadline, "the leaves never linked"
        peer = scripted(hub)
        ts = peer.expect(r" UID dup ", 5).split()[4]
        peer.expect(r":1HB EOB$", 5)
        peer.send(":6FK EOB")

        # a tie: both lose
        introduce(peer, "dup", ts, "A")
        assert probe.saw(r"Nick collision|Closing Link", 5)
        time.sleep(0.8)
        assert where(watcher, "dup") is None, "ghost after a tie"

        # a rename into a held nick, newer: the renamer loses
        keeper = a.client("keeper")
        renamer = introduce(peer, "renamer", 1, "B")
        time.sleep(0.8)
        assert where(watcher, "renamer") == FAKE
        peer.send(f":{renamer} NICK keeper {2 ** 31}")
        time.sleep(0.8)
        assert where(watcher, "renamer") is None, "ghost of the renamer"
        assert where(watcher, "keeper") == a.name

        # older: the holder loses
        holder = a.client("holder")
        older = introduce(peer, "older", 1, "C")
        time.sleep(0.8)
        peer.send(f":{older} NICK holder 1")
        time.sleep(0.8)
        assert holder.saw(r"Nick collision|Closing Link", 5)
        assert where(watcher, "holder") == FAKE and where(watcher, "older") is None, "ghost of the holder's rename"
    finally:
        for s in (a, d, hub):
            s.stop()
