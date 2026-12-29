"""RFC 1413 ident ([security] ident_enabled) against an identd of our own on port 113. Where that port can't be had
(Linux and the BSDs without root) there is nothing to ask, and only the parser is tested (tests/unit.c)."""
import socket
import threading
import time
from harness import Server
from test_accounts2 import ns, ACC
from test_alwayson import sasl_connect, register

IDENT = {"security": {"ident_enabled": True, "ident_timeout": 2.0}}


class Identd:
    """Answers each query with `reply` pieces ("%s" = the ports), 0.2 s apart; .asked = [(address it came from, ports)]."""

    def __init__(self):
        self.asked, self.reply = [], ["%s : USERID : UNIX : realjoe\r\n"]
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        for left in range(300, -1, -1):  # another test process may have it for a while
            try:
                self.sock.bind(("0.0.0.0", 113))
                break
            except OSError as e:
                if isinstance(e, PermissionError) or not left:  # or this host runs an identd
                    self.sock.close()
                    self.sock = None
                    return
                time.sleep(0.1)
        self.sock.listen(20)
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        while True:
            try:
                c, peer = self.sock.accept()
            except OSError:
                return
            try:
                c.settimeout(3)
                ports = c.recv(100).decode().strip()
                self.asked.append((peer[0], ports))
                for i, piece in enumerate(self.reply):
                    if i:
                        time.sleep(0.2)
                    c.sendall(piece.replace("%s", ports).encode())
            except OSError:
                pass
            c.close()

    def __enter__(self):
        return self

    def __exit__(self, *a):
        if self.sock:
            self.sock.close()


def lan_address():
    """An address of this host other than 127.0.0.1, or None."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u:
        try:
            u.connect(("192.0.2.1", 9))  # sends nothing: only asks for the route
            return u.getsockname()[0]
        except OSError:
            return None


def prefix(s, src="127.0.0.1", first=""):
    """nick!user@host as 001 gives it to a client coming from `src`, and the port it had."""
    c = socket.socket()
    c.bind((src, 0))
    c.settimeout(6)
    c.connect(("127.0.0.1", s.port))
    if first:
        time.sleep(0.4)  # the identd has answered by now
    c.sendall(f"{first}NICK joe\r\nUSER mine 0 * :x\r\n".encode())
    got = b""
    while b" 001 " not in got or not got.endswith(b"\n"):
        d = c.recv(4096)
        assert d, got
        got += d
    port = c.getsockname()[1]
    c.sendall(b"QUIT\r\n")
    while c.recv(4096):
        pass
    c.close()
    return next(l for l in got.decode().split("\r\n") if " 001 " in l).split()[-1], port


def test_ident_answers():
    with Identd() as d:
        if not d.sock:
            return
        gw = [{"name": "gw", "password": "gwpass", "hosts": ["127.0.0.1"]}]
        with Server(cfg={**IDENT, "server": {"bind": "0.0.0.0"}, "webirc": gw}) as s:
            who, port = prefix(s)
            assert who == "joe!realjoe@127.0.0.1", who
            assert d.asked[-1] == ("127.0.0.1", f"{port},{s.port}"), d.asked
            d.reply = ["%s : USE", "RID : UNIX : real", "joe\r\n"]
            assert prefix(s)[0].startswith("joe!realjoe@"), "an answer in pieces"
            d.reply = ["%s : USERID : UNIX : john.doe\r\n"]
            assert prefix(s)[0].startswith("joe!johndoe@"), "cleaned like USER's, not thrown away"
            d.reply = ["%s : ERROR : NO-USER\r\n"]
            assert prefix(s)[0].startswith("joe!~mine@")
            d.reply = ["%s"] + ["1"] * 30
            t = time.time()
            assert prefix(s)[0].startswith("joe!~mine@")
            assert time.time() - t < 3.5, "ident_timeout is for the whole lookup"

            d.reply = ["%s : USERID : UNIX : www-data\r\n"]
            who = prefix(s, first="WEBIRC gwpass gw 203.0.113.9 203.0.113.9\r\n")[0]
            assert who == "joe!~mine@203.0.113.9", "the gateway's ident is not the user's: " + who

            lan = lan_address()
            if lan and not lan.startswith("127."):
                try:
                    prefix(s, src=lan)
                except OSError:
                    return  # Windows: no way from another address to 127.0.0.1
                assert d.asked[-1][0] == "127.0.0.1", "asked from the address the client connected to: %r" % (d.asked[-1],)


def test_always_on_session_gets_a_confirmed_ident():
    with Identd() as d:
        if not d.sock:
            return
        d.reply = ["%s : ERROR : NO-USER\r\n"]
        with Server(cfg={**ACC, **IDENT}) as s:
            a = register(s, "aonick", "aoacct", "password1")
            assert any("Always-on enabled" in l for l in ns(a, "SET ALWAYS-ON ON"))
            a.say("JOIN #ao", 0.5)
            b = s.client("aowatch", caps=["chghost"])
            b.say("JOIN #ao", 0.5)
            a.close()
            b.drain(1)

            d.reply = ["%s : USERID : UNIX : realjoe\r\n"]
            c = sasl_connect(s, "aonew", "aoacct", "password1")
            seen = b.drain(0.5)
            assert any(l.startswith(":aonick!~") and " CHGHOST realjoe " in l for l in seen), seen
            assert any(" 311 " in l and " aonick realjoe " in l for l in b.say("WHOIS aonick", 0.4))
            c.close()
            b.drain(1)

            d.reply = ["%s : ERROR : NO-USER\r\n"]  # from somewhere without an identd: as before, nobody sees a change
            sasl_connect(s, "aonew", "aoacct", "password1")
            assert not any("CHGHOST" in l for l in b.drain(0.5))
