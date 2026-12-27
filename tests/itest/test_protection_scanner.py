"""The open-proxy scanner against small proxies on this machine, and PROTECT SCAN."""
import socket
import struct
import threading
import time
from harness import Client, Server, free_port

OPER = [{"name": "boss", "password": "pw", "hosts": ["*@*"]}]


def listen(handler):
    """A listener that runs handler(conn) for every connection; returns its port."""
    port = free_port()
    ls = socket.socket()
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind(("127.0.0.1", port))
    ls.listen(20)

    def one(c):
        try:
            handler(c)
        except OSError:
            pass

    def run():
        while True:
            one_conn, _ = ls.accept()
            threading.Thread(target=one, args=(one_conn,), daemon=True).start()
    threading.Thread(target=run, daemon=True).start()
    return port


def socks5(c):
    c.recv(3)
    c.sendall(b"\5\0")
    req = c.recv(10)
    up = socket.create_connection((socket.inet_ntoa(req[4:8]), struct.unpack(">H", req[8:10])[0]), 3)
    c.sendall(b"\5\0\0\1" + b"\0" * 6)
    while data := up.recv(4096):
        c.sendall(data)


def swallow(c):  # a firewall that lets the probe connect and never answers
    while c.recv(100):
        pass


def server(ports, sec=None, **scanner):
    s = Server(cfg={"operators": OPER, "security": dict({"protection_file": "protection.toml", "klines_file": "klines.json"}, **(sec or {}))})
    keys = dict({"enabled": "true", "action": '"zline"', "timeout": "5.0"}, **scanner)
    with open(f"{s.dir}/protection.toml", "w") as f:
        f.write("[scanner]\n" + "".join(f"{k} = {v}\n" for k, v in keys.items()))
        f.write(f"protocols = [{', '.join(chr(34) + p + chr(34) for p in ports)}]\n[scanner.target]\nip = \"127.0.0.1\"\nport = {s.port}\n")
    return s


def tries(s, n, close=False):
    """How many of n clients from this address get in."""
    got, keep = 0, []
    for i in range(n):
        try:
            c = Client(s.port, f"n{i}", register=False)
            c.send(f"NICK n{i}")
            c.send("USER x 0 * :x")
            got += c.saw(r" 001 ", 0.3)
            c.close() if close else keep.append(c)
        except OSError:
            pass
    return got


def test_an_open_proxy_is_banned_with_the_right_words():
    for action, word in (("zline", "Z-Lined: "), ("kline", "K-Lined: "), ("reject", "(")):
        with server([f"socks5:{listen(socks5)}"], action=f'"{action}"') as s:
            c = Client(s.port, "vic", register=False)
            line = c.expect(r"ERROR .*Open socks5 proxy")
            assert f"{word}Open socks5" in line, line


def test_a_scan_that_hangs_does_not_switch_the_limits_off():
    port = listen(swallow)
    with server([f"socks5:{port}"], {"max_connections_per_ip": 2}) as s:
        got = tries(s, 6)
        assert got <= 3, f"{got} connections with a cap of 2 (one more is the scan's own)"
    with server([f"socks5:{port}"], {"connect_flood_max": 4, "connect_flood_window": 60.0}) as s:
        got = tries(s, 10, close=True)
        assert got <= 5, f"{got} connections with connect_flood_max = 4"


def test_protect_scan_tells_the_oper_the_result():
    with server([f"http:{free_port()}"]) as s:
        o = s.client("o")
        o.say("OPER boss pw", 0.6)
        for _ in range(20):  # connecting started a scan of its own; a refused connect takes 2 s on Windows
            o.send("PROTECT SCAN 127.0.0.1")
            if "Not scanning" not in o.expect(r"canning 127\.0\.0\.1"): break
            time.sleep(0.5)
        o.expect(r"Scan of 127\.0\.0\.1 finished: no open proxy found")
        assert any("Usage: PROTECT" in l for l in o.say("PROTECT NOPE"))
