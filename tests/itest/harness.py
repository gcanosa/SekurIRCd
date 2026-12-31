"""Integration-test harness: spawns real bin/sekurircd (and bin/services) processes
on free localhost ports with a generated config, and gives tests a tiny IRC client.
Stdlib only. Everything lives in a temp directory that is removed afterwards."""
import os, re, shutil, signal, socket, subprocess, tempfile, time, base64, struct, hashlib

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
IRCD = os.environ.get("IRCD_BIN", os.path.join(ROOT, "bin", "sekurircd"))        # IRCD_BIN=bin/sekurircd-debug runs the suite under ASan/UBSan
SERVICES = os.environ.get("SERVICES_BIN", os.path.join(ROOT, "bin", "services"))
SVC_NAME, SVC_PW = "services.test.net", "svcsecret"


_ports = set()

# Every directory a test makes with tempfile.mkdtemp (certs, mail spools, daemon dirs...) is removed when the test ends: run.py
# calls cleanup_temp() after each one. The tests that made their own used to leave one in the temp folder per run.
_made = []
_mkdtemp = tempfile.mkdtemp


def _tracked_mkdtemp(*a, **kw):
    d = _mkdtemp(*a, **kw)
    _made.append(d)
    return d


tempfile.mkdtemp = _tracked_mkdtemp


_procs = []


def _spawn(*a, **kw):
    """Popen for a daemon; cleanup_temp() stops it if the test didn't (one that fails while its servers start has nothing to stop them)."""
    _procs.append(subprocess.Popen(*a, **kw))
    return _procs[-1]


def cleanup_temp():
    while _procs:
        p = _procs.pop()
        if p.poll() is None:
            p.kill()
            p.wait()
    while _made:
        shutil.rmtree(_made.pop(), ignore_errors=True)


# run.py -j: each worker gets its own port range ("lo:hi", ITEST_PORTS), so tests running side by side never pick the same port
# between choosing it and the daemon binding it. Walked from a random start; ports in use are skipped.
_range = [int(x) for x in os.environ["ITEST_PORTS"].split(":")] if os.environ.get("ITEST_PORTS") else None
_next = [0]


def free_port():
    """A port nobody is listening on, and never the same one twice in a row of servers: the kernel can hand a just-closed port
    to the next bind(0), which put a hub's link port on its client port and a leaf's TLS handshake got plain text back."""
    while True:
        s = socket.socket()
        if _range:
            lo, hi = _range
            _next[0] = _next[0] or lo + int.from_bytes(os.urandom(2), "big") % (hi - lo)
            p, _next[0] = _next[0], lo + (_next[0] + 1 - lo) % (hi - lo)
            try:
                s.bind(("127.0.0.1", p))
            except OSError:
                s.close()
                continue
        else:
            s.bind(("127.0.0.1", 0))
            p = s.getsockname()[1]
        s.close()
        if p not in _ports:
            if len(_ports) > 5000:
                _ports.clear()
            _ports.add(p)
            return p


def toml_value(v):
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return repr(v)
    if isinstance(v, (list, tuple)):
        return "[" + ", ".join(toml_value(x) for x in v) + "]"
    return '"' + str(v).replace("\\", "\\\\").replace('"', '\\"') + '"'


def render_toml(cfg):
    """cfg: {section: {key: val}} for tables, {section: [ {..}, {..} ]} for arrays of tables."""
    out = []
    for sec, body in cfg.items():
        if isinstance(body, list):
            for tbl in body:
                out.append(f"[[{sec}]]")
                out += [f"{k} = {toml_value(v)}" for k, v in tbl.items()]
                out.append("")
        else:
            out.append(f"[{sec}]")
            out += [f"{k} = {toml_value(v)}" for k, v in body.items()]
            out.append("")
    return "\n".join(out)


class Server:
    """One ircd process. `cfg` entries override/extend the defaults (section-level merge)."""

    def __init__(self, name="irc.test.net", cfg=None, sid=None):
        self.name = name
        self.dir = tempfile.mkdtemp(prefix="itest-")
        self.port = free_port()
        self.tls_port = free_port()
        self.ws_port = free_port()
        self.link_port = free_port()
        self.cfg = {
            "server": {"name": name, "network": "TestNet", "bind": "127.0.0.1", "port": self.port},
            "logging": {"enabled": True, "directory": os.path.join(self.dir, "logs"), "level": "DEBUG"},
            "security": {"rdns_enabled": False, "ident_enabled": False, "flood_max_msgs": 1000, "connect_flood_max": 100000},
            "messages": {"motd": "none.motd"},
        }
        if sid:
            self.cfg["server"]["sid"] = sid
        for sec, body in (cfg or {}).items():
            if isinstance(body, list):
                self.cfg[sec] = body
            else:
                self.cfg.setdefault(sec, {}).update(body)
        self.proc = None
        self.services = None
        self.services_tail = ""  # extra services.toml text (after [storage]) for the daemon this server starts
        self.auto_services = True  # [accounts] enabled -> also run bin/services (NickServ) linked to this server

    def wants_services(self):
        return self.auto_services and self.cfg.get("accounts", {}).get("enabled")

    def _prepare_services(self):
        """Accounts live in the services daemon now: link it in as a peer of this server."""
        links = self.cfg.setdefault("links", {"enabled": True, "mode": "hub", "bind": "127.0.0.1", "port": self.link_port})
        links.setdefault("enabled", True)
        peers = self.cfg.setdefault("links.peers", [])
        if not any(p.get("name") == SVC_NAME for p in peers):
            peers.append({"name": SVC_NAME, "password": SVC_PW})

    def _start_services(self):
        acc = self.cfg.get("accounts", {})
        ns = []
        for k in ("enforce_nicks", "enforce_grace", "max_accounts", "email_command", "admins", "network", "always_on", "always_on_expire_days",
                  "require_email", "verify_window_hours", "account_cloak", "account_cloak_format", "max_accounts_per_email", "max_logins"):
            if k in acc:
                ns.append(f"{k} = {toml_value(acc[k])}")
        store = os.path.join(self.dir, acc.get("store_file", "accounts.json"))
        self.services = Services(self, self.cfg["links"]["port"], nickserv="\n".join(ns), store=store, tail=self.services_tail)
        self.services.start()
        self.wait_services()

    def wait_services(self, timeout=8):
        deadline = time.time() + timeout
        while time.time() < deadline:  # until NickServ is on the network
            probe = Client(self.port, f"svcwait{int(time.time() * 1000) % 100000}", register=True)
            up = any(" 311 " in l for l in probe.say("WHOIS NickServ", 0.3))
            probe.send("QUIT")
            probe.close()
            if up:
                return
            time.sleep(0.2)
        raise RuntimeError("services did not link:\n" + self.services.output() + self.output()[-2000:])

    def write_config(self):
        self.cfg_path = os.path.join(self.dir, "ircd.toml")
        with open(self.cfg_path, "w") as f:
            f.write(render_toml(self.cfg))

    def start(self):
        if self.wants_services():
            self._prepare_services()
        self.write_config()
        self.out = open(os.path.join(self.dir, "ircd.out"), "w")
        self.proc = _spawn([IRCD, "-c", self.cfg_path, "--pidfile", os.path.join(self.dir, "ircd.pid")],
                           cwd=self.dir, stdout=self.out, stderr=subprocess.STDOUT)
        deadline = time.time() + 8
        while time.time() < deadline:
            if self.proc.poll() is not None:
                raise RuntimeError("ircd exited early:\n" + self.output())
            try:
                probe = socket.create_connection(("127.0.0.1", self.port), timeout=0.3)
                try:  # wait for the server to close it: a probe still open counts against a class limit, and a first real client was refused
                    probe.sendall(b"QUIT\r\n")
                    while probe.recv(4096):
                        pass
                except OSError:
                    pass
                probe.close()
                if self.wants_services():
                    if self.services and self.services.proc and self.services.proc.poll() is None:
                        self.wait_services()  # a restart: services relink on their own
                    else:
                        self._start_services()
                return self
            except OSError:
                time.sleep(0.05)
        raise RuntimeError("ircd did not start:\n" + self.output())

    def output(self):
        try:
            self.out.flush()
            return open(os.path.join(self.dir, "ircd.out")).read()
        except OSError:
            return ""

    def stop(self):
        if self.services:
            self.services.stop()
            self.services = None
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        shutil.rmtree(self.dir, ignore_errors=True)

    def restart(self):
        """Stop the process (SIGTERM, so it saves state) but keep the directory; start it again on the same ports."""
        self.proc.terminate()
        self.proc.wait(8)
        self.start()

    def reload(self):
        """Rewrite the config (after editing self.cfg) and send SIGHUP."""
        self.write_config()
        self.port = self.cfg["server"]["port"]
        before = self._rehashes()
        self.proc.send_signal(signal.SIGHUP)
        deadline = time.time() + 20  # a slow VM takes seconds, not the 0.6 this used to sleep
        while self._rehashes() == before and time.time() < deadline:
            time.sleep(0.05)
        time.sleep(0.2)

    def _rehashes(self):
        out = self.output()
        return out.count("rehashed config") + out.count("rehash failed")

    def __enter__(self):
        return self.start()

    def __exit__(self, *a):
        self.stop()

    def client(self, nick, **kw):
        return Client(self.port, nick, **kw)


class Client:
    def __init__(self, port, nick, user=None, realname="Test User", caps=None, register=True, extra=(), host="127.0.0.1", sock=None):
        self.nick = nick
        self.sock = sock or socket.create_connection((host, port), timeout=3)
        self.sock.settimeout(0.2)
        self.buf = b""
        self.lines = []
        for l in extra:
            self.send(l)
        if caps:
            self.send("CAP LS 302")
            self.send("CAP REQ :" + " ".join(caps))
            self.send("CAP END")
        if register:
            self.send(f"NICK {nick}")
            self.send(f"USER {user or nick} 0 * :{realname}")
            self.expect(r" 001 ", 5)

    def send(self, line):
        self.sock.sendall((line + "\r\n").encode())

    def _fill(self, wait):
        end = time.time() + wait
        while True:
            try:
                d = self.sock.recv(65536)
                if not d:
                    return False
                self.buf += d
            except socket.timeout:
                if time.time() >= end:
                    return True
                continue
            except OSError:
                return False
            if b"\n" in self.buf:
                break
        return True

    def _split(self):
        while b"\n" in self.buf:
            line, self.buf = self.buf.split(b"\n", 1)
            self.lines.append(line.rstrip(b"\r").decode(errors="replace"))

    def drain(self, wait=0.3):
        """Read whatever arrives within `wait` seconds; returns and clears all pending lines."""
        end = time.time() + wait
        while time.time() < end:
            if not self._fill(0.05):
                break
            self._split()
        self._split()
        out, self.lines = self.lines, []
        return out

    def expect(self, pattern, timeout=3):
        """Waits for a line matching the regex; returns it (earlier lines stay buffered for later expects)."""
        rx = re.compile(pattern)
        end = time.time() + timeout
        while True:
            for i, l in enumerate(self.lines):
                if rx.search(l):
                    del self.lines[:i + 1]
                    return l
            if time.time() >= end:
                raise AssertionError(f"{self.nick}: no line matching {pattern!r}; buffered: {self.lines[-8:]}")
            self._fill(0.1)
            self._split()

    def saw(self, pattern, wait=0.4):
        """True if a matching line arrives within `wait` (consumes up to and including it)."""
        try:
            self.expect(pattern, wait)
            return True
        except AssertionError:
            return False

    def say(self, line, wait=0.3):
        """Sends `line`; returns what arrives within `wait`. A command to a services bot gets up to 5 s more for the bot's
        answer: it may check a password or save to disk first, and that is slow on a busy CI machine."""
        self.send(line)
        got = self.drain(wait)
        bot = re.match(r"PRIVMSG (\w+Serv) :", line)
        end = time.time() + 5
        while bot and time.time() < end and not any(l.startswith(f":{bot[1]}!") for l in got):
            got += self.drain(0.2)
        return got

    def until(self, line, pattern, timeout=10):
        """Sends `line` and waits for the answer that says it is done: a busy CI machine needs longer than a fixed wait."""
        self.send(line)
        self.expect(pattern, timeout)
        self.drain(0.3)

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


def ws_frame(payload, opcode=1):
    b = payload.encode() if isinstance(payload, str) else payload
    mask = os.urandom(4)
    n = len(b)
    hdr = bytes([0x80 | opcode])
    if n < 126:
        hdr += bytes([0x80 | n])
    else:
        hdr += bytes([0x80 | 126]) + struct.pack(">H", n)
    return hdr + mask + bytes(c ^ mask[i % 4] for i, c in enumerate(b))


def ws_parse(buf):
    """Returns ([(opcode, text)], remaining_bytes) from a server->client byte stream."""
    out = []
    while len(buf) >= 2:
        ln, h = buf[1] & 0x7F, 2
        if ln == 126:
            if len(buf) < 4:
                break
            ln, h = struct.unpack(">H", buf[2:4])[0], 4
        if len(buf) < h + ln:
            break
        out.append((buf[0] & 0xF, buf[h:h + ln].decode(errors="replace")))
        buf = buf[h + ln:]
    return out, buf


class Services:
    """bin/services (ChanServ + NickServ) linked to `srv`. `nickserv` / `chanserv_extra` are extra lines for those sections."""

    def __init__(self, srv, link_port, peer_name=SVC_NAME, password=SVC_PW, extra="", nickserv="", store=None, tail="", link_extra="", host="127.0.0.1"):
        self.dir = tempfile.mkdtemp(prefix="itest-svc-")
        self.pidfile = os.path.join(self.dir, "services.pid")
        self.conf = os.path.join(self.dir, "services.toml")
        store_line = f'store_file = "{store}"\n' if store else ""
        self.body = (f'[link]\nhost = "{host}"\nport = {link_port}\nname = "{peer_name}"\npassword = "{password}"\n{link_extra}\n'
                     f'[chanserv]\nnick = "ChanServ"\n{extra}\n[nickserv]\n{store_line}{nickserv}\n'
                     f'[storage]\npath = "cs.json"\nbackup_count = 1\n')
        self.proc = None
        self.write(tail)

    def write(self, tail=""):
        """(Re)write services.toml: the usual sections, then `tail` (e.g. [[opers]] tables, which come after [storage])."""
        with open(self.conf, "w") as f:
            f.write(self.body + "\n" + tail)

    def start(self):
        self.proc = _spawn([SERVICES, "-c", "services.toml"], cwd=self.dir,
                           stdout=open(os.path.join(self.dir, "out"), "w"), stderr=subprocess.STDOUT)
        time.sleep(1.2)
        return self

    def output(self):
        try:
            return open(os.path.join(self.dir, "out")).read()
        except OSError:
            return ""

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        shutil.rmtree(self.dir, ignore_errors=True)

    def __enter__(self):
        return self.start()

    def __exit__(self, *a):
        self.stop()


def ChanServ(srv, link_port, peer_name=SVC_NAME, password=SVC_PW, extra=""):
    """ChanServ alone (the services daemon with NickServ off), as the ChanServ tests always ran it."""
    return Services(srv, link_port, peer_name, password, extra, nickserv="enabled = false")


class Network:
    """A tree of linked ircd processes. net.add("hub") ... net.add("leaf", parent="hub"); net.start()."""

    def __init__(self, cfg=None):
        self.servers = {}
        self.parents = {}
        self.order = []
        self.cfg = cfg or {}
        self.password = "linkpw"

    def add(self, name, parent=None, cfg=None):
        sid = f"{len(self.order) + 1}{chr(65 + len(self.order))}{chr(66 + len(self.order))}"
        merged = {k: dict(v) if isinstance(v, dict) else list(v) for k, v in self.cfg.items()}
        for sec, body in (cfg or {}).items():
            if isinstance(body, list):
                merged[sec] = body
            else:
                merged.setdefault(sec, {}).update(body)
        s = Server(name=f"{name}.test.net", cfg=merged, sid=sid)
        s.cfg["links"] = {"enabled": True, "mode": "both", "bind": "127.0.0.1", "port": s.link_port, "reconnect_delay": 1.0,
                          "reconnect_delay_max": 2.0, "ping_interval": 60.0, "ping_timeout": 180.0}
        s.cfg["links.peers"] = []
        s.auto_services = not self.order  # one services daemon per network, on the first server
        self.servers[name] = s
        self.parents[name] = parent
        self.order.append(name)
        if parent:
            p = self.servers[parent]
            p.cfg["links.peers"].append({"name": s.name, "password": self.password})
            s.cfg["links.peers"].append({"name": p.name, "password": self.password, "host": "127.0.0.1", "port": p.link_port})
        return s

    def __getitem__(self, name):
        return self.servers[name]

    def start(self, wait=True):
        for name in self.order:
            self.servers[name].start()
        if wait:
            self.wait_converged()
        return self

    def wait_converged(self, timeout=10):
        """Until every server lists every server in LINKS."""
        want = len(self.order)
        deadline = time.time() + timeout
        while time.time() < deadline:
            ok = True
            for s in self.servers.values():
                self._probe_n = getattr(self, "_probe_n", 0) + 1
                probe = Client(s.port, f"probe{self._probe_n}", register=True)
                lines = probe.say("LINKS", 0.4)
                probe.send("QUIT")
                probe.close()
                if sum(" 364 " in l for l in lines) < want:
                    ok = False
                    break
            if ok:
                return
            time.sleep(0.3)
        raise AssertionError("network did not converge: " + str({n: s.output()[-300:] for n, s in self.servers.items()}))

    def stop(self):
        errors = []
        for s in self.servers.values():
            try:
                s.stop()
            except AssertionError as e:
                errors.append(str(e))
        if errors:
            raise AssertionError("\n".join(errors))

    def __enter__(self):
        return self.start()

    def __exit__(self, *a):
        self.stop()

    def client(self, server, nick, **kw):
        c = self.servers[server].client(nick, **kw)
        time.sleep(0.3)  # let the new user's UID reach the rest of the tree before a test addresses them
        return c
