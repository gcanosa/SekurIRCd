"""tools/*: every script's own selftest, and what broke in them before, run in a throwaway copy of the tree: --fix on a
config with comments after its headers, a certificate for a hand-written [tls], a backup taken and restored, and an upgrade
that has to give the admin's files and daemons back."""
import importlib.util, os, shutil, sqlite3, subprocess, sys, tempfile
from argparse import Namespace

try:
    import tomllib
except ImportError:  # Python < 3.11
    tomllib = None

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SH = shutil.which("dash") or "/bin/sh"
LIVE = """[server] # who we are
name = "irc.example.org"
network = "Example"
bind = "127.0.0.1"
port = 26667
colour = "red"

[tls]   # certificates
enabled=false
cert_file="tls/my.pem"   # not the default name
key_file = 'tls/my.key'
port = 26697
[links] # the hub
enabled = false
port = 27000
[security]
flood_max_msgs = 7
"""


class Tree:
    """A copy of what the tools work on, with this build's binaries. Nothing in it is the real config."""
    def __enter__(self):
        self.root = tempfile.mkdtemp(prefix="itest-tools-")
        self.d = f"{self.root}/a tree"  # a space: paths must survive it
        shutil.copytree(f"{REPO}/tools", f"{self.d}/tools", ignore=shutil.ignore_patterns("__pycache__"))
        for f in ("sekurircd", "src/version.h", "config/sekurircd.template.toml", "config/protection.template.toml",
                  "config/ircd.template.motd", "services/services.template.toml", "stats/stats.template.toml", "stats/netstats.py"):
            os.makedirs(os.path.dirname(f"{self.d}/{f}"), exist_ok=True)
            shutil.copy(f"{REPO}/{f}", f"{self.d}/{f}")
        os.symlink(f"{REPO}/bin", f"{self.d}/bin")
        return self

    def __exit__(self, *_):
        shutil.rmtree(self.root, ignore_errors=True)

    def write(self, path, text, mode=0o600):
        p = f"{self.d}/{path}"
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as f:
            f.write(text)
        os.chmod(p, mode)

    def read(self, path):
        with open(f"{self.d}/{path}") as f:
            return f.read()

    def run(self, *cmd, code=0, cwd=None, stdin="", **env):
        p = subprocess.run(cmd, cwd=cwd or self.d, input=stdin, capture_output=True, text=True, timeout=120, env={**os.environ, **env})
        assert p.returncode == code, f"{cmd}: exit {p.returncode}, not {code}\n{p.stdout}{p.stderr}"
        return p.stdout + p.stderr


def load(path):
    spec = importlib.util.spec_from_file_location("tool_under_test", path)
    m = importlib.util.module_from_spec(spec)
    sys.path.insert(0, os.path.dirname(path))
    try:
        spec.loader.exec_module(m)
    finally:
        sys.path.pop(0)
    return m


def test_a_build_without_git_is_a_clean_release():
    """Nothing to compare with is not "modified": every release tarball said SekurIRCd-1.3.7(release-dirty) in /VERSION."""
    d = tempfile.mkdtemp(prefix="itest-tarball-")
    shutil.copy(f"{REPO}/Makefile", d)
    env = {k: v for k, v in os.environ.items() if not k.startswith("MAKE")}
    out = subprocess.run([shutil.which("gmake") or "make", "-pn"], cwd=d, env=env, capture_output=True, text=True).stdout
    assert "BUILD_ID := release\n" in out, [l for l in out.splitlines() if "BUILD_ID" in l]


def test_selftests():
    env = {**os.environ, "OPENSSL_CONF": "/nonexistent"}  # as on NetBSD, which has no openssl.cnf
    ps = {f: subprocess.Popen([sys.executable, f"{REPO}/tools/{f}.py", "--selftest"], env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
          for f in ("confcheck", "linkmgmt", "makeconf", "upgrade")}
    for f, p in ps.items():
        out = p.communicate(timeout=120)[0]
        assert p.returncode == 0 and "selftest ok" in out, f"{f}: {out}"


def test_fix_keeps_every_setting():
    if not tomllib: return
    with Tree() as t:
        t.write("config/sekurircd.toml", LIVE)
        t.run(sys.executable, "tools/confcheck.py", "--fix", "--write", "--no-banner")
        old, new = tomllib.loads(LIVE), tomllib.loads(t.read("config/sekurircd.toml"))
        assert new["tls"] == old["tls"] and new["links"] == old["links"], new
        assert "colour" not in new["server"] and tomllib.loads(t.read("config/protection.toml"))["flood"]["max_msgs"] == 7
        fixed = t.read("config/sekurircd.toml")
        t.run(sys.executable, "tools/confcheck.py", "--fix", "--write", "--no-banner")
        assert t.read("config/sekurircd.toml") == fixed, "a second --fix has nothing to do"


def test_services_only_box_is_no_error():
    with Tree() as t:
        shutil.copy(f"{t.d}/services/services.template.toml", f"{t.d}/services/services.toml")
        os.chmod(f"{t.d}/services/services.toml", 0o600)
        assert "services daemon only" in t.run(sys.executable, "tools/confcheck.py", "--no-banner")


def test_makeconf_checks_a_relative_path():
    with Tree() as t:
        t.write("sub/my.toml", LIVE)
        m, cwd = load(f"{t.d}/tools/makeconf.py"), os.getcwd()
        os.chdir(t.d)
        try:
            assert m.check("sekurircd", "sub/my.toml")
        finally:
            os.chdir(cwd)


def test_mkcert_reads_and_enables_a_hand_written_tls():
    with Tree() as t:
        t.write("acme/acme.sh", '#!/bin/sh\necho "$*" >> "$ACME_HOME/calls"\n[ "$1" = --install-cert ] || exit 0\nwhile [ $# -gt 0 ]; do\n'
                'case "$1" in --key-file) echo KEY > "$2";; --fullchain-file) echo CERT > "$2";; esac; shift; done\n', 0o755)
        env = {"ACME_HOME": f"{t.d}/acme", "DuckDNS_Token": "x"}
        cmd = (SH, "tools/mkcert.sh", "--domain", "irc.example.org", "--pidfile", "run/my.pid")
        t.write("config/sekurircd.toml", LIVE, 0o640)
        out = t.run(*cmd, "--dry-run", **env)
        assert "certificate installed" not in out and t.read("config/sekurircd.toml") == LIVE, out
        t.run(*cmd, **env)
        assert t.read("config/tls/my.pem") == "CERT\n" and t.read("config/tls/my.key") == "KEY\n", "where [tls] says"
        assert t.read("config/sekurircd.toml") == LIVE.replace("enabled=false", "enabled = true", 1), "only [tls] enabled changed"
        assert os.stat(f"{t.d}/config/sekurircd.toml").st_mode & 0o777 == 0o640
        assert "/a tree/run/my.pid" in t.read("acme/calls"), "cron renews from another directory"
        t.write("config/sekurircd.toml", LIVE.replace("enabled=false\n", "", 1))  # not set at all
        t.run(*cmd, **env)
        assert "[tls]   # certificates\nenabled = true\n" in t.read("config/sekurircd.toml")


def test_backup_and_restore():
    with Tree() as t:
        sh = (SH, f"{t.d}/tools/backup-config.sh")
        os.mkdir(f"{t.root}/my backups")
        assert "nothing to back up" in t.run(*sh, "my backups", code=3, cwd=t.root)
        t.write("real/cert.pem", "CERT 1\n")
        os.makedirs(f"{t.d}/config/tls")
        os.symlink("../../real/cert.pem", f"{t.d}/config/tls/cert.pem")
        files = {"config/sekurircd.toml": LIVE, "config/conf.d/opers.toml": "# opers\n", "config/ircd.smotd": "short\n",
                 "config/tls/my.key": "KEY\n", "services/services.toml.disabled": "# off\n"}
        for f, text in files.items(): t.write(f, text)
        db = sqlite3.connect(f"{t.d}/stats/stats.db")
        db.executescript("create table t(x); insert into t values (1), (2), (3);"); db.close()
        t.run(*sh, "my backups", cwd=t.root)  # a relative directory, from somewhere else
        arc, = [f"{t.root}/my backups/{f}" for f in os.listdir(f"{t.root}/my backups")]
        names = subprocess.run(["tar", "-tzf", arc], capture_output=True, text=True, check=True).stdout.split()
        assert set(names) == {*files, "config/tls/cert.pem", "stats/stats.db"}, names
        assert "already matches" in t.run(*sh, "--restore", arc)

        # change everything; the panel died and left a write-ahead log
        for f in files: t.write(f, LIVE.replace("Example", "Other") if f == "config/sekurircd.toml" else "changed\n")
        t.write("real/cert.pem", "CERT 2\n")
        os.remove(f"{t.d}/config/ircd.smotd")
        subprocess.run([sys.executable, "-c", "import sqlite3, os, sys; d = sqlite3.connect(sys.argv[1]); d.execute('pragma journal_mode=wal'); "
                        "d.execute('delete from t'); d.commit(); os._exit(0)", f"{t.d}/stats/stats.db"], check=True)
        t.run(*sh, "--restore", arc, stdin="y\n")
        assert {f: t.read(f) for f in files} == files
        assert os.path.islink(f"{t.d}/config/tls/cert.pem") and t.read("real/cert.pem") == "CERT 2\n", "a link is left to its owner"
        db = sqlite3.connect(f"{t.d}/stats/stats.db")
        assert db.execute("select count(*) from t").fetchone() == (3,); db.close()

        # a config the server refuses: back to what was there
        t.write("config/sekurircd.toml", LIVE.replace("26667", "0"))
        t.run(*sh, "my bad", cwd=t.root, stdin="y\n")
        bad, = [f"{t.root}/my bad/{f}" for f in os.listdir(f"{t.root}/my bad")]
        t.write("config/sekurircd.toml", LIVE); os.remove(f"{t.d}/config/ircd.smotd")
        assert "your files are as they were" in t.run(*sh, "--restore", bad, stdin="y\nn\n", code=1)
        assert t.read("config/sekurircd.toml") == LIVE and not os.path.exists(f"{t.d}/config/ircd.smotd")


def test_upgrade_keeps_edits_and_brings_the_daemons_back():
    if not shutil.which("git"): return
    with Tree() as t:
        m, cwd, env = load(f"{t.d}/tools/upgrade.py"), os.getcwd(), dict(os.environ)
        r = f"{t.root}/repo"
        os.makedirs(f"{r}/doc")
        g = lambda *a: subprocess.run(["git", "-c", "user.email=t@example.org", "-c", "user.name=t", *a], cwd=r, check=True,
                                      capture_output=True, text=True).stdout.strip()
        g("init", "-q")
        def put(p, s, mode=0o644):
            with open(f"{r}/{p}", "w") as f: f.write(s)
            os.chmod(f"{r}/{p}", mode)
        # a wrapper whose daemons are down until it is told to start them
        put("sekurircd", '#!/bin/sh\necho "$1" >> calls\n[ "$1" != start ] || touch up\n[ "$1" != stop ] || rm -f up\n'
            'if [ -f up ]; then echo "sekurircd:  running (pid 1)"; else echo "sekurircd:  stopped"; fi\n', 0o755)
        for f in ("doc/a", "doc/b", "keep"): put(f, "one\n")
        g("add", "-A"); g("commit", "-qm", "1"); one = g("rev-parse", "HEAD")
        g("rm", "-qr", "doc"); put("doc", "a file now\n"); g("add", "-A"); g("commit", "-qm", "2"); two = g("rev-parse", "HEAD")
        g("checkout", "-q", one)
        for f in ("doc/a", "keep"): put(f, "mine\n")
        os.chdir(r)
        try:
            m.ARGS = Namespace(yes=True, dry_run=False, restart=False, no_restart=False)
            m.LOG = m.Log("test")
            m.switch([["checkout", "-q", "--detach", two]], two)
            assert open("keep").read() == "mine\n" and open("doc-a.mine").read() == "mine\n", "no edit is lost"
            os.makedirs("bin")
            for n in ("sekurircd", "sekurircd.prev"): put(f"bin/{n}", "#!/bin/sh\n", 0o755)
            m.json.dump({"time": "2026-01-01 00:00", "from": {"sha": one, "branch": None, "version": "1"}, "to": {"version": "2"},
                         "prev_binaries": ["sekurircd"]}, open(m.STATE_FILE, "w"))
            m.rollback(start=True)
            assert os.path.exists("up") and "start" in open("calls").read().split(), "nothing ran any more: started again"

            # the same when systemd runs them: after the failed start its unit is no longer "active"
            os.makedirs("fake"); os.makedirs("cfg/systemd/user"); put("cfg/systemd/user/sekurircd.service", ""); put("state", "active\n")
            put("fake/systemctl", '#!/bin/sh\necho "systemctl $2" >> calls\n[ "$2" != is-active ] || cat state\n[ "$2" != restart ] || touch up\n', 0o755)
            os.environ.update(PATH=f"{r}/fake:{env['PATH']}", XDG_CONFIG_HOME=f"{r}/cfg")
            m._systemd = None
            assert m.systemd_runs_them()
            put("state", "failed\n"); os.remove("up"); os.remove("calls")
            put("bin/sekurircd.prev", "#!/bin/sh\n", 0o755)
            m.json.dump({"time": "2026-01-01 00:00", "from": {"sha": one, "branch": None, "version": "1"}, "to": {"version": "2"},
                         "prev_binaries": ["sekurircd"]}, open(m.STATE_FILE, "w"))
            m.rollback(start=True)
            calls = open("calls").read().splitlines()
            assert os.path.exists("up") and "systemctl restart" in calls and "start" not in calls, calls
            assert calls.index("systemctl reset-failed") < calls.index("systemctl restart"), calls
        finally:
            os.chdir(cwd)
            os.environ.clear(); os.environ.update(env)
