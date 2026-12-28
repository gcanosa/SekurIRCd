#!/usr/bin/env python3
"""SekurIRCd upgrade assistant (git checkouts; Python 3.8+, stdlib only).

Pick the latest release or the latest main, review what changes (versions,
changelog, new config options), back everything up, build safely, install,
optionally restart -- and roll back if something goes wrong. Your live config
is only touched with your OK: before the restart it offers tools/confcheck.py
--fix (settings moved to where they live now, the same behaviour, backups kept).
Every run writes logs/SekurIRCd-upgrade-<date>.log.

An install from a source tarball (no .git) isn't a checkout: the interactive run offers to make it one (only a .git
folder is written, no file of yours is touched; undo with rm -rf .git). --check and --rollback just say so (exit 11).

  tools/upgrade.py                    interactive
  tools/upgrade.py --check            report new releases/commits only (exit 10 = updates, 11 = not a git checkout)
  tools/upgrade.py --dry-run          show everything, change nothing
  tools/upgrade.py --channel release --yes --backup-dir /srv/backups
  tools/upgrade.py --rollback         undo the last upgrade
  tools/upgrade.py --convert --yes    turn a tarball install into a checkout without asking (--yes alone never does)
"""
import argparse, collections, getpass, glob, hashlib, json, os, platform, re
import shutil, socket, subprocess, sys, tarfile, textwrap, time, urllib.request
from typing import Any, NoReturn

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TTY = sys.stdout.isatty()
ANSI = re.compile(r"\033\[[0-9;]*m")
STATE_FILE = "logs/upgrade-state.json"
DEFAULT_ORIGIN = "https://github.com/gcanosa/SekurIRCd.git"
NOT_A_CLONE = 11  # exit status when there is no git checkout to work on (--check, --rollback, --yes without --convert)
TEMPLATES = {  # template -> the live file an admin copied it to
    "config/sekurircd.template.toml": "config/sekurircd.toml",
    "config/protection.template.toml": "config/protection.toml",
    "services/services.template.toml": "services/services.toml",
    "stats/stats.template.toml": "stats/stats.toml",
}
# bin/services is the services daemon (NickServ, ChanServ, MemoServ, GroupServ, HostServ, BotServ); bin/chanserv is the same program under its old name, kept so
# an install upgraded by an older upgrade.py keeps working (see the Makefile).
BINARIES = ("sekurircd", "services", "chanserv")
BACKUP_EXCLUDE = {".git", "build", "build-debug", "build.new", "bin.new", "logs",
                  "plans", ".codegraph", ".claude", "node_modules"}


def c(code, s): return f"\033[{code}m{s}\033[0m" if TTY else s
def bold(s): return c("1", s)
def dim(s): return c("2", s)
def red(s): return c("31", s)
def green(s): return c("32", s)
def yellow(s): return c("33", s)
def cyan(s): return c("36", s)


class Log:
    def __init__(self, kind):
        os.makedirs("logs", exist_ok=True)
        self.path = f"logs/SekurIRCd-{kind}-{time.strftime('%Y%m%d-%H%M%S')}.log"
        self.f = open(self.path, "a", buffering=1)

    def w(self, s=""):
        for line in ANSI.sub("", str(s)).splitlines() or [""]:
            self.f.write(f"{time.strftime('%H:%M:%S')}  {line}\n")


LOG: Log = None  # type: ignore  # set in main()
ARGS: argparse.Namespace = None  # type: ignore  # set in main()
_step = 0
_total = 10  # steps in a full upgrade run; main() sets 1 for --rollback


def out(s=""): print(s); LOG.w(s)
def info(s): out(f"  {s}")
def ok(s): out(f"  {green('✔')} {s}")
def warn(s): out(f"  {yellow('!')} {s}")
def fail(s): out(f"  {red('✘')} {s}")


def step(title):
    global _step, _total
    _step += 1; _total = max(_total, _step)  # a rollback at the end of an upgrade is one more than planned
    f = int(12 * _step / _total)
    out(); out(bold(cyan(f"━━ [{'█' * f}{'░' * (12 - f)}] Step {_step}/{_total}: {title}")))


def die(msg, code=1) -> NoReturn:
    fail(msg)
    LOG.w("RESULT: ABORTED")
    print(dim(f"  Log: {LOG.path}"))
    sys.exit(code)


def ask(q, default=True):
    if ARGS.yes:
        ans = default
    else:
        try:
            r = input(f"  {bold('?')} {q} {dim('[Y/n]' if default else '[y/N]')} ").strip().lower()
        except EOFError:
            die("no interactive terminal (use --yes)")
        ans = default if not r else r.startswith("y")
    LOG.w(f"? {q} -> {'yes' if ans else 'no'}")
    return ans


def prompt(q, default):
    if ARGS.yes:
        r = default
    else:
        try:
            r = input(f"  {bold('?')} {q} {dim('[' + default + ']')} ").strip() or default
        except EOFError:
            die("no interactive terminal (use --yes)")
    LOG.w(f"? {q} -> {r}")
    return r


def bar(i, n, label=""):
    if not TTY:
        return
    w = 24; f = int(w * i / max(n, 1))
    room = shutil.get_terminal_size().columns - w - 16
    print(f"\r  {cyan('[' + '█' * f + '░' * (w - f) + ']')} {i}/{n} {dim(label[-max(room, 10):])}\033[K", end="", flush=True)


def endbar():
    if TTY: print()


# ---------------------------------------------------------------- subprocess/git
class RunError(Exception):
    def __init__(self, cmd, p):
        self.cmd, self.p = cmd, p


def run(cmd, check=True, log_out=True):
    LOG.w("$ " + " ".join(cmd))
    p = subprocess.run(cmd, capture_output=True, text=True, errors="replace")
    if log_out:
        if p.stdout.strip(): LOG.w(p.stdout.rstrip())
        if p.stderr.strip(): LOG.w(p.stderr.rstrip())
    LOG.w(f"(exit {p.returncode})")
    if check and p.returncode:
        raise RunError(cmd, p)
    return p


def git(*a, check=True): return run(["git", *a], check).stdout.strip()


def gshow(ref, path):
    p = run(["git", "show", f"{ref}:{path}"], check=False, log_out=False)
    return p.stdout if p.returncode == 0 else None


def vt(v):
    n = [int(x) for x in re.findall(r"\d+", v or "0")[:3]]
    return tuple(n + [0] * (3 - len(n)))


def version_of(text):
    m = re.search(r'SEKURIRCD_VERSION\s+"([^"]+)"', text or "")
    return m.group(1) if m else None


def git_version(sha, version):
    """What a build of `sha` reports: `version` on a v* tag, else version-git.<commit date> (same rule as the Makefile)."""
    if not version or run(["git", "describe", "--exact-match", "--tags", "--match", "v[0-9]*", sha], check=False).returncode == 0:
        return version
    return f"{version}-git.{git('log', '-1', '--format=%cd', '--date=format:%Y%m%d', sha)}"


def describe(ref) -> Any:
    p = run(["git", "rev-parse", "--verify", "--quiet", ref + "^{commit}"], check=False)
    if p.returncode:
        return None
    sha = p.stdout.strip()
    version = version_of(gshow(sha, "src/version.h"))
    # "version" is version.h's release number (comparisons, changelog); "full" is what the binary reports
    return {"ref": ref, "sha": sha, "short": sha[:7], "version": version, "full": git_version(sha, version),
            "date": git("log", "-1", "--format=%cs", sha), "subject": git("log", "-1", "--format=%s", sha)}


def is_ancestor(a, b): return run(["git", "merge-base", "--is-ancestor", a, b], check=False).returncode == 0


def rewritten_base(cur_sha, target_sha):
    """When `cur` and `target` share no history but cur's code is exactly an upstream commit's (upstream rewrote and
    force-pushed its history: new hashes, same files), that upstream commit; else None. Nothing local is lost moving on."""
    tree = git("rev-parse", f"{cur_sha}^{{tree}}", check=False)
    for ln in git("log", "--format=%H %T", "-n", "2000", target_sha, check=False).splitlines():
        h, t = ln.split()
        if t == tree: return h
    return None


def build_state(cur):
    """What actually runs vs the source: (binary_version, needs_rebuild, needs_restart, why).
    bin/sekurircd --version is compared with what this checkout builds; a daemon started before bin/sekurircd was
    last written still runs the older binary (make doesn't restart anything)."""
    v = run(["bin/sekurircd", "--version"], check=False).stdout.split() if os.path.exists("bin/sekurircd") else []
    binv = v[1].rstrip(",") if len(v) > 1 else None
    rebuild = binv != cur["full"]
    restart = False
    m = re.search(r"sekurircd:\s+running \(pid (\d+)\)", run(["./sekurircd", "status"], check=False).stdout)
    if m and binv:
        started = run(["env", "LC_ALL=C", "ps", "-o", "lstart=", "-p", m[1]], check=False).stdout.strip()
        try: restart = time.mktime(time.strptime(started, "%a %b %d %H:%M:%S %Y")) < os.path.getmtime("bin/sekurircd") - 1
        except ValueError: pass
        if restart and services_only_upgrade(cur["sha"]): restart = False  # same ircd code, only services were restarted
    why = (f"bin/sekurircd is {binv or 'missing'}, this source builds {cur['full']}" if rebuild else
           "the running ircd was started before bin/sekurircd was rebuilt" if restart else "")
    return binv, rebuild, restart, why


def services_only_upgrade(sha):
    """True if the last upgrade, to `sha`, left the ircd source unchanged and restarted only services."""
    try:
        s = json.load(open(STATE_FILE))
        return bool(s.get("services_only")) and s["to"]["sha"] == sha
    except (OSError, ValueError, KeyError):
        return False


def ircd_unchanged(base, sha):
    """No ircd source change between `base` and `sha` (src/ and the Makefile): the running ircd already is that code."""
    return run(["git", "diff", "--quiet", base, sha, "--", "src", "Makefile"], check=False).returncode == 0


def latest_release() -> Any:
    """(tag, title, source): gh CLI, then GitHub API, then newest local tag."""
    if shutil.which("gh"):
        p = run(["gh", "release", "list", "--limit", "1", "--exclude-drafts", "--exclude-pre-releases",
                 "--json", "tagName,name"], check=False)
        try:
            r = json.loads(p.stdout)[0]
            return r["tagName"], r["name"], "gh"
        except Exception:
            pass
    m = re.search(r"github\.com[:/](.+?)(?:\.git)?$", git("remote", "get-url", "origin", check=False))
    if m:
        try:
            req = urllib.request.Request(f"https://api.github.com/repos/{m[1]}/releases/latest",
                                         headers={"User-Agent": "sekurircd-upgrade"})
            with urllib.request.urlopen(req, timeout=8) as r:
                j = json.load(r)
            return j["tag_name"], j.get("name") or "", "GitHub API"
        except Exception as e:
            LOG.w(f"GitHub API failed: {e}")
    tags = git("tag", "--list", "v[0-9]*", "--sort=-v:refname").split()
    return (tags[0], "", "local git tags") if tags else None


# ---------------------------------------------------------------- config news
SEC_RE = re.compile(r"^\s*#?\s*(\[\[?[A-Za-z0-9_.-]+\]\]?)\s*(?:#.*)?$")  # "[tls]   # a comment" is a header too
KEY_RE = re.compile(r"^\s*(#\s*)?([A-Za-z_][A-Za-z0-9_-]*)\s*=\s*(.*?)\s*$")
VAL_RE = re.compile(r"""^("|'|-?\d|\[|\{|true\b|false\b)""")


def is_comment(ln): return ln.lstrip().startswith("#")


def is_setting(ln):
    """KEY_RE's match when `ln` sets a key; a commented '# key = value' counts, prose that looks like one doesn't."""
    k = KEY_RE.match(ln)
    return k if k and (not k[1] or (VAL_RE.match(k[3]) and not k[3].endswith("."))) else None


def strip_comment(s):
    """`s` up to its trailing comment: a # inside quotes is no comment."""
    return re.match(r"""(?:[^"'#]|"(?:\\.|[^"\\])*"|'[^']*')*""", s)[0].rstrip()


def value_end(lines, i):
    """Last line of the setting starting at lines[i]: arrays, inline tables and triple-quoted strings span lines."""
    v, com = KEY_RE.match(lines[i])[3], is_comment(lines[i])
    more = lambda j: j + 1 < len(lines) and (not com or is_comment(lines[j + 1]))  # a commented value ends with its comment
    text = lambda j: lines[j].lstrip().lstrip("#") if com else lines[j]
    j = i
    for q in ('"""', "'''"):
        if v.startswith(q):
            rest = v[3:]
            while q not in rest and more(j):
                j += 1; rest = text(j)
            return j
    def depth(s):
        s = re.sub(r""""(?:\\.|[^"\\])*"|'[^']*'""", "", strip_comment(s))
        return sum(s.count(c) for c in "[{") - sum(s.count(c) for c in "]}")
    d = depth(v)
    while d > 0 and more(j):
        j += 1; d += depth(text(j))
    return j


def scan(lines):
    """(first line, last line, header match or None, setting match or None) of each header, setting or other line. What
    stands inside a value that spans lines is part of that setting, whatever it looks like."""
    i = 0
    while i < len(lines):
        s = SEC_RE.match(lines[i]); k = None if s else is_setting(lines[i])
        e = value_end(lines, i) if k else i
        yield i, e, s, k
        i = e + 1


def parse_settings(text):
    """{(section, key): {value, active, doc}}, {sections}. Commented example
    settings ('# key = value') count too -- templates document options that way.
    A setting in force belongs to the last header in force (a commented one above it changes nothing), and wins over a
    commented example of the same key."""
    d, secs, sec, act, doc = {}, set(), "", "", []
    lines = (text or "").splitlines()
    for i, _, s, k in scan(lines):
        ln = lines[i]
        if s:
            sec = s[1].strip("[]"); secs.add(sec); doc = []
            if not is_comment(ln): act = sec
        elif k:
            at = (sec if k[1] else act, k[2])
            if not (k[1] and d.get(at, {}).get("active")):
                d[at] = {"value": k[3], "active": not k[1], "doc": doc[-6:]}
            doc = []
        elif is_comment(ln):
            t = ln.strip().lstrip("#").strip()
            if t and not set(t) <= set("-= "): doc.append(t)
        else:
            doc = []
    return d, secs


def diff_settings(old_text, new_text, live_text):
    old, osec = parse_settings(old_text)
    new, nsec = parse_settings(new_text)
    live, _ = parse_settings(live_text)
    return {
        "added": [(k, v, k in live) for k, v in new.items() if k not in old],
        "changed": [(k, old[k]["value"], v["value"]) for k, v in new.items() if k in old and old[k]["value"] != v["value"]],
        "removed": [(k, k in live and live[k]["active"]) for k in old if k not in new],
        "new_secs": sorted(nsec - osec),
    }


def config_news(old_ref, new_ref):
    res = []
    for tpl, live_path in TEMPLATES.items():
        new_t = gshow(new_ref, tpl)
        if new_t is None:
            continue
        old_t = gshow(old_ref, tpl)
        live_t = open(live_path).read() if os.path.exists(live_path) else None
        d = diff_settings(old_t, new_t, live_t)
        d.update(tpl=tpl, live=live_path, live_exists=live_t is not None, new_file=old_t is None)
        if d["added"] or d["changed"] or d["removed"] or d["new_secs"] or d["new_file"]:
            res.append(d)
    return res


def show_config_news(news, limit=25):
    if not news:
        ok("No new, changed or removed options in the config templates.")
        return
    info("Your config files are not modified here; after the install, tools/confcheck.py --fix offers to tidy them.")
    for d in news:
        out(); out(f"  {bold(d['live'])} {dim('(template: ' + d['tpl'] + ')')}")
        if d["new_file"]:
            warn("NEW template in this version" + ("" if d["live_exists"] else
                 f" -- optional; copy it to {d['live']} to enable"))
        if d["new_secs"]:
            info(f"{green('+ new sections:')} " + ", ".join(f"[{s}]" for s in d["new_secs"]))
        shown = 0
        for (sec, key), v, in_live in d["added"]:
            if d["new_file"]:
                break
            if shown == limit:
                info(dim(f"... {len(d['added']) - limit} more added options (see log)")); break
            shown += 1
            tag = dim("(already in your file)") if in_live else yellow("← missing from your file")
            info(f"{green('+ NEW')} [{sec}] {bold(key)} = {v['value']}  {tag}"
                 + ("" if v["active"] else dim("  (commented example)")))
            for line in v["doc"]:
                info(dim(f"      # {line}"))
        for (sec, key), a, b in d["changed"][:limit]:
            info(f"{yellow('~ DEFAULT CHANGED')} [{sec}] {bold(key)}: {a}  →  {b}")
        for (sec, key), active in d["removed"][:limit]:
            info(f"{red('- REMOVED')} [{sec}] {bold(key)}" + (yellow("  (still set in your file -- may be deprecated or moved; check the changelog)") if active else ""))
    LOG.w("(full config news above; long lists are capped on screen only)")
    for d in news:
        for (sec, key), v, in_live in d["added"]:
            LOG.w(f"CONFIG NEWS {d['live']}: +[{sec}] {key} = {v['value']} in_live={in_live}")


# ---------------------------------------------------------------- daemons (./sekurircd wrapper)
def daemon_status():
    p = run(["./sekurircd", "status"], check=False)
    return {m[1]: m[2] == "running" for ln in p.stdout.splitlines()
            if (m := re.match(r"(sekurircd|services|chanserv|netstats):\s+(?!not run here)(\w+)", ln))}


def services_box():
    """This machine runs the services daemon alone, linked to a hub elsewhere (what ./sekurircd calls services_only)."""
    return not os.path.exists("config/sekurircd.toml") and os.path.exists("services/services.toml")


_systemd = None


def systemd_runs_them():
    """Did systemd start the daemons? Asked once, before anything is stopped: after a start that failed the unit is
    "activating" or "failed", and the rollback has to go through systemd all the same."""
    global _systemd
    if _systemd is None:
        _systemd = bool(shutil.which("systemctl")) and run(["systemctl", "--user", "is-active", "services" if services_box() else "sekurircd"],
                                                           check=False).stdout.strip() in ("active", "activating", "reloading")
    return _systemd


def restart_daemons(services_only=False):
    """services_only: only bin/services restarts and nobody is disconnected -- the ircd code didn't change, or there is
    no ircd on this machine."""
    services_only = services_only or services_box()
    out()
    if services_box():
        ok(bold("This machine runs services only: NickServ, ChanServ and the others restart -- nobody is disconnected"))
    elif services_only:
        ok(bold("The ircd is unchanged: only services (NickServ, ChanServ, MemoServ, GroupServ, HostServ, BotServ) restart -- nobody is disconnected"))
        info("NickServ/ChanServ leave and re-link within seconds; SASL/IDENTIFY wait for them meanwhile.")
    else:
        warn(bold("Restarting disconnects every connected user"))
        info("Users are dropped and must reconnect; services (NickServ, ChanServ, MemoServ, GroupServ, HostServ, BotServ) re-link after the ircd is back.")
        info("Usually a few seconds -- pick a quiet moment.")
    if ARGS.restart: go = True
    elif ARGS.no_restart: go = False
    else: go = ask("Restart services with the new version now?" if services_only else
                   "Stop the running services and start the new version now?", services_only)
    if not go:
        warn("Not restarting. The daemons keep running the " + bold("OLD") + " version until you do:")
        info(bold("./sekurircd restart-services" if services_only else "./sekurircd stop && ./sekurircd start"))
        return False
    if systemd_runs_them():
        # systemd owns the daemons: a wrapper stop would just get them respawned (Restart=on-failure)
        ud = unit_dir()
        if os.path.exists(f"{ud}/services.service") and os.path.exists(f"{ud}/chanserv.service"):
            run(["systemctl", "--user", "stop", "chanserv"], check=False)  # retired: services.service hosts ChanServ now
            os.remove(f"{ud}/chanserv.service")
            run(["systemctl", "--user", "daemon-reload"], check=False)
            ok("stopped and removed the old chanserv.service")
        units = [u for u in (("services", "netstats") if services_only else ("sekurircd", "services", "chanserv", "netstats"))
                 if os.path.exists(f"{ud}/{u}.service")
                 and (u != "netstats" or run(["systemctl", "--user", "is-active", "--quiet", u], check=False).returncode == 0)]
        run(["systemctl", "--user", "reset-failed", *units], check=False)  # else it refuses a unit that failed too often
        run(["systemctl", "--user", "restart", *units], check=False)
        time.sleep(2)
        st = daemon_status()
        for name, up in st.items(): (ok if up else fail)(f"{name}: {'running' if up else 'NOT running'} (systemd)")
        return True if st.get("services" if services_only else "sekurircd") else None
    if services_only:
        r = run(["./sekurircd", "restart-services"], check=False)
        if daemon_status().get("netstats"):  # the panel (stats/netstats.py) may have changed too; restarting it drops nobody
            run(["./sekurircd", "restart-stats"], check=False)
        time.sleep(2)
        st = daemon_status()
        for name, up in st.items(): (ok if up else fail)(f"{name}: {'running' if up else 'NOT running'}")
        if st.get("services"): return True
        for l in (r.stdout + r.stderr).strip().splitlines(): info(dim("  " + l))
        if os.path.exists("logs/services.log"):
            info(dim("tail of logs/services.log:"))
            for l in open("logs/services.log", errors="replace").read().splitlines()[-8:]: info(dim("  " + l))
        return None
    print(dim("  --- ./sekurircd stop")); run(["./sekurircd", "stop"], check=False)
    for _ in range(20):
        if not any(daemon_status().values()): break
        time.sleep(0.5)
    else:
        die("A daemon didn't stop (pidfile/process mismatch?). Not killing anything automatically -- "
            "use /restart-services, then run ./sekurircd start.")
    ok("stopped")
    r = run(["./sekurircd", "start"], check=False)
    time.sleep(2)
    st = daemon_status()
    for name, up in st.items():
        (ok if up else fail)(f"{name}: {'running' if up else 'NOT running'}")
    if not st.get("sekurircd"):
        # A config error (e.g. a bad .toml) is printed by the binary and it exits
        # before logging even starts, so it never reaches logs/sekurircd.log --
        # only "./sekurircd start"'s own output has it.
        startup_out = (r.stdout + r.stderr).strip()
        if startup_out:
            info(dim("output from './sekurircd start':"))
            for l in startup_out.splitlines():
                info(dim("  " + l))
        info(dim("tail of logs/sekurircd.log:"))
        if os.path.exists("logs/sekurircd.log"):
            for l in open("logs/sekurircd.log", errors="replace").read().splitlines()[-8:]:
                info(dim("  " + l))
        return None
    return True


# ---------------------------------------------------------------- backups
def backup_dir():
    d = os.path.abspath(os.path.expanduser(ARGS.backup_dir or prompt("Where should backups be saved?", "~/sekurircd-backups")))
    if not ARGS.dry_run:
        os.makedirs(d, exist_ok=True)
        if not os.access(d, os.W_OK): die(f"{d} is not writable")
    return d


def config_backup(dest):
    p = run(["tools/backup-config.sh", dest], check=False)
    m = re.search(r"^ *(/.*/sekurircd-backup-\S+\.tar\.gz)$", p.stdout, re.M)  # the directory may have spaces in it
    if p.returncode == 3:
        ok("No live config yet, so no config backup"); return None
    if p.returncode or not m: die("Config backup failed -- aborting before touching anything.")
    ok(f"Config backup: {bold(m[1])}")
    return m[1]


def full_backup(dest, cur):
    files = []
    for dp, dn, fn in os.walk(ROOT):
        dn[:] = [d for d in dn if d not in BACKUP_EXCLUDE and not d.endswith(".dSYM") and os.path.join(dp, d) != dest]
        files += [os.path.join(dp, f) for f in fn
                  if not f.endswith((".pid", ".o", ".d", ".prev")) and f not in ("sekurircd-debug", "unit")]
    path = os.path.join(dest, f"sekurircd-full-{cur['version']}-{cur['short']}-{time.strftime('%Y%m%d-%H%M%S')}.tar.gz")
    old = os.umask(0o077)
    try:
        with tarfile.open(path, "w:gz") as tf:
            for i, f in enumerate(files, 1):
                rel = os.path.relpath(f, ROOT)
                try: tf.add(f, arcname=f"sekurircd-{cur['version']}/{rel}", recursive=False)
                except FileNotFoundError: continue  # the running daemons replace their data files (a .tmp that was renamed)
                LOG.w(f"full backup + {rel}"); bar(i, len(files), rel)
    finally:
        os.umask(old)
    endbar()
    ok(f"Full backup ({len(files)} files, {os.path.getsize(path) // 1024} KB, source+binaries+config): {bold(path)}")
    info(dim("Excludes .git, build dirs and logs; the commit is recorded in the log."))
    return path


# ---------------------------------------------------------------- source switch / build / install
def dirty_files(modes=True):
    """Tracked files that differ from HEAD; modes=False compares content only (a zip that lost the exec bits is still the same files)."""
    p = run(["git", *([] if modes else ["-c", "core.fileMode=false"]), "status", "--porcelain", "--untracked-files=no"])
    return [l[3:] for l in p.stdout.splitlines()]  # not git(): its strip() would eat the first line's leading space


def switch(steps, target_sha, park=True):
    """Run git steps. Tracked files the admin edited locally (ircd.motd before 1.3.3 untracked it) that
    the target also changes would make git refuse; keep their edits, park the
    upstream copy next to them as <file>.upstream-<ver>."""
    cur = git("rev-parse", "HEAD")
    changed = set(git("diff", "--name-only", cur, target_sha).splitlines())
    dirty = dirty_files()
    # Every edited file, not just the ones the target changes: an intermediate step can still trip on the rest
    # ("checkout main" lands on a stale local main first, whose ircd.motd differs, before the fast-forward).
    keep = {f: open(f, "rb").read() for f in dirty if os.path.isfile(f)}
    for f in keep:
        git("checkout", "HEAD", "--", f)  # HEAD, not the index: a staged edit would otherwise survive and still block
    try:
        for s in steps:
            git(*s)
    finally:
        ver = version_of(gshow(target_sha, "src/version.h")) or target_sha[:7]
        parked = []
        for f, data in keep.items():
            up = gshow(target_sha, f) if park and f in changed else None
            if up is not None and up.encode() != data:  # identical to the target: not really a local edit
                open(f"{f}.upstream-{ver}", "w").write(up)
                parked.append(f)
            try:
                os.makedirs(os.path.dirname(f) or ".", exist_ok=True)  # the target may have deleted its directory
                open(f, "wb").write(data)
            except OSError as e:  # a directory where the file was, or the reverse: never lose the edit, nor the ones after it
                mine = f.replace("/", "-") + ".mine"
                open(mine, "wb").write(data)
                warn(f"{f}: your edited copy can't go back there ({e.strerror}); it is in {bold(mine)}")
    return sorted(parked) if park else sorted(f for f in keep if f in changed)


def build(expect_version, expect_full=None):
    for d in ("bin.new", "build.new"): shutil.rmtree(d, ignore_errors=True)
    total = len(glob.glob("src/**/*.c", recursive=True)) + len(glob.glob("services/*.c"))
    cmd = ["make", f"-j{os.cpu_count() or 2}", "BIN_DIR=bin.new", "OBJ_DIR=build.new"]
    LOG.w("$ " + " ".join(cmd))
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
    assert p.stdout
    n, tail = 0, collections.deque(maxlen=25)
    for line in p.stdout:
        LOG.w(line.rstrip()); tail.append(line.rstrip())
        if re.search(r"\s-c\s", line):
            n += 1; bar(min(n, total), total, "compiling")
    rc = p.wait(); endbar()
    if rc:
        for l in tail: info(dim(l))
        raise RuntimeError(f"make failed (exit {rc})")
    built = [n for n in BINARIES if os.path.exists(f"bin.new/{n}")]  # an older release (a rollback rebuild) has no bin/services
    if "sekurircd" not in built or not ({"services", "chanserv"} & set(built)):
        raise RuntimeError(f"the build did not produce the expected binaries (got: {', '.join(built) or 'none'})")
    for name in built:
        v = subprocess.run([f"bin.new/{name}", "--version"], capture_output=True, text=True).stdout.strip()
        LOG.w(f"bin.new/{name} --version -> {v}")
        # services carry their own version number; only the ircd must match the release
        # "sekurircd 1.2.3", or "sekurircd 1.2.3-git.20261018, commits after release 1.2.3" off a release tag (see the
        # Makefile); without expect_full any dated build of this release is fine
        reported = v.split()[1].rstrip(",") if len(v.split()) > 1 else ""
        good = reported == expect_full if expect_full else re.fullmatch(re.escape(expect_version) + r"(-git\.\d{8})?", reported)
        if not v.startswith(name) or (name == "sekurircd" and not good):
            raise RuntimeError(f"bin.new/{name} reports '{v}', expected {name} {(expect_full or expect_version) if name == 'sekurircd' else '...'}")
    ok(f"Build OK: sekurircd {expect_full or expect_version}, services run")


def install_binaries():
    had_prev = []
    for name in BINARIES:
        cur = f"bin/{name}"
        if not os.path.exists(f"bin.new/{name}"):  # not part of this version
            if os.path.exists(cur): os.replace(cur, cur + ".prev"); had_prev.append(name)
            continue
        if os.path.exists(cur):
            os.replace(cur, cur + ".prev"); had_prev.append(name)
        os.makedirs("bin", exist_ok=True)
        os.replace(f"bin.new/{name}", cur)
        sha = hashlib.sha256(open(cur, "rb").read()).hexdigest()
        ok(f"installed {cur}" + (f" {dim('(old kept as ' + name + '.prev)')}" if name in had_prev else ""))
        LOG.w(f"sha256 {cur} {sha}")
    shutil.rmtree("bin.new", ignore_errors=True); shutil.rmtree("build.new", ignore_errors=True)
    return had_prev


# ---------------------------------------------------------------- systemd user units
# systemd/*.service are templates for `make install`'s layout (/usr/local/bin,
# /etc/sekurircd, /var/lib/sekurircd). A git-clone install lives in ROOT and is
# driven by ./sekurircd (config/sekurircd.toml, services/services.toml, pidfiles
# sekurircd.pid + services/services.pid), so render the templates for that layout.
# services.service replaced chanserv.service (bin/services hosts NickServ, ChanServ, MemoServ, GroupServ, HostServ, BotServ); the old unit is retired below.
UNITS = {"sekurircd": "config/sekurircd.toml", "services": "services/services.toml", "netstats": "stats/stats.toml"}  # unit -> config it needs


def unit_dir():
    return os.path.join(os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config"), "systemd", "user")


def render_unit(name):
    t = open(f"systemd/{name}.service").read()
    for a, b in (("/etc/sekurircd/stats.toml", f"{ROOT}/stats/stats.toml"),  # the stats panel lives in stats/ here
                 ("/usr/local/lib/sekurircd/stats", f"{ROOT}/stats"), ("/var/lib/sekurircd/stats", f"{ROOT}/stats"),
                 ("/etc/sekurircd/sekurircd.toml", f"{ROOT}/config/sekurircd.toml"),
                 ("/etc/sekurircd/services.toml", f"{ROOT}/services/services.toml"),
                 ("/var/lib/sekurircd/chanserv/chanserv.pid", f"{ROOT}/services/chanserv.pid"),
                 ("/var/lib/sekurircd/services/services.pid", f"{ROOT}/services/services.pid"),
                 ("/var/lib/sekurircd/services", ROOT),
                 ("/usr/local/bin", f"{ROOT}/bin"),
                 ("/var/lib/sekurircd/ircd", ROOT), ("/var/lib/sekurircd/chanserv", ROOT),
                 ("/etc/sekurircd", f"{ROOT}/config")):
        t = t.replace(a, b)
    body = t[t.index("[Unit]"):]  # drop the template's make-install comment header
    return f"# Generated by tools/upgrade.py for the install at {ROOT}; rewritten on upgrade.\n{body}"


def parse_linger(text):
    """`loginctl show-user -p Linger --value` -> True / False, or None when it isn't a yes or no."""
    return {"yes": True, "no": False}.get(text.strip())


def linger_status():
    if not shutil.which("loginctl"): return None
    p = run(["loginctl", "show-user", getpass.getuser(), "-p", "Linger", "--value"], check=False, log_out=False)
    return parse_linger(p.stdout) if p.returncode == 0 else None


def ensure_linger():
    """User units only run while their user has a login session unless linger is on: with it off, the ircd and services
    stop 10 seconds after the last SSH session closes (every user is disconnected) and start again at the next login."""
    user = getpass.getuser()
    st = linger_status()
    if st is None: return
    if st:
        ok("linger is on: the daemons keep running after you log out"); return
    run(["loginctl", "enable-linger", user], check=False)  # allowed for your own user on many systems, else it needs root
    if linger_status():
        ok(f"turned linger on for {user}: the daemons keep running after you log out"); return
    fail(bold(red("Linger is OFF for " + user + ".")) + " These services stop whenever your last login session ends")
    info("(an SSH client that reconnects drops every user each time) and only start again at the next login. Fix it once:")
    info(bold("sudo loginctl enable-linger " + user))


def units_enabled():
    return run(["systemctl", "--user", "is-enabled", "--quiet", "services" if services_box() else "sekurircd"], check=False).returncode == 0


def systemd_step():
    step("systemd units")
    mode = ARGS.systemd
    if not (sys.platform.startswith("linux") and shutil.which("systemctl")):
        info(dim("No systemd here -- skipping.")); return
    ud = unit_dir()
    units = [n for n, cfg in UNITS.items() if os.path.exists(f"systemd/{n}.service") and os.path.exists(cfg)]
    for n in units:
        dst = f"{ud}/{n}.service"
        state = "not installed" if not os.path.exists(dst) else "up to date" if open(dst).read() == render_unit(n) else "differs from this install"
        info(f"{n}.service: {state}")
    if not mode:
        info("[1] Skip (default)   [2] Update unit files only   [3] Update and enable at boot/login")
        mode = {"1": "skip", "2": "update", "3": "enable"}.get(prompt("Choice", "1"), "skip")
    if mode == "skip" or not units:
        info(dim("Leaving systemd untouched."))
        if units and units_enabled(): ensure_linger()  # already running as user units: they still need linger
        return
    os.makedirs(ud, exist_ok=True)
    for n in units:
        open(f"{ud}/{n}.service", "w").write(render_unit(n))
        ok(f"wrote {ud}/{n}.service")
    if os.path.exists(f"{ud}/chanserv.service") and "services" in units:
        # Two units would mean two ChanServs. Disabled now; stopped and removed at the restart, when services.service
        # takes over (until then it keeps running the old ChanServ).
        run(["systemctl", "--user", "disable", "chanserv"], check=False)
        ok("chanserv.service disabled -- services.service (NickServ, ChanServ, MemoServ, GroupServ, HostServ, BotServ) replaces it at the restart")
    run(["systemctl", "--user", "daemon-reload"], check=False)
    if mode == "enable":
        p = run(["systemctl", "--user", "enable", *units], check=False)
        (ok if p.returncode == 0 else fail)(f"enabled {' '.join(units)}" if p.returncode == 0 else p.stderr.strip())
        info(dim("Not started: the daemons may be running via ./sekurircd. Switch with"))
        info(bold("./sekurircd stop && systemctl --user start " + " ".join(units)))
    if mode == "enable" or units_enabled():
        ensure_linger()


# ---------------------------------------------------------------- flow
def wrap(text, indent="      "):
    return textwrap.fill(text, width=min(shutil.get_terminal_size().columns, 110) - 2,
                         initial_indent=indent, subsequent_indent=indent + "  ")


def current_state():
    cur = describe("HEAD")
    cur["version"] = version_of(open("src/version.h").read()) or cur["version"]
    cur["full"] = git_version(cur["sha"], cur["version"])
    cur["branch"] = git("symbolic-ref", "-q", "--short", "HEAD", check=False) or None
    return cur


def has_head(): return run(["git", "rev-parse", "--verify", "--quiet", "HEAD^{commit}"], check=False).returncode == 0
def has_origin(): return bool(git("remote", "get-url", "origin", check=False))


def clone_problem():
    """Why ROOT is not a git checkout of its own, or None. The .git must be HERE: a tarball unpacked inside some other
    repository (a git-managed home directory) passes `git rev-parse --is-inside-work-tree`, and git would then answer,
    and an upgrade would check out and reset, in the wrong repository."""
    if not os.path.exists(".git"): return "it has no .git (a source tarball, or a plain copy)"
    if not has_head(): return "its git repository has no commits"
    if not has_origin(): return "its git repository has no 'origin' remote"
    return None


def require_clone():
    """Every mode works on a git checkout. Without one --check and --rollback say so (exit 11); an upgrade offers to
    convert the install, and only when asked to (--yes alone does not)."""
    if not shutil.which("git"): die("git is required: the upgrader works on a git checkout. Install git, then run this again.")
    if not os.path.exists("src/version.h"): die("This isn't a SekurIRCd source tree (src/version.h is missing).")
    why = clone_problem()
    if not why: return
    out(); warn(bold("Not a git checkout: ") + why + ".")
    if ARGS.check or ARGS.rollback:
        die(f"Nothing to compare against. Run {bold('tools/upgrade.py')} without options to convert this install.", NOT_A_CLONE)
    info("Upgrading works on a git checkout. This install can become one, fetched from " + bold(ARGS.origin) + ":")
    info(dim("  · only .git is written; none of your files, config or binaries is touched"))
    info(dim("  · the commit your files match best (the release named by version.h, or main) becomes the starting point"))
    info(dim("  · undo any time with: rm -rf .git"))
    if ARGS.dry_run:
        out(); warn(bold("DRY RUN -- nothing was changed.")); LOG.w("RESULT: DRY RUN"); sys.exit(0)
    if ARGS.yes and not ARGS.convert:
        die("Not converting on --yes alone (creating .git is not something to do unattended). Add --convert, or run without --yes.", NOT_A_CLONE)
    if not ARGS.convert and not ask("Convert it now?", True):
        die("Cancelled -- nothing was changed.", 0)
    convert_to_clone()


def convert_to_clone():
    """Make this install a checkout of upstream without touching a working file: only .git is written. HEAD goes to
    whichever of the release tag named by version.h and the default branch the files match best (a tarball of main still
    reports the last release's version); upgrade's switch() then keeps whatever differs, as it does for any checkout."""
    made = not os.path.exists(".git")
    unborn = made or not has_head()
    try:
        if made: git("init", "-q")
        if not has_origin(): git("remote", "add", "origin", ARGS.origin)
        info(f"fetching {git('remote', 'get-url', 'origin')} ...")
        git("fetch", "--tags", "origin")
    except RunError as e:
        if made: shutil.rmtree(".git", ignore_errors=True)
        die("Could not fetch upstream -- nothing was changed. " + (e.p.stderr.strip().splitlines() or [""])[0])
    git("remote", "set-head", "origin", "-a", check=False)
    branch = (git("symbolic-ref", "--short", "refs/remotes/origin/HEAD", check=False) or "origin/main").split("/", 1)[1]
    if not unborn:
        ok("added the origin remote"); return

    def undo():
        if made: shutil.rmtree(".git", ignore_errors=True)
        else: git("update-ref", "-d", git("symbolic-ref", "HEAD"), check=False)

    git("symbolic-ref", "HEAD", f"refs/heads/{branch}")  # before any reset, so no stray master is created
    ver = version_of(open("src/version.h").read())
    best = None
    for ref in (f"v{ver}" if ver else None, f"origin/{branch}"):  # the release first: it wins a tie
        if ref and describe(ref):
            git("reset", "-q", "--mixed", ref)  # index only; the working files are never written
            n = len(dirty_files(modes=False))
            if best is None or n < best[0]: best = (n, ref)
    if not best:
        undo(); die(f"upstream has neither v{ver} nor origin/{branch} -- nothing was changed.")
    git("reset", "-q", "--mixed", best[1])
    git("branch", "--set-upstream-to", f"origin/{branch}", check=False)
    d, dirty = describe(best[1]), dirty_files(modes=False)
    many = len(dirty) > 10
    out(); info(f"These files match {bold(d['ref'])} ({d['short']}, v{d['full']}, {d['date']}).")
    if dirty:
        warn(f"{len(dirty)} tracked file(s) differ from it:")
        for l in dirty[:8]: info(dim("  " + l))
        if len(dirty) > 8: info(dim(f"  ... and {len(dirty) - 8} more"))
        info("They stay exactly as they are; an upgrade keeps them and saves upstream's new copy beside each as <file>.upstream-<version>.")
    if many:
        warn("That is not a close match to any release (a snapshot between releases?). Keeping all of those would mix old and")
        info("new code. A fresh " + bold("git clone " + ARGS.origin) + " is the clean way.")
    if not ask("Use this as the starting point?", not many):
        undo(); die("Cancelled -- nothing was changed.", NOT_A_CLONE if ARGS.yes else 0)  # --yes refusing is not a success
    ok(f"now a git checkout on {branch}, at {d['short']}")


def preflight():
    step("Preflight")
    for tool in ("git", "make", os.environ.get("CC", "cc")):
        if not shutil.which(tool): die(f"required tool not found: {tool}")
    p = run(["git", "fetch", "--tags", "origin"], check=False)
    (ok if p.returncode == 0 else warn)("fetched latest refs from origin" if p.returncode == 0
                                        else "could not reach origin -- using what's already fetched")
    if os.geteuid() == 0:
        warn("Running as root is not recommended: the daemons never need it (ports are >1024). Use an unprivileged user.")
    cur = current_state()
    st = daemon_status()
    dirty = dirty_files()
    out()
    info(f"Installed  {bold('v' + cur['full'])}  {dim(cur['short'] + ' · ' + cur['date'])}  "
         f"on {cur['branch'] or 'detached HEAD'}")
    info("Running    " + ", ".join(f"{k}: {green('up') if v else dim('down')}" for k, v in st.items()))
    cur["binv"], cur["rebuild"], cur["restart"], why = build_state(cur)
    if cur["rebuild"] or (cur["restart"] and any(st.values())):
        warn(yellow("Not what you run yet: ") + why + (" -- rebuild and restart" if cur["rebuild"] else " -- restart"))
    if dirty:
        warn(f"{len(dirty)} locally modified tracked file(s) -- they will be preserved:")
        for l in dirty[:8]: info(dim("  " + l))
    if not cur["branch"] and int(git("rev-list", "--count", "HEAD", "--not", "--remotes")):
        warn("HEAD is detached with commits that exist nowhere else -- they'd be left behind.")
    return cur, st


def choose_target(cur):
    step("Choose what to upgrade to")
    rel = latest_release()
    branch = (git("symbolic-ref", "--short", "refs/remotes/origin/HEAD", check=False) or "origin/main").split("/", 1)[1]
    opts = []
    if rel:
        d = describe(rel[0])
        if d:
            d.update(kind="release", title=rel[1], src=rel[2]); opts.append(d)
    m = describe(f"origin/{branch}")
    if m:
        m.update(kind="main", branch=branch); opts.append(m)

    stale = cur.get("rebuild") or cur.get("restart")

    def rel_of(d):  # "here" | "ahead" | "behind" | "rewritten" | "diverged"
        if d["sha"] == cur["sha"]: return "here"
        if is_ancestor(cur["sha"], d["sha"]): return "ahead"
        if is_ancestor(d["sha"], cur["sha"]): return "behind"
        if not d.get("rewritten_base"): d["rewritten_base"] = rewritten_base(cur["sha"], d["sha"])
        if not d["rewritten_base"]: return "diverged"
        return "rewritten" if git("rev-list", "--count", d["rewritten_base"] + ".." + d["sha"]) != "0" else "same-code"

    def note(d):
        r = rel_of(d)
        if r == "here": return green("← you are here") + (yellow(" (not built/running yet)") if stale else "")
        if r == "ahead": return yellow(f"{git('rev-list', '--count', cur['sha'] + '..' + d['sha'])} commit(s) ahead of you")
        if r == "behind": return dim("already contained in your checkout (older)")
        if r in ("rewritten", "same-code"):
            b = d["rewritten_base"]
            n = int(git("rev-list", "--count", b + ".." + d["sha"]))
            return yellow(f"same code as {b[:7]} (upstream history was rewritten)" + (f", {n} commit(s) ahead" if n else ""))
        return red("diverged from your checkout")

    want = ARGS.channel
    if want:
        pick = next((o for o in opts if o["kind"] == want), None) or (describe(want) if want not in ("release", "main") else None)
        if not pick: die(f"can't resolve --channel {want}")
        pick.setdefault("kind", "ref")
        rel_of(pick)  # sets rewritten_base when upstream rewrote its history
        return pick
    out()
    if opts and all(o["sha"] == cur["sha"] for o in opts) and not stale:
        ok("You're already on the latest release and latest commit -- nothing to upgrade to.")
        opts = []
    # the default: an option with new commits (ahead of you, or past your code under rewritten history), then the same
    # code under upstream's hashes, else rebuilding what you're on;
    # never one that is older than your checkout
    rels = [rel_of(o) for o in opts]
    default = next((str(i) for want in ("ahead", "rewritten", "same-code") for i, r in enumerate(rels, 1) if r == want), None)
    if not default and stale: default = next((str(i) for i, r in enumerate(rels, 1) if r == "here"), None)
    for i, o in enumerate(opts, 1):
        if o["kind"] == "release":
            info(f"{bold(f'[{i}]')} Latest {bold('release')}  {bold(o['ref'])} {o['title'] and '— ' + o['title'].split('—')[-1].strip()}"
                 f" {dim('(' + o['date'] + ', via ' + o['src'] + ')')}  {note(o)}")
        else:
            info(f"{bold(f'[{i}]')} Latest {bold('commits')}   origin/{o['branch']} @ {o['short']}"
                 f" {dim('(version ' + str(o['full']) + ', ' + o['date'] + ')')}  {note(o)}")
            info(dim(f"      newest commit: {o['subject']}"))
        if rels[i - 1] == "here" and stale: info(dim("      choose it to rebuild and restart this checkout"))
    info(f"{bold(f'[{len(opts) + 1}]')} A specific tag or commit")
    info(f"{bold('[q]')} Quit")
    while True:
        r = prompt("Choice", default or "q")
        if r.lower() == "q": sys.exit(0)
        if r.isdigit() and 1 <= int(r) <= len(opts): return opts[int(r) - 1]
        if r.isdigit() and int(r) == len(opts) + 1:
            d = describe(prompt("Tag or commit", ""))
            if d: d["kind"] = "ref"; return d
        warn("not a valid choice")


def review(cur, tgt):
    step("Review the change")
    out()
    tv, cv = vt(tgt["version"]), vt(cur["version"])
    arrow = "→" if tv >= cv else red("→ (DOWNGRADE)")
    info(f"{bold('v' + cur['full'])} {dim(cur['short'])}   {arrow}   {bold('v' + str(tgt['full']))} {dim(tgt['short'] + ' · ' + tgt['date'])}")
    if tv < cv: warn("Target is OLDER than what you run. Stored data (accounts, ChanServ) may not be readable by older code.")
    elif tgt["sha"] != cur["sha"] and is_ancestor(tgt["sha"], cur["sha"]):
        warn("Target is already contained in your checkout (you're ahead of it).")
    if tgt["sha"] == cur["sha"]:
        if not (cur.get("rebuild") or cur.get("restart")):
            ok("Already on this exact commit -- nothing to do."); sys.exit(0)
        ok("Source already at this commit: rebuilding it and restarting, so what runs matches it.")
        return
    base = tgt.get("rewritten_base") or cur["sha"]  # rewritten upstream history: diff against the same code upstream
    if tgt.get("rewritten_base"):
        warn(f"Upstream rewrote its history: your {cur['short']} is the same code as its {base[:7]}; "
             f"your branch will be reset onto upstream's (nothing of yours is lost).")
    stat = git("diff", "--shortstat", base, tgt["sha"])
    info(dim(stat))
    LOG.w(git("diff", "--stat", base, tgt["sha"]))

    out(); out(bold("  Changelog"))
    entries = []
    try: entries = json.loads(gshow(tgt["sha"], "web/changelog.json") or "[]")
    except ValueError: pass
    new = [e for e in entries if cv < vt(e["tag"]) <= tv]
    for e in new:
        info(bold(green(f"{e['tag']}  ({e['date']})")))
        for ch in e["changes"]: out(wrap("• " + ch))
    if not new: info(dim("(no changelog entries newer than your version)"))
    commits = git("log", "--oneline", "--no-decorate", f"{base}..{tgt['sha']}").splitlines()
    if commits and (tgt["kind"] != "release" or not new):
        out(); out(bold(f"  {len(commits)} commit(s) between you and target"))
        for l in commits[:15]: info(dim(l))
        if len(commits) > 15: info(dim(f"... and {len(commits) - 15} more"))

    out(); out(bold("  Config templates: what's new"))
    show_config_news(config_news(base, tgt["sha"]))
    if tgt["kind"] == "main" and cur["branch"] == tgt["branch"] and not is_ancestor("HEAD", tgt["ref"]) and not tgt.get("rewritten_base"):
        die(f"Your local {cur['branch']} has commits that aren't on origin -- refusing to fast-forward over them.")


def upgrade(cur, st, tgt):
    step("Backups & plan")
    out()
    dest = backup_dir()
    plan = [f"Back up config to {dest}",
            "Back up the whole running install (optional)",
            f"Switch source to {tgt['ref']} ({tgt['short']})",
            "Build in a side directory (running binaries untouched until it succeeds)",
            "Install new binaries (old kept as bin/*.prev for instant rollback)",
            "Optionally refresh/enable the systemd user units (default: leave alone)",
            "Optionally restart the services"]
    for i, p in enumerate(plan, 1): info(f"{i}. {p}")
    if ARGS.dry_run:
        out(); warn(bold("DRY RUN -- nothing was changed.")); LOG.w("RESULT: DRY RUN"); return
    do_full = ask("Also make a COMPLETE backup of the running version (source, binaries, config)?", True)
    if not ask(f"Proceed with upgrade v{cur['full']} → v{tgt['full']}?", True):
        die("Cancelled -- nothing was changed.", 0)
    t0 = time.monotonic()
    backups = []

    step("Backing up")
    b = config_backup(dest)
    if b: backups.append(b)
    if do_full: backups.append(full_backup(dest, cur))

    step("Updating source")
    # rewritten upstream history: the local branch is the same code under old hashes, so it is reset, not merged
    # only "main" has a branch to follow; a release or a tag/commit is checked out detached
    if tgt["kind"] == "main":
        ff = ["reset", "--hard", f"origin/{tgt['branch']}"] if tgt.get("rewritten_base") else ["merge", "--ff-only", f"origin/{tgt['branch']}"]
        steps = [["checkout", tgt["branch"]], ff]
    else:
        steps = [["checkout", "--detach", tgt["sha"]]]
    if tgt["kind"] == "main" and run(["git", "rev-parse", "--verify", "--quiet", tgt["branch"]], check=False).returncode:
        steps[0] = ["checkout", "-b", tgt["branch"], "--track", f"origin/{tgt['branch']}"]
    if tgt["sha"] == cur["sha"]: steps = []  # rebuild in place
    kept = switch(steps, tgt["sha"])
    ok(f"source is now at {tgt['short']}")
    for f in kept: warn(f"kept your local edits to {f}; upstream's new copy saved as {f}.upstream-{tgt['version']}")

    step("Building")
    try:
        build(tgt["version"], tgt["full"])
    except RuntimeError as e:
        fail(str(e)); warn("Reverting the source tree; your running install was not touched.")
        revert(cur)
        for f in kept:
            up = f"{f}.upstream-{tgt['version']}"
            if os.path.exists(up): os.remove(up) # absent if the target deleted that file
        LOG.w("RESULT: FAILED (build), reverted"); print(dim(f"  Log: {LOG.path}")); sys.exit(1)

    step("Installing")
    had_prev = install_binaries()
    # nothing in the ircd's source changed and the running ircd is current: restart services alone, keep everyone connected
    svc_only = (bool(st.get("sekurircd")) and tgt["sha"] != cur["sha"] and not cur.get("rebuild") and not cur.get("restart")
                and ircd_unchanged(tgt.get("rewritten_base") or cur["sha"], tgt["sha"]))
    state = {"time": time.strftime("%Y-%m-%d %H:%M:%S"), "from": {k: cur[k] for k in ("sha", "version", "full", "branch")},
             "to": {k: tgt[k] for k in ("sha", "version", "full")}, "prev_binaries": had_prev, "parked": [f"{f}.upstream-{tgt['version']}" for f in kept], "backups": backups, "log": LOG.path,
             "services_only": svc_only}
    json.dump(state, open(STATE_FILE, "w"), indent=2)

    systemd_step()

    step("Restart")
    # The new binaries validate the live config exactly as they will at start; a config they reject
    # must never reach a restart (that would take the network down). Also lists new/moved options.
    chk = run([sys.executable, "tools/confcheck.py", "-q", "--no-banner"], check=False, log_out=False)
    for l in chk.stdout.rstrip().splitlines(): out(l)
    if chk.returncode != 0:
        fail("The new version rejects your config -- NOT restarting (the old daemons keep running).")
        info(f"Fix it (see {bold('tools/confcheck.py')}), then ./sekurircd restart -- or {bold('tools/upgrade.py --rollback')}")
        LOG.w("RESULT: INSTALLED, config check failed, not restarted"); print(dim(f"  Log: {LOG.path}")); sys.exit(1)
    fix_config()
    result = restart_daemons(svc_only) if any(st.values()) else None
    if not any(st.values()): info("No daemons were running -- start them with ./sekurircd start")
    what = "services" if svc_only or services_box() else "ircd"
    if result is None and any(st.values()) and not ARGS.no_restart and ask(f"The new {what} did not come up. Roll back now?", True):
        rollback(start=True); sys.exit(1)  # back on the old version: the upgrade did not happen

    out(); out(bold(green("━━ Upgrade complete")))
    info(f"v{cur['full']} → {bold('v' + tgt['full'])} in {time.monotonic() - t0:.0f}s")
    for b in backups: info(f"backup: {b}")
    info(f"log:    {LOG.path}")
    info(f"undo:   {bold('tools/upgrade.py --rollback')}")
    info(dim("Re-check your config any time with tools/confcheck.py (lists new, moved and unknown options)."))
    if os.path.exists("services/nickserv.c") and run(["git", "cat-file", "-e", f"{cur['sha']}:services/nickserv.c"], check=False).returncode:
        out(); info(bold("NickServ now runs in the services daemon") + " (bin/services, with ChanServ): accounts, SASL and")
        info("REGISTER need it running. It uses your existing config/accounts.json in place -- nothing was moved.")
        info("Settings that used to be [accounts] in sekurircd.toml go in [nickserv] in services/services.toml.")
    LOG.w("RESULT: SUCCESS")


def fix_config():
    """Offer confcheck --fix: deprecated/moved settings to where they live now, unknown ones commented out, missing
    options added commented out. It never changes what the server does; the daemons validate it before it sticks."""
    p = run([sys.executable, "tools/confcheck.py", "--fix", "--no-banner"], check=False, log_out=False)
    if p.returncode != 2:  # 0 = nothing to tidy (warnings left, if any, need a person), 1 = refused
        return
    out(); out(bold("  Config tidy-up (tools/confcheck.py --fix)"))
    for l in p.stdout.rstrip().splitlines(): out(l)
    if not ask("Apply these config changes? (same behaviour; backups kept as <file>.pre-fix-<date>)", True):
        info(dim("Left as is -- apply later with tools/confcheck.py --fix --write")); return
    w = run([sys.executable, "tools/confcheck.py", "--fix", "--write", "-q", "--no-banner"], check=False, log_out=False)
    lines = w.stdout.rstrip().splitlines()
    for l in [l for l in lines if "wrote " in l or "✘" in l] + lines[-1:]: out(l)
    LOG.w(w.stdout)
    if w.returncode:
        warn("Config not changed (the new version refused the tidied files, so yours were restored).")


def revert(prev):
    steps = [["checkout", "--detach", prev["sha"]]]
    if prev.get("branch"): steps += [["branch", "-f", prev["branch"], prev["sha"]], ["checkout", prev["branch"]]]
    switch(steps, prev["sha"], park=False)
    shutil.rmtree("bin.new", ignore_errors=True); shutil.rmtree("build.new", ignore_errors=True)


def rollback(start=False):
    """start: the daemons ran before the upgrade and are down now, so they are started again whatever is left running."""
    if not os.path.exists(STATE_FILE): die("No previous upgrade recorded (logs/upgrade-state.json missing).")
    s = json.load(open(STATE_FILE))
    step("Roll back")
    out(); info(f"Undo the upgrade from {s['time']}: v{s['to'].get('full', s['to']['version'])} → back to {bold('v' + s['from'].get('full', s['from']['version']))}")
    if not ask("Roll back the source and binaries?", True): die("Cancelled.", 0)
    if ARGS.dry_run: warn("DRY RUN"); return
    prev = {"sha": s["from"]["sha"], "branch": s["from"]["branch"]}
    kept = switch([["checkout", "--detach", prev["sha"]]] + (
        [["branch", "-f", prev["branch"], prev["sha"]], ["checkout", prev["branch"]]] if prev["branch"] else []), prev["sha"], park=False)
    for f in kept: warn(f"kept your local edits to {f}")
    prev = s["prev_binaries"]
    if "sekurircd" in prev and all(os.path.exists(f"bin/{n}.prev") for n in prev):
        for n in prev: os.replace(f"bin/{n}.prev", f"bin/{n}")
        for n in BINARIES:  # a binary the old version didn't have (bin/services): gone with it
            if n not in prev and os.path.exists(f"bin/{n}"): os.remove(f"bin/{n}")
        ok("restored previous binaries (no rebuild needed)")
    else:
        warn("previous binaries not available -- rebuilding"); build(s["from"]["version"], s["from"].get("full")); install_binaries()
    ud = unit_dir()
    if os.path.exists(f"{ud}/services.service") and not os.path.exists("systemd/services.service"):
        # back to a version before bin/services: its ChanServ ran as chanserv.service
        run(["systemctl", "--user", "disable", "--now", "services"], check=False)
        os.remove(f"{ud}/services.service")
        if os.path.exists("systemd/chanserv.service"):
            open(f"{ud}/chanserv.service", "w").write(render_unit("chanserv"))
            run(["systemctl", "--user", "daemon-reload"], check=False)
            run(["systemctl", "--user", "enable", "chanserv"], check=False)
            ok("restored chanserv.service in place of services.service")
        else:
            run(["systemctl", "--user", "daemon-reload"], check=False)
    st, up = daemon_status(), True
    if start or any(st.values()):
        bad = config_refused()
        if bad:
            up = False
            fail(f"The version you went back to rejects your config -- NOT restarting: {bad}")
            stamp = lambda f: re.sub(r"\D", "", f.rsplit(".pre-fix-", 1)[-1])
            olds = [f for f in sorted(glob.glob("*/*.pre-fix-*")) if stamp(f) >= re.sub(r"\D", "", s["time"])]
            if olds: info("The upgrade's config tidy-up kept your files as they were: " + ", ".join(olds))
            info(f"Put the old file back (or restore a config backup), then {bold('./sekurircd restart')}")
        else:
            if start: ARGS.restart, ARGS.no_restart = True, False  # they are down: there is nobody left to disconnect
            up = restart_daemons(bool(s.get("services_only")) and bool(st.get("sekurircd"))) is not None
    else:
        info(f"No daemon was running, so none was started: {bold('./sekurircd start')}")
    for f in s.get("parked", []):
        if os.path.exists(f): os.remove(f)
    os.remove(STATE_FILE)
    (ok if up else warn)(bold("Rolled back" + ("." if up else ", but the daemons need you: see above."))); info(f"log: {LOG.path}")
    LOG.w("RESULT: ROLLED BACK" + ("" if up else ", daemons not restarted"))
    if not up: sys.exit(1)


def config_refused():
    """The error of the first daemon whose installed binary rejects its live config, or None."""
    for binary, path in (("bin/sekurircd", "config/sekurircd.toml"), ("bin/services", "services/services.toml")):
        if os.path.exists(binary) and os.path.exists(path):
            p = run([binary, "--check", "-c", path], check=False)
            if p.returncode and "unrecognized argument" not in p.stdout + p.stderr:  # that one predates --check
                return ((p.stdout + p.stderr).strip().splitlines() or [f"{binary} --check exited {p.returncode}"])[-1]
    return None


def check():
    """Report-only: is there a newer release, or new commits on origin's default branch?
    Exit 0 = up to date, 10 = updates available (handy for cron)."""
    p = run(["git", "fetch", "--tags", "origin"], check=False)
    if p.returncode: warn("could not reach origin -- reporting against what's already fetched")
    cur = current_state()
    out(); info(f"Installed  {bold('v' + cur['full'])}  {dim(cur['short'] + ' · ' + cur['date'])}  "
                f"on {cur['branch'] or 'detached HEAD'}")
    news = 0

    out(); out(bold(cyan("  Releases")))
    rel = latest_release()
    d = describe(rel[0]) if rel else None
    if not d:
        warn("could not determine the latest release")
    elif vt(rel[0]) > vt(cur["version"]):
        news += 1
        warn(f"{bold(yellow('NEW RELEASE'))} {bold(rel[0])} {dim('(' + d['date'] + ', via ' + rel[2] + ')')}"
             f"  — you run v{cur['full']}")
        try: entries = json.loads(gshow(d["sha"], "web/changelog.json") or "[]")
        except ValueError: entries = []
        for e in [e for e in entries if vt(cur["version"]) < vt(e["tag"]) <= vt(rel[0])]:
            info(bold(green(f"{e['tag']}  ({e['date']})")))
            for ch in e["changes"]: out(wrap("• " + ch))
    else:
        ok(f"Up to date with the latest release ({bold(rel[0])})")

    out(); out(bold(cyan("  Commits")))
    branch = (git("symbolic-ref", "--short", "refs/remotes/origin/HEAD", check=False) or "origin/main").split("/", 1)[1]
    m = describe(f"origin/{branch}")
    if not m:
        warn(f"origin/{branch} not found")
    elif m["sha"] == cur["sha"] or is_ancestor(m["sha"], cur["sha"]):
        ok(f"No new commits on origin/{branch}")
    elif is_ancestor(cur["sha"], m["sha"]):
        news += 1
        log = git("log", "--format=%h|%cs|%s", "--no-decorate", f"{cur['sha']}..{m['sha']}").splitlines()
        warn(f"{bold(yellow(str(len(log)) + ' new commit(s)'))} on origin/{branch} "
             f"{dim('(version ' + str(m['full']) + ')')} since your checkout")
        for l in log[:10]:
            h, dt, s = l.split("|", 2)
            info(f"  {cyan(h)} {dim(dt)} {s}")
        if len(log) > 10: info(dim(f"  ... and {len(log) - 10} more"))
    elif (b := rewritten_base(cur["sha"], m["sha"])):
        news += 1
        warn(yellow(f"Upstream rewrote its history: your checkout is the same code as {b[:7]} on origin/{branch}") +
             f" -- {bold('tools/upgrade.py')} moves you onto it")
    else:
        warn(red("Your checkout has diverged from ") + f"origin/{branch}" + " — upgrade would need a manual look")
        news += 1

    binv, rebuild, restart, why = build_state(cur)
    if rebuild or restart:
        news += 1
        warn(yellow("Not what you run yet: ") + why + f" -- run {bold('tools/upgrade.py')} and pick the checkout you're on")

    out()
    if news: out(bold(yellow("  ▲ Updates available")) + f"  — run {bold('tools/upgrade.py')} to upgrade")
    else: out(bold(green("  ✔ Everything is up to date")))
    LOG.w(f"RESULT: CHECK news={news}")
    sys.exit(10 if news else 0)


def selftest():
    assert vt("1.0.10") > vt("1.0.9") and vt("v1.2") == (1, 2, 0) and vt("1.2.3-git.20261018") == (1, 2, 3)
    old = "[a]\n# doc line\nx = 1\n"
    new = old + "\n[b]\n# new opt\n# y = \"z\"\nx = 2\n"
    d = diff_settings(old, new, "[a]\nx = 1\n")
    assert [k for k, _, _ in d["added"]] == [("b", "y"), ("b", "x")] and d["new_secs"] == ["b"]
    assert d["added"][0][1]["doc"] == ["new opt"] and not d["added"][0][1]["active"]
    d = diff_settings(new, old, "")
    assert [k for k, _ in d["removed"]] == [("b", "y"), ("b", "x")]
    assert diff_settings("[a]\nx = 1\n", "[a]\nx = 2\n", "")["changed"] == [(("a", "x"), "1", "2")]
    assert parse_linger("yes\n") is True and parse_linger("no") is False and parse_linger("") is None and parse_linger("x") is None
    print("selftest ok")


def main():
    global ARGS, LOG, _total
    ap = argparse.ArgumentParser(description="SekurIRCd upgrade assistant")
    ap.add_argument("--channel", help="release | main | <tag or commit> (skips the menu)")
    ap.add_argument("-y", "--yes", action="store_true", help="accept defaults (restart stays off unless --restart)")
    ap.add_argument("--dry-run", action="store_true", help="show everything, change nothing")
    ap.add_argument("--backup-dir", help="where backups go (default: ask, ~/sekurircd-backups)")
    ap.add_argument("--restart", action="store_true", help="restart without asking (only services when the ircd code is unchanged)")
    ap.add_argument("--no-restart", action="store_true", help="never restart")
    ap.add_argument("--systemd", choices=("skip", "update", "enable"), help="systemd user units: skip, rewrite them, or rewrite + enable (default: ask; --yes = skip)")
    ap.add_argument("--rollback", action="store_true", help="undo the last upgrade")
    ap.add_argument("--check", action="store_true", help="only report new releases/commits (exit 10 if any)")
    ap.add_argument("--convert", action="store_true", help="a source tarball becomes a git checkout without asking (--yes alone never does that)")
    ap.add_argument("--origin", default=DEFAULT_ORIGIN, help="where --convert fetches upstream from (default: GitHub)")
    ap.add_argument("--selftest", action="store_true")
    ARGS = ap.parse_args()
    if ARGS.selftest: return selftest()
    os.chdir(ROOT)
    if ARGS.rollback: _total = 1
    kind = "rollback" if ARGS.rollback else "check" if ARGS.check else "upgrade"
    LOG = Log(kind)
    LOG.w(f"SekurIRCd {kind} log -- {time.strftime('%Y-%m-%d %H:%M:%S %z')}")
    LOG.w(f"host={socket.gethostname()} user={getpass.getuser()} os={platform.platform()} python={platform.python_version()}")
    LOG.w(f"cwd={ROOT} args={sys.argv[1:]}")
    subprocess.run(["sh", "-c", '. tools/lib.sh; banner'])  # shared banner; clears the screen on a tty
    out(bold(cyan("  Upgrade assistant")) + (yellow("  [DRY RUN]") if ARGS.dry_run else ""))
    out(dim(f"  {ROOT}\n  log: {LOG.path}"))
    try:
        require_clone()
        if ARGS.check:
            check()
        elif ARGS.rollback:
            rollback()
        else:
            cur, st = preflight()
            tgt = choose_target(cur)
            review(cur, tgt)
            upgrade(cur, st, tgt)
    except KeyboardInterrupt:
        out(); fail("Interrupted. Check `git status`; running binaries are untouched unless the install step had started.")
        LOG.w("RESULT: INTERRUPTED"); sys.exit(130)
    except RunError as e:
        fail(f"command failed: {' '.join(e.cmd)}")
        for l in (e.p.stderr or e.p.stdout).strip().splitlines()[-8:]: info(dim(l))
        LOG.w("RESULT: FAILED"); print(dim(f"  Log: {LOG.path}")); sys.exit(1)


if __name__ == "__main__":
    main()
