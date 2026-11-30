"""The host-side shell scripts must run without bash (the BSDs ship none): /bin/sh shebang, and they parse and draw
the banner under dash where it is installed (/bin/sh itself otherwise)."""
import glob, os, shutil, subprocess

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SH = shutil.which("dash") or "/bin/sh"


def test_scripts_are_posix_sh():
    scripts = [f"{REPO}/sekurircd", *glob.glob(f"{REPO}/tools/*.sh")]
    for p in scripts:
        if not p.endswith("lib.sh"):  # sourced, no shebang
            assert open(p).readline() == "#!/bin/sh\n", p
        subprocess.run([SH, "-n", p], check=True)


def test_banner_runs_under_sh():
    r = subprocess.run([SH, "-c", 'set -eu; ROOT=$1; . "$ROOT/tools/lib.sh"; banner', "sh", REPO],
                       capture_output=True, text=True, check=True)
    assert "SekurIRCd v" in r.stdout and r"|_| \_\ \____|" in r.stdout and not r.stderr, r.stdout + r.stderr
