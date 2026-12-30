#!/usr/bin/env python3
"""Runs tests/itest/test_*.py: every top-level function named test_* is one test.
usage: tests/itest/run.py [-j N] [substring-filter ...]   (exit status 1 if any test fails)
-j N runs N tests at a time, each in its own process with its own port range (default: ITEST_JOBS, else up to 4 by CPUs;
-j 1 runs them one after another in this process). Most of a test is waiting on sockets and timers, not CPU."""
import concurrent.futures, glob, importlib.util, os, subprocess, sys, threading, time, traceback

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import harness  # first, so every test's tempfile.mkdtemp is tracked (harness.cleanup_temp)

PORT_BASE, PORT_SPAN = 10000, 1000  # worker k: ports 10000+1000k..; up to -j 22, below every OS's ephemeral range but FreeBSD/OpenBSD's


def tests(filters):
    for path in sorted(glob.glob(os.path.join(HERE, "test_*.py"))):
        mod_name = os.path.basename(path)[:-3]
        spec = importlib.util.spec_from_file_location(mod_name, path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        for name in sorted(n for n in dir(mod) if n.startswith("test_")):
            full = f"{mod_name}.{name}"
            if not filters or any(f in full for f in filters):
                yield full, getattr(mod, name)


def run_one(full, fn):
    """Runs one test here; its report line(s), and whether it passed."""
    t0 = time.time()
    try:
        fn()
        return f"  ok    {full} ({time.time() - t0:.1f}s)", True
    except Exception:
        return f"  FAIL  {full}\n" + "".join("      " + l for l in traceback.format_exc().splitlines(True)), False
    finally:
        harness.cleanup_temp()


def main():
    args = sys.argv[1:]
    if args[:1] == ["--one"]:  # a -j worker's child: exactly one test, by its full name
        line, ok = run_one(*next(t for t in tests([args[1]]) if t[0] == args[1]))
        print(line, flush=True)
        return 0 if ok else 1
    jobs = int(os.environ.get("ITEST_JOBS") or min(4, os.cpu_count() or 1))
    if args[:1] == ["-j"]:
        jobs, args = int(args[1]), args[2:]
    passed, failed = 0, []
    todo = list(tests(args))
    if jobs <= 1:
        for full, fn in todo:
            line, ok = run_one(full, fn)
            print(line, flush=True)
            passed, failed = passed + ok, failed + ([] if ok else [full])
    else:
        slots, lock = list(range(jobs)), threading.Lock()

        def child(full):
            with lock:
                k = slots.pop()
            env = dict(os.environ, ITEST_PORTS=f"{PORT_BASE + k * PORT_SPAN}:{PORT_BASE + (k + 1) * PORT_SPAN}")
            try:
                r = subprocess.run([sys.executable, os.path.abspath(__file__), "--one", full], env=env,
                                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
                return full, r.returncode == 0, r.stdout.rstrip("\n") or f"  FAIL  {full} (exit {r.returncode}, no output)"
            finally:
                with lock:
                    slots.append(k)

        todo.sort(key=lambda t: not t[0].startswith("test_multihub."))  # two minutes, twice the next longest: started late, all wait for it
        print(f"running {len(todo)} tests, {jobs} at a time", flush=True)
        with concurrent.futures.ThreadPoolExecutor(jobs) as pool:
            for fut in concurrent.futures.as_completed([pool.submit(child, full) for full, _ in todo]):
                full, ok, out = fut.result()
                print(out, flush=True)
                passed, failed = passed + ok, failed + ([] if ok else [full])
    print(f"\n{passed} passed, {len(failed)} failed")
    for f in sorted(failed):
        print("  FAILED:", f)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
