"""Command line for netlab."""
import argparse
import datetime
import os
import shutil
import sys
import traceback

from .checks import Checker, bold, dim, green, red
from .core import (LABS, NETNS_DIR, SOLUTIONS, LabError, Net, all_labs, lab_title,
                   load_lab, load_progress, resolve_lab, save_progress, sh, short_id)

ROOT_COMMANDS = {"up", "down", "check", "sh", "next", "selftest", "status"}


def become_root():
    if sys.platform != "linux":
        sys.exit("netlab builds its networks from Linux namespaces. Run it inside the lab VM.")
    if os.geteuid() != 0:
        os.execvp("sudo", ["sudo", sys.executable, os.path.abspath(sys.argv[0])] + sys.argv[1:])


def describe(net, mod):
    print(bold(f"{short_id(net.lab)}  {getattr(mod, 'TITLE', '')}"))
    print(f"  lesson: {LABS / net.lab / 'lesson.md'}")
    if net.nodes:
        print(f"  nodes:  {' '.join(net.nodes)}")
    if hasattr(mod, "show"):
        print()
        mod.show(net)


def warn_missing(mod):
    missing = [t for t in getattr(mod, "REQUIRES", []) if not shutil.which(t)]
    if missing:
        print(red(f"  missing tools: {' '.join(missing)}  (see README: apt install ...)"))


def cmd_list(args):
    done = load_progress()["done"]
    active = None
    if sys.platform == "linux":
        net = Net.load()
        active = net.lab if net else None
    last = None
    for lab_id in all_labs():
        mod, lab = lab_id.split("/")
        if mod != last:
            print(("\n" if last else "") + bold(mod))
            last = mod
        mark = green("✔") if lab_id in done else " "
        tail = "   <- running" if lab_id == active else ""
        print(f"  [{mark}] {short_id(lab_id):<5} {lab_title(lab_id)}{tail}")
    print(dim("\nnetlab up <id>   start a lab      netlab check   verify your work"))


def cmd_up(args):
    lab_id = resolve_lab(args.lab)
    old = Net.load()
    if old:
        old.destroy()
    mod = load_lab(lab_id)
    net = Net(lab_id)
    try:
        mod.build(net)
    except Exception:
        net.destroy()
        raise
    net.save()
    describe(net, mod)
    warn_missing(mod)
    print(dim("\n  netlab sh <node>   shell inside a node     netlab check   verify     netlab down   tear down"))


def cmd_down(args):
    net = Net.load()
    if not net:
        print("no lab is running")
        return
    net.destroy()
    print(f"{short_id(net.lab)} torn down")


def cmd_status(args):
    net = Net.load()
    if not net:
        print("no lab is running")
        return
    describe(net, load_lab(net.lab))


def cmd_next(args):
    done = load_progress()["done"]
    todo = [l for l in all_labs() if l not in done]
    if not todo:
        print("every lab is complete")
        return
    args.lab = todo[0]
    cmd_up(args)


def run_checks(net, mod, checker):
    try:
        mod.checks(net, checker)
    except LabError as e:
        checker.expect("checks ran to completion", False, str(e))
    except Exception:
        checker.expect("checks ran to completion", False, traceback.format_exc())
    return checker.passed


def cmd_check(args):
    net = Net.load()
    if not net:
        sys.exit("no lab is running; start one with: netlab up <id>")
    mod = load_lab(net.lab)
    if hasattr(mod, "show"):
        mod.show(net)
    checker = Checker(net.lab, solution=args.solution)
    ok = run_checks(net, mod, checker)
    print()
    if ok:
        if not args.solution:
            prog = load_progress()
            prog["done"].setdefault(net.lab, datetime.datetime.now().isoformat(timespec="seconds"))
            save_progress(prog)
        print(green(f"{short_id(net.lab)} complete.") + "  Next: netlab next")
    else:
        print(red(f"{checker.failed} of {checker.count} checks failed."))
        sys.exit(1)


def cmd_sh(args):
    if not (NETNS_DIR / args.node).exists():
        sys.exit(f"no such node: {args.node}")
    env = dict(os.environ, NETLAB_NODE=args.node, PS1=f"[{args.node}] \\w# ")
    cmd = args.cmd or ["bash", "--norc", "-i"]
    # ttyexec.py reopens the terminal inside the mount namespace that
    # `ip netns exec` creates; its docstring says what goes wrong otherwise.
    ttyexec = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ttyexec.py")
    os.execvpe("ip", ["ip", "netns", "exec", args.node, sys.executable, ttyexec] + cmd, env)


def cmd_lesson(args):
    if args.lab:
        lab_id = resolve_lab(args.lab)
    else:
        net = Net.load() if sys.platform == "linux" else None
        if not net:
            sys.exit("which lesson? e.g. netlab lesson 1.2")
        lab_id = net.lab
    path = LABS / lab_id / "lesson.md"
    if sys.stdout.isatty() and shutil.which("less"):
        os.execvp("less", ["less", str(path)])
    print(path.read_text(encoding="utf-8"))


def cmd_reset(args):
    prog = load_progress()
    if args.lab == "all":
        prog = {"done": {}, "answers": {}}
    else:
        lab_id = resolve_lab(args.lab)
        prog["done"].pop(lab_id, None)
        prog["answers"].pop(lab_id, None)
    save_progress(prog)
    print("progress reset")


def cmd_selftest(args):
    """Build every lab, apply the reference solution, and run the checks against it."""
    labs = [resolve_lab(args.lab)] if args.lab else all_labs()
    old = Net.load()
    if old:
        old.destroy()
    results = []
    for lab_id in labs:
        print("\n" + bold(f"=== {short_id(lab_id)} {lab_id}"))
        net = Net(lab_id)
        ok = False
        try:
            mod = load_lab(lab_id)
            mod.build(net)
            net.save()
            solve = SOLUTIONS / lab_id / "solve.sh"
            missing = [src.name for src in sorted((LABS / lab_id).glob("*.c"))
                       if not (SOLUTIONS / lab_id / src.name).exists()]
            if missing and not args.unsolved:
                # A C lab whose reference program has not been written: there is
                # nothing to run the checks against. The topology was still built.
                print(dim(f"  no reference solution ({', '.join(missing)} is not in "
                          f"solutions/{lab_id}/): topology built, checks not run"))
                ok = None
            else:
                if solve.exists() and not args.unsolved:
                    r = sh(["bash", "-e", str(solve)], timeout=120)
                    if not r.ok:
                        print(red(f"  solve.sh failed: {(r.err or r.out).strip()}"))
                ok = run_checks(net, mod, Checker(lab_id, solution=not args.unsolved, auto=True, record=False))
        except Exception:
            traceback.print_exc()
        finally:
            net.destroy()
        results.append((lab_id, ok))
    if args.unsolved:
        # Nothing was solved, so a lab that has tasks should fail. A pass here means
        # its checks cannot tell done from not done (question-only labs excepted).
        print("\n" + bold("selftest summary (unsolved: labs with tasks should fail)"))
        for lab_id, ok in results:
            print(f"  {red('PASSES UNSOLVED') if ok else green('fails as it should')}  {short_id(lab_id):<5} {lab_id}")
        return
    print("\n" + bold("selftest summary"))
    for lab_id, ok in results:
        status = dim("no reference solution") if ok is None else green("pass") if ok else red("FAIL")
        print(f"  {status}  {short_id(lab_id):<5} {lab_id}")
    if any(ok is False for _, ok in results):
        sys.exit(1)


def main():
    ap = argparse.ArgumentParser(prog="netlab", description="Namespace-based networking labs.")
    sub = ap.add_subparsers(dest="command", metavar="command")
    sub.add_parser("list", help="show all labs and your progress").set_defaults(fn=cmd_list)
    p = sub.add_parser("up", help="build a lab's network (tears down the current one)")
    p.add_argument("lab", help="lab id, e.g. 2.1")
    p.set_defaults(fn=cmd_up)
    sub.add_parser("next", help="start the first lab you have not completed").set_defaults(fn=cmd_next)
    sub.add_parser("down", help="tear down the running lab").set_defaults(fn=cmd_down)
    sub.add_parser("status", help="show the running lab").set_defaults(fn=cmd_status)
    p = sub.add_parser("check", help="verify your work on the running lab")
    p.add_argument("--solution", action="store_true", help="build C programs from solutions/ instead of labs/")
    p.set_defaults(fn=cmd_check)
    p = sub.add_parser("sh", help="open a shell (or run a command) inside a node")
    p.add_argument("node")
    p.add_argument("cmd", nargs=argparse.REMAINDER)
    p.set_defaults(fn=cmd_sh)
    p = sub.add_parser("lesson", help="read a lesson")
    p.add_argument("lab", nargs="?")
    p.set_defaults(fn=cmd_lesson)
    p = sub.add_parser("reset", help="forget progress for one lab, or 'all'")
    p.add_argument("lab")
    p.set_defaults(fn=cmd_reset)
    p = sub.add_parser("selftest", help="run every lab against its reference solution")
    p.add_argument("lab", nargs="?")
    p.add_argument("--unsolved", action="store_true",
                   help="run the checks against untouched labs and skeletons; they should fail")
    p.set_defaults(fn=cmd_selftest)

    args = ap.parse_args()
    if not args.command:
        ap.print_help()
        return
    if args.command in ROOT_COMMANDS:
        become_root()
    try:
        args.fn(args)
    except LabError as e:
        sys.exit(red(f"error: {e}"))
    except KeyboardInterrupt:
        sys.exit(130)
