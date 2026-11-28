# learn-netw

A lab-based networking course for one learner: a professional C developer and
reverse engineer, self-taught, learning low-level Linux and embedded networking.
README.md has the outline and usage.

## Environment

- The repo is edited on Windows but runs only on Linux. Labs run in a Debian 13
  VMware VM, as root, via `./netlab`. Nothing network-related can be executed on
  the Windows host; say so instead of claiming a lab was tested.
- On the VM, `sudo ./netlab selftest [lab]` builds each lab, applies its
  reference solution and runs its checks. Run it after changing a lab or the runner.
- Runner code is Python standard library only. Do not add dependencies.

## Writing labs

A lab is `labs/<NN-module>/<NN-name>/` containing:

- `lab.py`: `TITLE`, optional `REQUIRES` (tool names), `build(net)`,
  `checks(net, c)`, optional `show(net)`. API is in `lib/netlab/core.py`
  (`Net`, `Node`) and `lib/netlab/checks.py` (`Checker`, `ping`, `capture`,
  `inject`, `running`, `wait_for`).
- `lesson.md` with sections in this order: Why this matters / Concepts /
  In the kernel and in C / Lab / Review questions / Going deeper.
- For C exercises: `Makefile` containing `include ../../common.mk`, a skeleton
  `<prog>.c` that compiles and exits non-zero until the TODOs are done, and the
  full program at `solutions/<module>/<lab>/<prog>.c`.
- For configuration labs: `solutions/<module>/<lab>/solve.sh`.

Rules:

- Everything a lab creates must live in namespaces made through `net.node()` /
  `net.lan()` (or registered with `net.adopt()`), so `netlab down` cleans up.
- Checks verify outcomes on the live network (kernel state, captured frames,
  program output), not the commands the learner typed.
- Every lab must pass `netlab selftest`.
- Lessons explain from first principles without assuming a CS degree, but do not
  simplify the C or systems content: name the structs, syscalls, constants and
  kernel functions, and say what the thing looks like in a disassembler.
- State only kernel behaviour you have verified or are sure of.

## Scope

Modules 0-16 as listed in README.md. Bluetooth/BLE and cellular are deferred
until those are done.
