# cvenv

A venv-like tool for Claude Code: one isolated environment per project, with its own plugins and config, inside a rootless Podman sandbox.

Read `PLAN.md` before designing or changing anything about mounts, networking, credentials or config approval. It holds the threat model, the full spec and the build order. This file holds only what applies to every session.

## Status

- Step 0 (preflight) passed on 2026-12-15: Podman 5.8.9, rootless, netavark, crun 1.30, cgroups v2, SELinux Enforcing, subuid/subgid present, Python 3.14.10.
- Step 1 (file isolation) done on 2026-12-15 and approved.
- Step 2 (network) done on 2026-12-16 and approved.
- Step 3 (plugins) done on 2026-12-16.
- Design change on 2026-12-16 (owner decision): cvenv isolates what plugins, skills and MCP servers can trigger, not the toolchain. Claude in the sandbox uses the host's own tools, read-only, plus approved `host_paths` under `$HOME`. No language is hard-coded. See "Host tools" in `PLAN.md`.
- Step 4 (hardening) done on 2026-12-16, waiting for owner review: post-run report, README, limits in `--help`. From a clean clone, 55 unit tests and 38 isolation tests pass. All steps in `PLAN.md` are built.
- Language decided: Python (owner cares only about the finished tool; zero dependencies fits the threat model).
- Git: `main` holds the baseline; work happens on `dev`.
- The owner approved the overall approach: one small script, rootless Podman, only the project mounted, a domain allowlist, plugins recorded in a committed file. The details in `PLAN.md` are proposals. If one turns out wrong, say so and propose a change.
- Update this section at the end of each step.

## Target

- Host: Fedora Linux, SELinux enforcing, rootless Podman with crun, netavark and cgroups v2. Confirmed in step 0.
- One Python file, `cvenv`, standard library only, Python 3.11+ (needs `tomllib`).
- Tests use `unittest`. Rough size: 400 lines. Treat that as a guide, not a limit; never drop a security check to meet it.

## Rules

1. **Fail closed.** If a check can't run or a result is unclear, stop with a clear error. Never fall back to a weaker sandbox or print a warning and continue.
2. **Never weaken isolation to make something work.** Do not use `--privileged`, `--network=host`, `--security-opt label=disable`, added capabilities, the Podman socket, or a mount of `$HOME`. If something seems to need one, stop and ask.
3. **Never mount or copy host secrets** into a container: `~/.ssh`, `~/.gnupg`, `~/.config`, `~/.claude`, browser profiles, cloud credentials, the SSH agent socket.
4. **Treat everything in the project folder as hostile**, including `cvenv.toml`, symlinks and Git config. The host script must not run anything from it.
5. **Call Podman with argument lists.** No `shell=True`, and no shell strings built from paths or config values.
6. **`destroy` never touches the project folder.** It removes only containers, networks, volumes and state that carry this env's label. List them and ask first.
7. **Every isolation claim needs a test that attacks it**, plus a positive control proving the attack would work without the protection. A blocked `curl` proves nothing if `curl` isn't installed.
8. **Never run an isolation test against real secrets.** Use a dummy file with a random marker.

## Working style

- The owner is a CS student with strong C, Python and Linux internals. Skip the basics; explain namespaces, mounts and SELinux decisions precisely.
- Write math and formulas as plain text, not LaTeX.
- Work one step at a time. At the end of each step, show the real test output and wait before starting the next.
- Do not claim something is isolated because the flags look right. Show the test.
- Check uncertain Podman or Claude Code behaviour against `man podman-run`, `claude --help` or the official docs instead of guessing.

## Commands

Fill in as they come to exist:

- Unit tests: `python3 -m unittest discover -s tests`
- Isolation tests (need Podman): `./cvenv test`
