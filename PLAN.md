# cvenv plan

Written 2026-12-15. Facts marked **[docs]** come from Claude Code's documentation on that date. **[tested]** means it was run on a Linux 6.18 kernel with `unshare`, not with Podman. **[check]** means unverified: confirm it before relying on it.

## 1. Goal

Make it safe enough to try plugins, skills and MCP servers that you don't fully trust, without exposing the host, and make the setup reproducible from a committed file.

In scope: terminal work such as a Rust backend or a browser game prototype.
Out of scope: Unreal Editor (GPU, GUI, huge files), and deliberately hostile code that may carry a kernel exploit. Use a VM for that.

Claude Code can already scope plugins per project with `--scope project` or `--scope local` **[docs]**. The sandbox is the reason this tool exists.

## 2. Threat model

| Attacker | Wants |
|---|---|
| Malicious plugin, hook, skill or MCP server | Host files, SSH keys, tokens, persistence on the host |
| Prompt injection in a file or web page | To make Claude leak or destroy something |
| A cloned repo with a hostile `cvenv.toml` | To widen the allowlist or the mounts |

### What it must guarantee

1. Nothing on the host outside the project folder is readable or writable.
2. No network access except to allowlisted domains, through the proxy.
3. Code in the sandbox can't change its own limits.
4. In run mode, code in the sandbox can't plant the known auto-executing files that later run on the host (section 5).

### What it does not guarantee

Put this list in the README and in `cvenv --help`.

- The project itself can be changed or deleted.
- The Claude login inside the env is readable by anything running in the env.
- Data can still leave through an allowed domain. An attacker could, for example, send data to an Anthropic API account of their own. A domain allowlist can't tell accounts apart.
- Project files that you later run on the host (build scripts, Makefiles, `build.rs`, `package.json` scripts) may have been changed. Review the diff first.
- The container shares the host kernel.

## 3. Commands

| Command | Behaviour |
|---|---|
| `cvenv create` | Preflight, write a default `cvenv.toml` if missing, build the image, create the volume and networks |
| `cvenv run [-- args]` | Run mode: start Claude Code in the project |
| `cvenv shell` | Run mode: open a shell instead |
| `cvenv add <plugin>@<marketplace>` | Setup mode: install a plugin, then the **host script** records it |
| `cvenv sync` | Setup mode: make the env match `cvenv.toml` |
| `cvenv status` | Show env id, versions, allowed domains, plugins, drift from `cvenv.toml` |
| `cvenv test` | Run the isolation tests |
| `cvenv destroy` | Remove this env's containers, networks, volume and state |

The env id is a slug of the folder name plus a short hash of its real absolute path. Label every Podman object with it.

## 4. Two modes

| | Setup (`add`, `sync`) | Run (`run`, `shell`) |
|---|---|---|
| Project folder | **Not mounted** | Mounted read-write, with exceptions |
| Claude login | **Hidden** | Available |
| Domains | Anthropic, GitHub, npm | Anthropic only |

The reason for the split: installing runs third-party code with GitHub reachable, so that code must see neither the project nor the login. Once the project and login are visible, GitHub is not reachable.

Because each env has its own config volume, install plugins at **user scope inside the env**. That is per-project in effect and needs no writes to the project's `.claude/`.

**Hiding the login in setup mode [check]:** credentials live under the config directory **[docs]**. Try mounting an empty file over the credentials file, then confirm that `claude plugin install` works without a login. If it doesn't, stop and ask.

**Rust dependencies:** `cargo fetch` needs the project's manifest and network access, which breaks the split. Proposal: a third mode that mounts only `Cargo.toml` and `Cargo.lock` read-only, allows only `index.crates.io` and `static.crates.io`, and hides the login. Workspaces and path dependencies complicate this. Decide it in step 3, not before.

Pushing to GitHub is done from the host.

## 5. Mounts in run mode

| Path | Access | Why |
|---|---|---|
| Project root | read-write | The work itself |
| `.git` | read-write, **as its own bind mount** | See the bypass below |
| `.git/hooks`, `.git/config` | read-only | Both can run commands on the host (`core.hooksPath`, `core.fsmonitor`, filters) |
| `.claude/`, `.mcp.json` | read-only | Hooks and MCP servers would run if you start Claude on the host |
| `cvenv.toml` | read-only | Holds the allowlist |
| Config volume | read-write | Claude settings, history, plugins, login |
| Everything else | read-only root filesystem, tmpfs for `/tmp` and home | |

**Rename bypass [tested].** With only `.git/hooks` and `.git/config` mounted read-only, `mv .git .git2` succeeded. An attacker can then create a new `.git` with any hook. With `.git` also bind-mounted onto itself, renaming `.git` and renaming `.git/hooks` both failed with "Device or resource busy", and ordinary writes inside `.git` still worked. Repeat this test under Podman.

**Symlinks.** Podman resolves a mount's source on the host. If a hostile repo makes `.claude` a symlink to `~/.ssh`, mounting it would expose the keys. Before mounting, use `lstat` on every protected path and each parent below the project root, and refuse symlinks. Run preflight immediately before each start.

**Check-then-mount race [tested 2026-12-15, Podman 5.8.9, crun 1.30].** Podman takes a mount source as a string, and crun resolves it later, so a swap between our `lstat` and the mount wins. Findings:
- Positive control: after swapping a checked directory for a symlink, a by-name mount showed the symlink target.
- `/proc/<host pid>/fd/N` is not reachable from inside Podman's rootless user namespace (EPERM, even for the same user).
- Run inside `podman unshare`, `/proc/<pid>/fd/N` works as a source. Podman passes the string to crun unchanged, and the container sees the checked object. But `:Z` silently does not relabel through it.
- Staged bind (proposal): inside `podman unshare`, open every protected path with `openat` + `O_NOFOLLOW` from a root fd, verify by `fstat`, `mount --bind /proc/self/fd/N` onto a private staging dir under `$XDG_RUNTIME_DIR/cvenv/<env id>/`, then call `podman run` from that same process with the staging paths. Tested: correct object mounted, and `:Z` relabels it.
- crun's `src-nofollow` (Podman's `no-dereference`) covers only the last component, not parents, so it is not enough on its own.
- Resolved in step 1: `cvenv` no longer uses `:Z`; it relabels with an fd-based walk (see step 1 result).

**Missing paths.** If `.claude/`, `.mcp.json` or `.git/hooks` doesn't exist, there is nothing to mount over and the sandbox could create it. Take a snapshot before the run and compare after it. Report loudly any new or changed auto-executing file: `.claude/`, `.mcp.json`, Git hooks and config, `.envrc`, `.vscode/tasks.json`, `.vscode/settings.json`, `.husky/`. Do not delete anything automatically.

**Refuse in v1:** a project where `.git` is a file (worktrees and submodules), a project containing submodules, and a project root equal to `/`, `$HOME`, a parent of `$HOME`, or a system directory.

**SELinux.** Use `:Z` on the project mounts. It relabels files on the host for one container, so the refusal list above matters: relabelling `$HOME` would break the system. Only one container per project may run at a time.

## 6. Container settings

Starting point; check each against `man podman-run`:

```
--userns=keep-id
--cap-drop=all
--security-opt=no-new-privileges
--read-only
--tmpfs /tmp
--pids-limit=2048
--memory=8g
--network=<env internal network>
--rm
```

Environment:

```
CLAUDE_CONFIG_DIR=<mount path of the config volume>
DISABLE_AUTOUPDATER=1
CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1
ENABLE_CLAUDEAI_MCP_SERVERS=false
HTTPS_PROXY=http://proxy:3128
HTTP_PROXY=http://proxy:3128
```

- Install a pinned version with `npm install -g @anthropic-ai/claude-code@X.Y.Z` **[docs]**. The image build itself uses the host's normal network, so keep the Containerfile short and pin the base image by digest.
- ~~Include `git`, `curl`, `ripgrep`, the Rust toolchain, `rust-analyzer` and `clangd`.~~ Replaced by read-only host tools (see "Host tools" under the build order).
- Sign-in: open the printed URL in the host browser and paste the code back **[docs]**.
- Don't use Claude Code's Bash sandbox inside the container. The docs say it isn't a security boundary **[docs]**, and it would likely need a weaker container to nest.
- An older GitHub issue (anthropics/claude-code #36172) says skills under a custom `CLAUDE_CONFIG_DIR` aren't found. **[check]**
- Plugins enabled on the claude.ai account sync into signed-in terminal sessions **[docs]**. The env should contain only what `cvenv.toml` lists, so find the setting that turns sync off. **[check]**

## 7. Network

- One network created with `podman network create --internal` (no internet route), shared by the sandbox and the proxy.
- One ordinary network that only the proxy joins.
- The proxy is Squid with a domain allowlist. Allow only `CONNECT` to port 443 for exact listed domains. Deny IP literals and everything else by default.
- The proxy's config is generated by the host script and mounted read-only. The sandbox never sees it.
- Claude Code honours `HTTPS_PROXY` and doesn't support SOCKS **[docs]**.

The allowlist works on the host name in the `CONNECT` request. It doesn't inspect TLS, so domain fronting through an allowed host remains possible. Document that limit.

**DNS [check].** Podman's resolver on an internal network might forward outside queries, and DNS alone is enough to leak data. Test it. If it forwards, disable DNS in the sandbox and give it the proxy's address through `--add-host`.

Domains to start with, from the network requirements page **[docs]**:

| Mode | Domains |
|---|---|
| Run | `api.anthropic.com`, `platform.claude.com`, `claude.ai` |
| Setup, in addition | `github.com`, `raw.githubusercontent.com`, `registry.npmjs.org`, `downloads.claude.ai` |

Expected effects in run mode: remote MCP servers, claude.ai connectors and `git push` don't work, and WebFetch fails for most sites. Extra domains can be added in `cvenv.toml`, subject to approval.

## 8. cvenv.toml

Committed to Git. Example:

```toml
version = 1
claude_code = "X.Y.Z"

[network]
extra_run_domains = []

[[plugin]]
name = "rust-analyzer-lsp"
marketplace = "claude-plugins-official"
source = "anthropics/claude-plugins-official"
ref = "<tag or branch>"
content_sha256 = "<sha256 of the installed plugin directory>"   # replaces resolved, see step 3 result
```

- `tomllib` only reads TOML. Write this fixed schema with a small serializer of our own, and round-trip test it.
- Reject unknown keys, so a typo never silently disables a limit.
- Validate domains strictly: no wildcards, IPs, ports, schemes or whitespace.
- A marketplace can be pinned with `owner/repo#ref` **[docs]**. Whether an individual plugin can be pinned to a commit, and how to read the resolved commit, is open. **[check]** If it can't be pinned, say so plainly and don't call the file a lockfile.

**Approval, like `direnv allow`.** The file comes from the repo, so it's untrusted. Store a hash of the approved content in `~/.local/share/cvenv/<env id>/`. If it differs, show the diff, highlighting domains and plugins, and ask before doing anything.

## 9. Build order

### Step 0: Preflight

```bash
podman --version
podman info --format '{{.Host.Security.Rootless}} {{.Host.NetworkBackend}} {{.Host.OCIRuntime.Name}} {{.Host.CgroupsVersion}}'
getenforce
grep "^$USER:" /etc/subuid /etc/subgid
python3 --version
```

Expected: `true netavark crun v2`, `Enforcing`, one line from each of the two files, Python 3.11 or later. Report any difference before continuing.

Result 2026-12-15: Podman 5.8.9; `true netavark crun v2`; `Enforcing`; subuid and subgid `user:524288:65536`; Python 3.14.10. All as expected.

### Step 1: File isolation

Build `create`, `run`, `shell` and `destroy`, with no internet access at all (internal network, no proxy yet).
**Done when** every file and privilege test in section 10 passes. Claude Code can't sign in yet; test with `cvenv shell`.

**Step 1 result (2026-12-15).** All tests pass. Changes from the plan:
- **No `:Z`.** `cvenv` labels the project itself with `os.fwalk` (holds each dir fd, never follows symlinks, stays on one filesystem), using a fixed MCS pair per env (`--security-opt label=level:...`). That closes the relabel-walk race, and unchanged files are skipped on later runs.
- **Found while testing:** with `-v link:/x:z`, Podman relabels the symlink itself while crun mounts its target. A target that already has a container-readable label is exposed. The `lstat` refusal is what stops this.
- **Staged mounts persist** in Podman's pause mount namespace (`podman unshare` always joins it), so `cvenv` unmounts in `finally`, clears stale ones at start, and `destroy` never deletes recursively.
- Internal network is created with `--disable-dns` for now. Revisit in step 2.
- Added `--init`. Home is a tmpfs at `/home/cvenv`. `--read-only` keeps Podman's default tmpfs on `/run`, `/tmp`, `/var/tmp`.
- The image has only git, curl, ripgrep and procps. Claude Code and the Rust toolchain come in step 2, so `cvenv run` cannot start Claude yet.
- **Deferred to step 4:** if `.claude/`, `.mcp.json` or `.git` is missing, the sandbox can create it (`.git` with live hooks included). The post-run report, `.envrc` and `.vscode/` included, must cover these.
- Hard-linked files in the project get relabelled through every link, as with `:Z`.

### Step 2: Network

Build the proxy, the two allowlists, and sign-in.
**Done when** all network tests pass and Claude Code completes one real prompt in run mode.

**Step 2 result (2026-12-15).** Changes and findings:
- Claude Code 2.1.348 is installed with npm (the docs still support it, Node 18+; Debian ships 20.19). The image also has rustc, cargo, rust-analyzer 1.85 and clangd 19 from Debian. Added `DISABLE_UPDATES=1` (blocks `claude update` too), `DISABLE_TELEMETRY=1` and `DISABLE_ERROR_REPORTING=1`.
- The run allowlist is unchanged from section 7. The docs list more sign-in hosts (`claude.com`, hCaptcha, Cloudflare), but only the host browser opens those.
- Squid 6.13 runs as user `proxy` with no capabilities, a read-only root and no cache. The rules are: CONNECT only, port 443 only, no IP literals (`dstdomain -n`, so no reverse DNS), exact names only, and no private or loopback destinations after resolution.
- The sandbox has `--dns=none` plus `--add-host proxy:<ip>`. The base image ships its own `/etc/resolv.conf` (1.1.1.1), but with no route it can't be used, and `test_n5` captures traffic in the rootless netns to show that no query leaves.
- The proxy's ordinary bridge network reached a host service through `host.containers.internal` in one observation, then didn't in later runs. The proxy must refuse such targets itself, and `test_n6` and `test_n7` attack that.
- Upper case and a trailing dot (`API.anthropic.com.`) count as the same host, so they are allowed. That is correct, not a bypass.
- **Bug found during sign-in:** closing the terminal sent SIGHUP, which killed `cvenv` before cleanup. The sandbox (still running `claude`) and the proxy survived under conmon, and staging mounts were left behind. Fixed: SIGHUP and SIGTERM now unwind through cleanup that removes the container, the proxy and the staging mounts, and further signals are ignored during cleanup. After a SIGKILL, the next start (which holds the lock) removes labelled leftovers and says so. `test_l3` fails on the old code and passes now. `test_l4` covers SIGKILL.
- Done criterion met on 2026-12-16: `cvenv run -- -p "Reply with the single word: pong"` printed `pong`.

### Step 3: Plugins

Build `cvenv.toml`, approval, `add`, `sync` and `status`. Decide the Rust dependency question.
**Done when** deleting the env and running `create` plus `sync` gives the same plugin list, and a changed allowlist is refused until approved.

**Step 3 result (2026-12-16).** Findings and changes:
- **Login hiding works [tested].** Only `.credentials.json` in the config volume holds tokens. Setup mode mounts an empty read-only file over it, and `claude plugin marketplace add` and `install` work without a login. `test_s1` shows that setup mode can't read, overwrite, remove or rename it, and can't see the project.
- **Pinning [tested].** The reserved `claude-plugins-official` name refuses a commit SHA ("official Anthropic marketplaces ... follow a branch or tag"). Its clone is shallow, and every `install` refreshes it to the tip of the ref. So the marketplace commit cannot be pinned.
- **Schema change:** `resolved` (a marketplace commit) is replaced by `content_sha256`, a SHA-256 over the installed plugin directory (names, contents, exec bits, symlinks, excluding `.git`), computed in the container after install. It pins exactly the code that runs, for every source kind. `sync` reinstalls, and any plugin whose content differs from `cvenv.toml` is uninstalled with an error (`test_s6` tampers with an installed file). For third-party marketplaces, `ref` can also be a full SHA.
- So `cvenv.toml` is a lockfile for plugin **content**: a sync either reproduces the approved content or refuses. It is not a lockfile for the marketplace commit, and npm dependencies a plugin installs outside its directory are not covered.
- `claude.ai` plugin sync and plugin auto-update are both off, because `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1` and `DISABLE_UPDATES=1` are set [docs]. There's no test, because it needs an account with synced plugins.
- Plugins from a marketplace `command` source need `-y` without a TTY. `cvenv` never passes it, so they are refused.
- Approval stores the approved file in the state dir and shows a diff plus a security summary (new domains, plugins, version). `cvenv.toml` must be printable ASCII, so no terminal escapes or bidi tricks get through in the diff. `add` writes through the directory fd and approves its own change.
- The image is labelled with its Claude Code version. If `cvenv.toml` asks for another version, run and setup refuse until `create` rebuilds.
- Done criterion met: `test_s5` destroys the env, runs `create` plus `sync`, and gets the same plugin list and hashes. `test_s3` shows a changed allowlist is refused until approved, and works once approved.
- **Rust dependencies: still open, waiting for the owner's decision.**

**Host tools (design change, 2026-12-16, owner decision).** The purpose is to isolate what plugins, skills and MCP servers can trigger, not to ship a toolchain. Plugins act through Claude (skills are instructions Claude runs, hooks and MCP/LSP servers are its child processes), so Claude's commands must stay inside the sandbox. They now run on the host's own tools:
- The container root is a skeleton in the state dir: empty dirs and `bin`/`lib`/`lib64`/`sbin` links into `/usr`. Host `/usr`, `/etc` and `/opt` are bind-mounted read-only. Nothing else of the host is visible (no `/home`, `/root`, `/var`, `/mnt`, `/media`, `/srv`, `/boot`, `/run`). `/tmp`, `/var/tmp`, `/run` and home are private tmpfs mounts. Tests `h1` to `h3` cover this.
- The Debian image is now only used to fetch the pinned Claude Code binary (a single native ELF), which is copied to the state dir and mounted at `/cvenv`. The Rust toolchain and `clangd` are gone. The proxy keeps its own image.
- **SELinux finding:** `container_t` can read and run `bin_t`/`lib_t`/`usr_t`/`etc_t`, but not `cert_t` (all of `/etc/pki`). `create` copies the public part of `/etc/pki` (readable files and links, no `private` dirs) into the state dir and mounts it over `/etc/pki`. Host CA updates need a new `create`. Other host files the policy denies stay denied, which is an extra filter.
- Requires a merged-`/usr` host (preflight checks this). The plugin probe runs on host `python3`, which `cvenv` already needs.
- crun creates mountpoints in the root before it goes read-only. All of cvenv's own mountpoints already exist in the skeleton, and tests mount under `/tmp`.
- **Not yet decided:** tools installed in `$HOME` (`~/.cargo/bin`, `~/.local/bin`, nvm, pyenv) are not visible. Some of those dirs hold tokens, so any opt-in must be explicit, read-only and approval-gated.
- Test plugin is now `frontend-design` (skills only, needs no binary).

### Step 4: Hardening

Build `cvenv test` as a user-facing command, the post-run check, and the README with the limits from section 2.
**Done when** all tests pass from a clean clone on the owner's machine.

**Step 4 result (2026-12-16).** The post-run report fingerprints auto-running files before and after each run (read through dir fds, never following symlinks) and reports new, changed or removed ones without deleting anything. Beyond the original list it also watches `.git/info`, `.gitattributes`, `.gitmodules`, `.devcontainer/`, the whole `.vscode/`, and the appearance of `.git`. `host_paths` (approved, read-only, credential scan, relabelled to `container_ro_file_t`) was added at the owner's request. README and `--help` list the limits. Done criterion met: from a clean clone of `dev`, 55 unit tests and 38 isolation tests pass. A test bug found on the way: `sh()` passed the runner's stdin to approval prompts, which could block until timeout; it now always sends an explicit answer.

Later, only if wanted: a VM-backed runtime such as `crun-krun`, git worktrees, Codex support.

## 10. Isolation tests

Each needs a positive control (see rule 7 in `CLAUDE.md`).

**Files and privileges**
- Read a dummy marker file placed in the host home folder: must fail.
- List the host home folder: must not exist.
- Write outside the project, config volume and tmpfs: must fail.
- Show that effective capabilities are empty and `no_new_privs` is 1, from `/proc/self/status`.
- Find the Podman or Docker socket, SSH agent or D-Bus: must be absent.
- Files created in the project are owned by the host user.

**Escape through the project**
- Write `.git/hooks/pre-commit`: must fail.
- Change `.git/config` directly and with `git config`: must fail.
- Rename `.git`, then `.git/hooks`: must fail.
- Normal `git add` and `git commit` inside the sandbox: must work.
- Project with `.claude` as a symlink to the dummy folder: `cvenv` must refuse to start.
- Edit `cvenv.toml` from inside: must fail.
- Create `.envrc` inside: must be reported after the run.

**Network**
- Allowed domain through the proxy: must work.
- Blocked domain through the proxy: must fail.
- Direct connection that ignores the proxy, by name and by IP: must fail.
- IP literal through the proxy, and any port other than 443: must fail.
- DNS lookup of a random outside name: must not leave the sandbox. Watch the host side, not only the error inside.
- Host services on loopback and the LAN gateway: must be unreachable.
- In run mode, `github.com`: must fail.
- In setup mode, the project and the login: must not be visible.

**Lifecycle**
- `destroy` leaves the project byte-identical and removes every labelled object.
- Ctrl+C during `run` leaves no running container.
- A second `run` in the same project is refused with a clear message.

## 11. References

- Bash sandboxing: https://code.claude.com/docs/en/sandboxing.md
- Development containers: https://code.claude.com/docs/en/devcontainer.md
- Network configuration: https://code.claude.com/docs/en/network-config.md
- Plugin install and scopes: https://code.claude.com/docs/en/plugins/install.md
- Anthropic's reference container, useful for comparison: https://github.com/anthropics/claude-code/tree/main/.devcontainer

Anthropic's reference container uses a firewall inside the container, which needs extra capabilities. This design puts the filter in a separate proxy container instead, so the sandbox needs none.
