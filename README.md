# cvenv

A `venv`-like tool for Claude Code: one isolated environment per project, inside a rootless Podman sandbox, so you can try plugins, skills and MCP servers you don't fully trust.

Plugins act through Claude. Skills are instructions Claude runs. Hooks, MCP servers and LSP servers are processes Claude Code starts. So cvenv runs Claude itself in the sandbox, and everything a plugin can trigger stays inside it. Claude still uses your host's own tools there, read-only.

## Requirements

- Linux with SELinux enforcing, a merged `/usr`, rootless Podman with crun, netavark and cgroups v2 (tested on Fedora 44, Podman 5.8, crun 1.30).
- Python 3.11 or later. `cvenv` is one file and uses only the standard library.

## Quick start

```sh
cd ~/code/myproject
cvenv create                 # writes and approves cvenv.toml, fetches Claude Code, builds the env
cvenv run                    # Claude Code in the sandbox; sign in once with /login
cvenv add frontend-design@claude-plugins-official
cvenv status
```

## Commands

| Command | What it does |
|---|---|
| `create` | Preflight, write a default `cvenv.toml` if missing (or ask you to approve an existing one), fetch the pinned Claude Code, build the sandbox root, volume and networks |
| `run [-- args]` | Run mode: Claude Code in the project |
| `shell [-- args]` | Run mode with bash instead of Claude |
| `setup-shell` | Setup mode with bash: no project, login hidden |
| `add <plugin>@<marketplace> [--source owner/repo] [--ref r] [--update]` | Install a plugin in setup mode and record it, with a content hash, in `cvenv.toml` |
| `sync` | Make the env's plugins match `cvenv.toml`. A plugin whose installed content differs from its hash is uninstalled, and `sync` stops |
| `status` | Env id, versions, approval, allowed domains, plugins and drift |
| `destroy` | List this env's containers, networks, volume, images and state, ask, then remove them. Never touches the project |
| `test` | Run the isolation tests |

## What is inside the sandbox

| | Run mode (`run`, `shell`) | Setup mode (`add`, `sync`, `setup-shell`) |
|---|---|---|
| Project | `/work`, read-write; `.git` (own bind), `.git/hooks`, `.git/config`, `.claude/`, `.mcp.json`, `cvenv.toml` read-only | not mounted |
| Host tools | `/usr`, `/etc`, `/opt` read-only, plus approved `host_paths` | `/usr`, `/etc`, `/opt` read-only |
| Claude login | available | hidden (empty read-only file over it) |
| Network | `api.anthropic.com`, `platform.claude.com`, `claude.ai`, plus approved `extra_run_domains` | the same plus `github.com`, `raw.githubusercontent.com`, `registry.npmjs.org`, `downloads.claude.ai` |

The rest of the host is not visible: no `/home`, `/root`, `/var`, `/mnt`, `/media`, `/run`, no sockets, no host services. The sandbox runs as your uid with no capabilities, `no_new_privs`, a read-only root, its own SELinux category pair, and no route out except the proxy. The proxy allows only `CONNECT` to port 443 on exact allowlisted names, never IP literals or private addresses, and resolves nothing it refuses.

## cvenv.toml

Committed with the project. It comes from the repo, so cvenv treats it as untrusted: any change must be approved, like `direnv allow`. You see a diff and a summary of new domains, host paths, plugins and versions. Only printable ASCII is accepted, unknown keys are errors, and domains must be exact host names.

```toml
version = 1
claude_code = "2.1.348"
host_paths = ["~/.cargo/bin", "~/.rustup"]

[network]
extra_run_domains = ["index.crates.io", "static.crates.io"]

[[plugin]]
name = "frontend-design"
marketplace = "claude-plugins-official"
source = "anthropics/claude-plugins-official"
ref = "main"
content_sha256 = "…"
```

- **`host_paths`** make tools installed under your home visible, read-only, at the same place under the sandbox's home. A `bin` directory goes on `PATH`. Run mode only. A path is refused if it is a symlink, overlaps a secrets location (`~/.ssh`, `~/.config`, `~/.local/share`, `~/.aws`, …), or contains a credential file (`credentials.toml`, `.npmrc`, SSH keys, …). cvenv relabels these directories to SELinux type `container_ro_file_t` (readable, never writable, by containers); `restorecon -R <path>` reverts it.
- **`extra_run_domains`** open more hosts in run mode, for example a package registry. Prefer download-only hosts. **Don't allow `registry.npmjs.org` in run mode**: publishing goes to the same host, so a hostile plugin could leak data by publishing it. crates.io and PyPI publish through separate hosts.
- **Plugins** are pinned by `content_sha256`, a hash of the installed plugin directory: exactly the code that runs. The official marketplace can't be pinned to a commit (Claude Code refuses that for reserved names), so `sync` reinstalls from the ref and refuses any plugin whose content changed. To accept an upstream change, review it and run `cvenv add <plugin>@<marketplace> --update`. npm dependencies a plugin installs outside its directory are not covered by the hash.

## After each run

cvenv compares the files that run code when you open the project on the host (`.claude/`, `.mcp.json`, Git hooks, config and info, `.envrc`, `.vscode/`, `.husky/`, `.gitattributes`, `.gitmodules`, `.devcontainer/`, and `.git` itself) and reports anything new, changed or removed. It deletes nothing. Review the report before opening the project on the host.

## What cvenv does not guarantee

- The project itself can be changed or deleted.
- The Claude login inside the env is readable by anything running in run mode, including plugins.
- Data can still leave through an allowed domain: another account on the same service, or domain fronting through its CDN.
- Project files you later run on the host (build scripts, Makefiles, `build.rs`, `package.json` scripts) may have been changed. The post-run report covers known auto-running files, not ordinary code. Review the diff.
- Host `/usr`, `/etc`, `/opt` and approved `host_paths` are readable inside, except what SELinux denies containers (for example `/etc/pki`; cvenv gives the sandbox a copy of its public certificates, refreshed by `create`).
- The container shares the host kernel. For code that may carry a kernel exploit, use a VM.

## Files

- `~/.local/share/cvenv/<env id>/`: approval copy, sandbox root skeleton, Claude Code binary, CA copy, proxy config. Removed by `destroy`.
- `$XDG_RUNTIME_DIR/cvenv/<env id>/`: staging mounts during a run.
- Podman objects carry the label `cvenv.env=<env id>`.

## Tests

```sh
python3 -m unittest discover -s tests   # unit tests, no Podman
./cvenv test                            # isolation tests: each attack has a positive control
```

The isolation tests use only dummy files with random markers.

## License

MIT. Copyright (c) 2026 Aranghel Alexandru. cvenv was created and designed by Aranghel Alexandru. See `LICENSE`.
