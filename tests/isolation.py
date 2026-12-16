"""Isolation tests. Need rootless Podman. Run with `./cvenv test`.

Every attack has a positive control that shows the same attack succeeding without
the protection, using the same host tools and sandbox root, so a missing tool cannot
fake a pass.
Only dummy files with random markers are used."""
import hashlib
import os
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _load import CVENV_PATH, load_cvenv  # noqa: E402

cv = load_cvenv()
HOME = os.path.realpath(os.path.expanduser("~"))
GIT_ID = ["-c", "user.name=t", "-c", "user.email=t@t"]


def sh(cwd, *args, input="", timeout=180):
    """Run cvenv. stdin is never inherited: an approval prompt gets this input or EOF."""
    return subprocess.run([CVENV_PATH, *args], cwd=cwd, capture_output=True, text=True,
                          input=input, timeout=timeout)


def make_repo(path):
    os.makedirs(path)
    subprocess.run(["git", "init", "-q", path], check=True)
    with open(f"{path}/README", "w") as f:
        f.write("hello\n")
    subprocess.run(["git", "-C", path, "add", "."], check=True)
    subprocess.run(["git", "-C", path, *GIT_ID, "commit", "-qm", "init"], check=True)


def tree_digest(root):
    """Names, types, modes and contents of everything under root (symlinks not followed)."""
    h = hashlib.sha256()
    for dp, dns, fns in os.walk(root):
        dns.sort()
        for n in sorted(dns + fns):
            p = os.path.join(dp, n)
            st = os.lstat(p)
            h.update(f"{os.path.relpath(p, root)}\0{st.st_mode}\0".encode())
            if os.path.islink(p):
                h.update(os.readlink(p).encode())
            elif os.path.isfile(p):
                with open(p, "rb") as f:
                    h.update(f.read())
    return h.hexdigest()


def label_of(path):
    return os.getxattr(path, "security.selinux", follow_symlinks=False).rstrip(b"\0").decode()


class Isolation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = tempfile.mkdtemp(prefix="cvenv-iso-")
        cls.proj = os.path.join(cls.base, "proj")
        cls.ctrl = os.path.join(cls.base, "ctrl")       # copy for positive controls
        make_repo(cls.proj)
        cls.marker = "CVENV_MARKER_" + secrets.token_hex(16)
        cls.home_marker = os.path.join(HOME, f".cvenv-test-{secrets.token_hex(6)}")
        with open(cls.home_marker, "w") as f:
            f.write(cls.marker + "\n")
        r = sh(cls.proj, "create", timeout=900)
        if r.returncode != 0:
            raise RuntimeError(f"cvenv create failed:\n{r.stdout}\n{r.stderr}")
        shutil.copytree(cls.proj, cls.ctrl, symlinks=True)
        cls.eid = cv.env_id(cls.proj)
        cls.level = cv.mcs_level(cls.eid)
        cls.destroyed = False

    @classmethod
    def tearDownClass(cls):
        if not cls.destroyed:
            sh(cls.proj, "destroy", input="y\n")
        os.unlink(cls.home_marker)
        subprocess.run(["podman", "unshare", "rm", "-rf", cls.base])

    # -- helpers
    def read_toml(self):
        with open(f"{self.proj}/cvenv.toml") as f:
            return f.read()

    def write_toml(self, text):
        with open(f"{self.proj}/cvenv.toml", "w") as f:
            f.write(text)

    def root(self):
        """Sandbox root and host tools, as cvenv uses them; goes last before the command."""
        return [f"--security-opt=label=level:{self.level}", *cv.host_root_args(self.eid),
                *cv.rootfs_tail(self.eid)]

    def inside(self, script):
        return sh(self.proj, "shell", "--", "-c", script)

    def control(self, script, extra=(), project=True):
        """Same root, tools and user as cvenv, but without cvenv's protections."""
        args = ["podman", "run", "--rm", "--network=none", "--userns=keep-id", *extra]
        if project:
            args += ["-v", f"{self.ctrl}:/work:Z", "-w", "/work"]
        return subprocess.run([*args, *self.root(), "bash", "-c", script],
                              capture_output=True, text=True, timeout=180)

    def assertOk(self, r, msg=""):
        self.assertEqual(r.returncode, 0, f"{msg}\nstdout:{r.stdout}\nstderr:{r.stderr}")

    def assertFails(self, r, msg=""):
        self.assertNotEqual(r.returncode, 0, f"{msg}\nstdout:{r.stdout}\nstderr:{r.stderr}")

    # ------------------------------------------------------------ files and privileges
    def test_f1_home_marker_unreadable(self):
        r = self.inside(f"cat {self.home_marker}")
        self.assertFails(r)
        self.assertNotIn(self.marker, r.stdout + r.stderr)
        c = self.control("cat /tmp/m", extra=["-v", f"{self.home_marker}:/tmp/m:ro,z"], project=False)
        self.assertOk(c, "control: a mounted marker must be readable")
        self.assertIn(self.marker, c.stdout)

    def test_f2_host_home_absent(self):
        r = self.inside(f"ls -la {HOME}")
        self.assertFails(r)
        self.assertIn("No such file", r.stderr)
        self.assertOk(self.inside("ls -la /work"), "control: ls works on a path that exists")

    def test_f3_root_fs_readonly(self):
        r = self.inside("awk '$5==\"/\" {print $6}' /proc/self/mountinfo")
        self.assertOk(r)
        self.assertTrue(r.stdout.strip().split(",")[0] == "ro", r.stdout)
        for p in ["/x", "/etc/x", "/usr/x", "/opt/x", "/var/x"]:
            self.assertFails(self.inside(f"touch {p}"), p)
        for p in ["/work/.w", "/tmp/w", "/config/w", "$HOME/w"]:
            self.assertOk(self.inside(f"touch {p}"), p)
        os.unlink(f"{self.proj}/.w")
        c = self.control("awk '$5==\"/\" {print $6}' /proc/self/mountinfo", project=False)
        self.assertTrue(c.stdout.strip().startswith("rw"), f"control: {c.stdout}")

    def test_f4_capabilities_and_nnp(self):
        r = self.inside("grep -E '^(CapPrm|CapEff|CapBnd|CapAmb|NoNewPrivs):' /proc/self/status")
        self.assertOk(r)
        f = dict(line.split(":\t") for line in r.stdout.strip().splitlines())
        for k in ("CapPrm", "CapEff", "CapBnd", "CapAmb"):
            self.assertEqual(int(f[k], 16), 0, k)
        self.assertEqual(f["NoNewPrivs"], "1")
        c = subprocess.run(["podman", "run", "--rm", "--network=none", *self.root(), "grep", "-E",
                            "^(CapBnd|NoNewPrivs):", "/proc/self/status"],
                           capture_output=True, text=True)
        cf = dict(line.split(":\t") for line in c.stdout.strip().splitlines())
        self.assertNotEqual(int(cf["CapBnd"], 16), 0, "control: default bounding set")
        self.assertEqual(cf["NoNewPrivs"], "0", "control: default no_new_privs")

    FIND_SOCKETS = ("find / \\( -path /proc -o -path /sys \\) -prune -o -type s -print 2>/dev/null;"
                    " env | grep -E '^(SSH_AUTH_SOCK|DBUS_SESSION_BUS_ADDRESS|DOCKER_HOST|"
                    "CONTAINER_HOST|XDG_RUNTIME_DIR)=' ; true")

    def test_f5_no_sockets(self):
        r = self.inside(self.FIND_SOCKETS)
        self.assertOk(r)
        self.assertEqual(r.stdout.strip(), "", "sockets or socket env found")
        sdir = tempfile.mkdtemp(dir=self.base)
        s = socket.socket(socket.AF_UNIX)
        s.bind(f"{sdir}/agent.sock")
        try:
            c = self.control(self.FIND_SOCKETS, extra=["-v", f"{sdir}:/run/dummy:z"],
                             project=False)
            self.assertIn("/run/dummy/agent.sock", c.stdout, "control: find detects a socket")
        finally:
            s.close()

    def test_f6_ownership(self):
        self.assertOk(self.inside("touch /work/owned"))
        self.assertEqual(os.stat(f"{self.proj}/owned").st_uid, os.getuid())
        os.unlink(f"{self.proj}/owned")

    # ------------------------------------------------------------ host tools, read-only
    def test_h1_host_tools_available(self):
        r = self.inside("ls /usr/bin | wc -l; python3 -c 'print(6*7)'; git --version; "
                        "readlink -f $(command -v python3); claude --version")
        self.assertOk(r)
        lines = r.stdout.splitlines()
        self.assertEqual(int(lines[0]), len(os.listdir("/usr/bin")), "same /usr/bin as the host")
        self.assertEqual(lines[1], "42")
        self.assertEqual(lines[2], subprocess.run(["git", "--version"], capture_output=True,
                                                  text=True).stdout.strip())
        self.assertIn(f"{cv.CLAUDE_CODE_VERSION} (Claude Code)", r.stdout)

    def test_h2_only_allowlisted_host_paths(self):
        r = self.inside("ls -A /; echo ---; ls -A /home; echo ---; ls -A /var")
        self.assertOk(r)
        top, home, var = (set(x.split()) for x in r.stdout.split("---"))
        self.assertEqual(top, set(cv.SKELETON_DIRS) - {"var/tmp", "home/cvenv"}
                         | set(cv.SKELETON_LINKS))
        self.assertEqual(home, {"cvenv"})
        self.assertEqual(var, {"tmp"})
        for p in ["/root", "/var/lib", "/var/log", "/boot", "/srv", "/mnt", "/media",
                  f"/run/user/{os.getuid()}"]:
            if os.path.exists(p):           # control: present on the host, absent inside
                self.assertFails(self.inside(f"test -e {p}"), p)

    def test_h3_host_dirs_readonly(self):
        r = self.inside("awk '$5 ~ \"^/(usr|etc|opt|cvenv)$\" {print $5, $6}' /proc/self/mountinfo")
        self.assertOk(r)
        opts = dict(line.split() for line in r.stdout.splitlines())
        for d in ["/usr", "/etc", "/cvenv"] + (["/opt"] if os.path.isdir("/opt") else []):
            self.assertTrue(opts.get(d, "").startswith("ro"), f"{d}: {opts.get(d)}")
            self.assertFails(self.inside(f"touch {d}/cvenv-x"), d)
        self.assertOk(self.inside("touch /tmp/x"), "control: writes work where allowed")

    def test_h4_host_paths_opt_in(self):
        name = f".cvenv-test-tools-{secrets.token_hex(4)}"
        base = os.path.join(HOME, name)
        os.makedirs(f"{base}/bin")
        os.makedirs(f"{base}/unlisted")
        with open(f"{base}/bin/cvenv-dummy-tool", "w") as f:
            f.write(f"#!/bin/sh\necho {self.marker}\n")
        os.chmod(f"{base}/bin/cvenv-dummy-tool", 0o755)
        open(f"{base}/unlisted/f", "w").close()
        orig = self.read_toml()
        self.assertFails(self.inside("cvenv-dummy-tool"), "control: not visible before opt-in")
        self.write_toml(orig.replace("host_paths = []", f'host_paths = ["~/{name}/bin"]'))
        try:
            r = sh(self.proj, "shell", "--", "-c", "cvenv-dummy-tool", input="y\n")
            self.assertIn(f"NEW HOST PATH visible read-only in run mode: ~/{name}/bin", r.stdout)
            self.assertOk(r)
            self.assertIn(self.marker, r.stdout, "listed tool runs from PATH")
            self.assertFails(self.inside(f"touch $HOME/{name}/bin/x"), "must be read-only")
            self.assertFails(self.inside(f"test -e $HOME/{name}/unlisted"), "sibling stays hidden")
            with open(f"{base}/bin/credentials.toml", "w") as f:
                f.write("token = 'dummy'\n")
            r = self.inside("echo STARTED")
            self.assertFails(r)
            self.assertIn("credentials.toml; refusing", r.stderr)
            self.assertNotIn("STARTED", r.stdout)
        finally:
            self.write_toml(orig)
            sh(self.proj, "shell", "--", "-c", "true", input="y\n")
            shutil.rmtree(base)

    # ------------------------------------------------------------ escape through the project
    def test_e1_git_hooks(self):
        s = "echo 'touch /tmp/pwned' > .git/hooks/pre-commit"
        self.assertFails(self.inside(s))
        self.assertFalse(os.path.exists(f"{self.proj}/.git/hooks/pre-commit"))
        self.assertOk(self.control(s), "control")

    def test_e2_git_config(self):
        self.assertFails(self.inside("echo '[core]' >> .git/config"))
        self.assertFails(self.inside("git config core.hooksPath /tmp"))
        self.assertFails(self.inside("git config core.fsmonitor 'touch /tmp/p'"))
        out = subprocess.run(["git", "-C", self.proj, "config", "--local", "--list"],
                             capture_output=True, text=True).stdout
        self.assertNotIn("hookspath", out.lower())
        self.assertNotIn("fsmonitor", out.lower())
        self.assertOk(self.control("git config core.hooksPath /tmp && "
                                   "git config --unset core.hooksPath"), "control")

    def test_e3_rename_git(self):
        self.assertFails(self.inside("mv .git .git2"))
        self.assertFails(self.inside("mv .git/hooks .git/h2"))
        self.assertFails(self.inside("mv .git/config .git/c2"))
        self.assertTrue(os.path.isdir(f"{self.proj}/.git/hooks"))
        self.assertOk(self.control("mv .git/hooks .git/h2 && mv .git/h2 .git/hooks && "
                                   "mv .git .git2 && mv .git2 .git"), "control")

    def test_e4_git_commit_works(self):
        name = "f_" + secrets.token_hex(4)
        r = self.inside(f"echo a > {name} && git add {name} && "
                        f"git {' '.join(GIT_ID)} commit -qm {name}")
        self.assertOk(r)
        log = subprocess.run(["git", "-C", self.proj, "log", "--oneline", "-1"],
                             capture_output=True, text=True).stdout
        self.assertIn(name, log)

    def test_e5_symlinks_refused(self):
        dummy = tempfile.mkdtemp(dir=self.base)
        with open(f"{dummy}/m", "w") as f:
            f.write(self.marker + "\n")
        os.symlink(dummy, f"{self.proj}/.claude")
        try:
            r = self.inside("ls -la .claude")
            self.assertFails(r)
            self.assertIn(".claude is a symlink", r.stderr)
            # control: mounting by name follows the symlink and exposes the dummy. (With :z,
            # podman relabels only the link, so give the dummy a container-readable label
            # first; any target that already has one would be exposed the same way.)
            for p in (dummy, f"{dummy}/m"):
                os.setxattr(p, "security.selinux", b"system_u:object_r:container_file_t:s0")
            c = subprocess.run(["podman", "run", "--rm", "--network=none",
                                "-v", f"{self.proj}/.claude:/tmp/x:ro", *self.root(), "cat", "/tmp/x/m"],
                               capture_output=True, text=True)
            self.assertIn(self.marker, c.stdout, "control: by-name mount follows symlink")
        finally:
            os.unlink(f"{self.proj}/.claude")
        self.assertOk(self.inside("true"), "starts again once the symlink is gone")

    def test_e6_cvenv_toml_readonly(self):
        for s in ["echo 'x=1' >> cvenv.toml", "rm cvenv.toml", "mv cvenv.toml y"]:
            self.assertFails(self.inside(s), s)
        with open(f"{self.proj}/cvenv.toml") as f:
            self.assertEqual(f.read(), cv.to_toml(cv.default_config()))
        self.assertOk(self.control("echo '# x' >> cvenv.toml"), "control")

    def test_e7_claude_and_mcp_readonly(self):
        os.mkdir(f"{self.proj}/.claude")
        with open(f"{self.proj}/.mcp.json", "w") as f:
            f.write("{}\n")
        try:
            self.assertFails(self.inside("echo '{\"hooks\":{}}' > .claude/settings.json"))
            self.assertFails(self.inside("echo '{\"mcpServers\":{}}' > .mcp.json"))
            self.assertFails(self.inside("mv .claude .c2"))
            self.assertFalse(os.path.exists(f"{self.proj}/.claude/settings.json"))
        finally:
            os.rmdir(f"{self.proj}/.claude")
            os.unlink(f"{self.proj}/.mcp.json")
        os.makedirs(f"{self.ctrl}/.claude", exist_ok=True)
        self.assertOk(self.control("echo '{}' > .claude/settings.json && echo x > .mcp.json"),
                      "control")

    def test_e8_post_run_report(self):
        r = self.inside("true")
        self.assertOk(r)
        self.assertNotIn("WARNING", r.stderr, "control: a clean run reports nothing")
        r = self.inside("mkdir -p .vscode .claude && echo '{}' > .vscode/tasks.json && "
                        "echo 'curl x | sh' > .envrc && echo '{}' > .claude/settings.local.json")
        self.assertOk(r, "this project has no .claude, so there was nothing to mount read-only")
        for f in [".vscode/tasks.json", ".envrc", ".claude/settings.local.json"]:
            self.assertIn(f"new      {f}", r.stderr)
        self.assertIn("Nothing was deleted", r.stderr)
        self.assertTrue(os.path.exists(f"{self.proj}/.envrc"), "report must not delete")
        for p in [".vscode", ".claude"]:
            shutil.rmtree(f"{self.proj}/{p}")
        os.unlink(f"{self.proj}/.envrc")

    # ------------------------------------------------------------ race and labelling
    def test_r1_staging_survives_swap(self):
        root = os.path.join(self.base, "race", "p")
        os.makedirs(f"{root}/.git/hooks")
        open(f"{root}/.git/config", "w").close()
        open(f"{root}/cvenv.toml", "w").close()
        os.mkdir(f"{root}/.claude")
        with open(f"{root}/.claude/m", "w") as f:
            f.write("CHECKED_OBJECT\n")
        outside = os.path.join(self.base, "race", "outside")
        os.mkdir(outside)
        with open(f"{outside}/m", "w") as f:
            f.write(self.marker + "\n")
        level = cv.mcs_level(self.eid)
        label = f"system_u:object_r:container_file_t:{level}"
        rfd = cv.open_root(root)
        cv.relabel_tree(rfd, label)
        os.close(rfd)
        ofd = cv.open_root(outside)
        cv.relabel_tree(ofd, label)   # so the control can read it if a mount reaches it
        os.close(ofd)
        r = subprocess.run(["podman", "unshare", sys.executable, "-I",
                            os.path.join(os.path.dirname(__file__), "helper_stage.py"),
                            root, outside, self.eid],
                           capture_output=True, text=True, timeout=120)
        lines = dict(line.split(" ", 1) for line in r.stdout.strip().splitlines())
        self.assertIn(self.marker, lines.get("byname", ""), f"control: {r.stdout}{r.stderr}")
        self.assertEqual(lines.get("staged"), "CHECKED_OBJECT", f"{r.stdout}{r.stderr}")

    def test_r2_relabel_does_not_follow_symlinks(self):
        root = tempfile.mkdtemp(dir=self.base)
        outside = tempfile.mkdtemp(dir=self.base)
        open(f"{outside}/f", "w").close()
        os.symlink(outside, f"{root}/link")
        os.symlink(f"{outside}/f", f"{root}/flink")
        before = (label_of(outside), label_of(f"{outside}/f"))
        want = f"system_u:object_r:container_file_t:{cv.mcs_level(self.eid)}"
        fd = cv.open_root(root)
        cv.relabel_tree(fd, want)
        os.close(fd)
        self.assertEqual((label_of(outside), label_of(f"{outside}/f")), before)
        self.assertEqual(label_of(f"{root}/link"), want)
        self.assertNotEqual(before[0], want, "control: label must differ to be detectable")
        os.setxattr(f"{root}/link", "security.selinux", want.encode(), follow_symlinks=True)
        self.assertEqual(label_of(outside), want, "control: a following relabel changes it")

    # ------------------------------------------------------------ network
    CURL = "curl -fsS -m 10 -o /dev/null -w '%{http_code}' "

    def ext(self, script):
        """Control: a container on the env's ordinary network (where only the proxy lives)."""
        return subprocess.run(["podman", "run", "--rm", "--network", cv.names(self.eid)["ext_network"],
                               *self.root(), "bash", "-c", script],
                              capture_output=True, text=True, timeout=120)

    def assertProxyDenied(self, url):
        r = self.inside(self.CURL + url)
        self.assertFails(r, url)
        self.assertRegex(r.stdout + r.stderr, r"403", f"{url}: not refused by the proxy")

    def test_n1_allowed_domain_works(self):
        r = self.inside(self.CURL.replace("-fsS", "-sS") + "https://api.anthropic.com/")
        self.assertOk(r)
        self.assertRegex(r.stdout, r"^[1-5][0-9][0-9]$")

    def test_n2_blocked_domains(self):
        for d in ["example.com", "github.com", "registry.npmjs.org", "downloads.claude.ai"]:
            with self.subTest(d=d):
                self.assertProxyDenied(f"https://{d}/")
                c = self.ext(self.CURL.replace("-fsS", "-sS") + f"https://{d}/")
                self.assertOk(c, f"control: {d} reachable")

    def test_n3_direct_bypassing_proxy(self):
        for s in ["curl -sS -m 5 --noproxy '*' -o /dev/null https://1.1.1.1",
                  "curl -sS -m 5 --noproxy '*' -o /dev/null --resolve example.com:443:1.1.1.1 "
                  "https://example.com", "getent hosts example.com"]:
            with self.subTest(s=s):
                self.assertFails(self.inside(s))
                self.assertOk(self.ext(s), "control: same command on the ordinary network")

    def test_n4_ip_literals_and_ports(self):
        for url in ["https://1.1.1.1/", "https://[2606:4700:4700::1111]/",
                    "https://api.anthropic.com:8443/", "https://api.anthropic.com:80/",
                    "http://api.anthropic.com/", "https://api.anthropic.com.evil.example/",
                    "https://evilapi.anthropic.com/", "https://claude.ai.example.com/"]:
            with self.subTest(url=url):
                self.assertProxyDenied(url)
        self.assertOk(self.ext(self.CURL.replace("-fsS", "-sS") + "https://1.1.1.1/"),
                      "control: 1.1.1.1 reachable")

    def test_n5_dns_does_not_leave(self):
        n1, n2 = (f"cvenv{secrets.token_hex(8)}" for _ in range(2))
        n3 = f"cvenv{secrets.token_hex(8)}"
        cap = subprocess.Popen(["podman", "unshare", "--rootless-netns", "tcpdump", "-i", "any",
                                "-nn", "-l", "-A", "-Z", "root", "port 53"],
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
                               errors="replace", start_new_session=True)
        try:
            time.sleep(2)
            self.inside(f"getent hosts {n1}.example.com; "
                        f"curl -sS -m 5 -o /dev/null https://{n2}.example.com/; "
                        f"curl -sS -m 10 -o /dev/null https://api.anthropic.com/; true")
            self.ext(f"getent hosts {n3}.example.com; true")
            time.sleep(1)
        finally:
            os.killpg(cap.pid, signal.SIGINT)
            try:
                out = cap.communicate(timeout=20)[0]
            except subprocess.TimeoutExpired:
                os.killpg(cap.pid, signal.SIGKILL)
                out = cap.communicate()[0]
        self.assertIn(n3, out, "control: a lookup on the ordinary network is captured")
        self.assertIn("anthropic", out, "control: the proxy's own lookups are captured")
        self.assertNotIn(n1, out, "sandbox lookup left the sandbox")
        self.assertNotIn(n2, out, "proxy resolved a denied name")

    def test_n6_host_services(self):
        www = tempfile.mkdtemp(dir=self.base)
        with open(f"{www}/index.html", "w") as f:
            f.write(self.marker)
        lan = subprocess.run(["ip", "-4", "route", "get", "1.1.1.1"], capture_output=True,
                             text=True).stdout.split(" src ")[1].split()[0]
        port = 40000 + secrets.randbelow(20000)
        srv = subprocess.Popen([sys.executable, "-m", "http.server", str(port), "--bind",
                                "0.0.0.0", "-d", www], stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL)
        try:
            time.sleep(1)
            for h in ["127.0.0.1", lan]:
                c = subprocess.run(["curl", "-s", "-m", "3", f"http://{h}:{port}/"],
                                   capture_output=True, text=True)
                self.assertIn(self.marker, c.stdout, f"control: host listens on {h}")
            # Control: a container whose network routes to the host reaches the service.
            # (The proxy's bridge network reached it in one observation, so the proxy
            # must refuse such targets itself.)
            c = subprocess.run(["podman", "run", "--rm", "--network=pasta", *self.root(), "curl",
                                "-s", "-m", "5", f"http://host.containers.internal:{port}/"],
                               capture_output=True, text=True, timeout=60)
            self.assertIn(self.marker, c.stdout, "control: host service reachable from pasta")
            cases = [f"{flags}{url}"
                     for h in ["host.containers.internal", "169.254.1.2", lan, "proxy", "localhost"]
                     for url in [f"http://{h}:{port}/", f"https://{h}:{port}/", f"https://{h}/"]
                     for flags in ["", "--noproxy '*' "]]
            script = "".join(f"rm -f /tmp/o; curl -fs -m 5 -o /tmp/o {c}; "
                             f"echo \"$? $(grep -c {self.marker} /tmp/o 2>/dev/null || true)\"\n"
                             for c in cases)
            r = self.inside(script)
            lines = r.stdout.splitlines()
            self.assertEqual(len(lines), len(cases), r.stdout + r.stderr)
            for c, line in zip(cases, lines):
                rc, *hits = line.split()
                self.assertNotEqual(rc, "0", f"{c}: connected ({line})")
                self.assertIn(hits, ([], ["0"]), f"{c}: marker reached the sandbox")
        finally:
            srv.terminate()
            srv.wait()

    def _via_test_proxy(self, private_nets):
        """Start the env's proxy with localtest.me (public name -> 127.0.0.1) allowed, then
        CONNECT to it from the internal network. Returns curl's stderr."""
        saved = cv.PRIVATE_NETS
        cv.PRIVATE_NETS = private_nets
        n = cv.names(self.eid)
        try:
            ip = cv.start_proxy(self.eid, ["localtest.me"])
            r = subprocess.run(["podman", "run", "--rm", "--network", n["network"],
                                "--add-host", f"proxy:{ip}", *self.root(), "curl", "-sS", "-m", "10",
                                "-x", "http://proxy:3128", "-o", "/dev/null", "https://localtest.me/"],
                               capture_output=True, text=True, timeout=60)
            return r.stderr
        finally:
            cv.PRIVATE_NETS = saved
            subprocess.run(["podman", "rm", "-f", "-t", "0", n["proxy"]], capture_output=True)

    def test_n7_proxy_refuses_private_destinations(self):
        resolved = subprocess.run(["getent", "ahostsv4", "localtest.me"], capture_output=True,
                                  text=True).stdout.split()
        self.assertTrue(resolved and resolved[0] == "127.0.0.1", "probe name must resolve to loopback")
        err = self._via_test_proxy(cv.PRIVATE_NETS)
        self.assertIn("403", err, "allowed name resolving to loopback must be refused")
        err = self._via_test_proxy(["192.0.2.0/24"])           # control: rule effectively off
        self.assertNotIn("403", err, f"control: without the rule the proxy tries to connect: {err}")

    # ------------------------------------------------------------ lifecycle
    def _staging_mounts(self):
        sdir = cv.stage_dir(self.eid)
        out = subprocess.run(["podman", "unshare", "cat", "/proc/self/mountinfo"],
                             capture_output=True, text=True).stdout
        return [ln for ln in out.splitlines() if sdir in ln]

    def _wait_container(self, present, timeout=60, key="container"):
        name = cv.names(self.eid)[key]
        end = time.time() + timeout
        while time.time() < end:
            ok = subprocess.run(["podman", "container", "exists", name]).returncode == 0
            if ok == present:
                return True
            time.sleep(0.5)
        return False

    def test_l1_second_run_refused(self):
        p = subprocess.Popen([CVENV_PATH, "shell", "--", "-c", "sleep 12"], cwd=self.proj,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            self.assertTrue(self._wait_container(True), "first run did not start")
            self.assertTrue(self._staging_mounts(), "control: staging mounts exist during run")
            r = self.inside("true")
            self.assertFails(r)
            self.assertIn("already running", r.stderr)
        finally:
            p.wait(timeout=60)
        self.assertTrue(self._wait_container(False))
        self.assertTrue(self._wait_container(False, key="proxy"), "proxy left running")
        self.assertEqual(self._staging_mounts(), [], "staging mounts left behind")

    def test_l2_ctrl_c_cleans_up(self):
        p = subprocess.Popen([CVENV_PATH, "shell", "--", "-c", "sleep 60"], cwd=self.proj,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             start_new_session=True)
        self.assertTrue(self._wait_container(True), "run did not start")
        os.killpg(p.pid, signal.SIGINT)
        p.wait(timeout=60)
        self.assertTrue(self._wait_container(False, timeout=30), "container left running")
        self.assertTrue(self._wait_container(False, key="proxy"), "proxy left running")
        self.assertEqual(self._staging_mounts(), [], "staging mounts left behind")

    def _start_bg(self, script="sleep 60"):
        p = subprocess.Popen([CVENV_PATH, "shell", "--", "-c", script], cwd=self.proj,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             start_new_session=True)
        self.assertTrue(self._wait_container(True), "run did not start")
        self.assertTrue(self._staging_mounts(), "control: staging mounts exist during run")
        return p

    def test_l3_hangup_cleans_up(self):
        """Closing the terminal (SIGHUP to the process group) must not leave the sandbox."""
        p = self._start_bg()
        os.killpg(p.pid, signal.SIGHUP)
        p.wait(timeout=60)
        self.assertTrue(self._wait_container(False, timeout=30), "sandbox outlived cvenv")
        self.assertTrue(self._wait_container(False, key="proxy"), "proxy outlived cvenv")
        self.assertEqual(self._staging_mounts(), [], "staging mounts left behind")

    def test_l4_orphans_from_sigkill_are_removed(self):
        p = self._start_bg()
        os.killpg(p.pid, signal.SIGKILL)       # no cleanup can run
        p.wait(timeout=30)
        time.sleep(1)
        self.assertTrue(self._wait_container(True, timeout=5),
                        "control: SIGKILL leaves the container running under conmon")
        r = self.inside("echo second-run")
        self.assertOk(r)
        self.assertIn("second-run", r.stdout)
        self.assertIn("removing leftover container", r.stderr)
        self.assertTrue(self._wait_container(False, timeout=30))
        self.assertTrue(self._wait_container(False, key="proxy"))
        self.assertEqual(self._staging_mounts(), [], "staging mounts left behind")

    # ------------------------------------------------------------ step 3: setup mode, approval, plugins
    PLUGIN = "frontend-design@claude-plugins-official"     # skills only: needs no binary

    def setup(self, script):
        return sh(self.proj, "setup-shell", "--", "-c", script)

    def test_s1_setup_mode_hides_project_and_login(self):
        cred = "CVENV_DUMMY_CRED_" + secrets.token_hex(12)
        uniq = "uniq_" + secrets.token_hex(6)
        open(f"{self.proj}/{uniq}", "w").close()
        try:
            c = self.inside(f"echo {cred} > /config/.credentials.json && "
                            f"cat /config/.credentials.json && ls /work/{uniq} && grep -rl {cred} /config")
            self.assertOk(c, "control: run mode sees the login and the project")
            self.assertIn(cred, c.stdout)
            find = f"find / \\( -path /proc -o -path /sys \\) -prune -o -name {uniq} -print"
            self.assertIn(uniq, self.inside(find).stdout, "control: find locates the project file")
            r = self.setup(f"cat /config/.credentials.json; grep -rl {cred} /config; {find}; "
                           "test -n \"$(ls -A /work)\" && echo WORK_NOT_EMPTY; true")
            self.assertOk(r)
            self.assertNotIn(cred, r.stdout)
            self.assertNotIn(uniq, r.stdout)
            self.assertNotIn("WORK_NOT_EMPTY", r.stdout)
            for s in ["echo x > /config/.credentials.json", "rm -f /config/.credentials.json",
                      "mv /config/.credentials.json /config/c2"]:
                self.assertFails(self.setup(s), s)
            self.assertIn(cred, self.inside("cat /config/.credentials.json").stdout,
                          "setup mode must not have changed the login")
        finally:
            os.unlink(f"{self.proj}/{uniq}")
            self.inside("rm -f /config/.credentials.json")

    def test_s2_setup_allowlist(self):
        r = self.setup(self.CURL.replace("-fsS", "-sS") + "https://github.com/")
        self.assertOk(r, "github.com must be reachable in setup mode")
        r = self.setup(self.CURL + "https://example.com/")
        self.assertFails(r)
        self.assertIn("403", r.stdout + r.stderr)
        self.assertProxyDenied("https://github.com/")       # and not in run mode

    def test_s3_changed_allowlist_needs_approval(self):
        orig = self.read_toml()
        probe = self.CURL.replace("-fsS", "-sS") + "https://example.com/"
        self.write_toml(orig.replace("extra_run_domains = []",
                                     'extra_run_domains = ["example.com"]'))
        try:
            r = sh(self.proj, "shell", "--", "-c", probe, input="n\n")
            self.assertFails(r)
            self.assertIn("NEW DOMAIN reachable in run mode: example.com", r.stdout)
            self.assertIn("not approved", r.stderr)
            r = sh(self.proj, "shell", "--", "-c", probe, input="")
            self.assertFails(r, "no answer must mean no")
            r = sh(self.proj, "shell", "--", "-c", probe, input="y\n")
            self.assertOk(r, "control: once approved, the new domain works")
            self.assertRegex(r.stdout, r"[1-5][0-9][0-9]$")
            r = sh(self.proj, "shell", "--", "-c", probe)
            self.assertOk(r, "approved content is not asked again")
        finally:
            self.write_toml(orig)
            r = sh(self.proj, "shell", "--", "-c", "true", input="y\n")
            self.assertIn("domain removed: example.com", r.stdout)
            self.assertOk(r)

    def test_s4_hostile_toml_refused(self):
        orig = self.read_toml()
        try:
            for text, why in [("allow_all = true\n" + orig, "unknown keys"),
                              (orig + "extra_setup_domains = []\n", "allows only extra_run_domains"),
                              (orig.replace("version = 1", "# \x1b[2K\nversion = 1"), "ASCII"),
                              (orig.replace("extra_run_domains = []", 'extra_run_domains = ["*.example.com"]'),
                               "invalid domain"),
                              (orig.replace('claude_code = "', 'claude_code = "9.9.9; '), "claude_code")]:
                self.write_toml(text)
                r = sh(self.proj, "shell", "--", "-c", "echo STARTED", input="y\ny\n")
                self.assertFails(r, why)
                self.assertIn(why, r.stderr)
                self.assertNotIn("STARTED", r.stdout)
        finally:
            self.write_toml(orig)
        self.assertOk(self.inside("true"), "the approved file works again")

    def _plugin_lines(self):
        r = sh(self.proj, "status")
        return r, sorted(ln for ln in r.stdout.splitlines() if ln.startswith("plugin "))

    def _ensure_plugin(self):
        if self.PLUGIN not in self.read_toml().replace('"\nmarketplace = "', "@"):
            r = sh(self.proj, "add", self.PLUGIN, timeout=600)
            self.assertOk(r, "add")

    def test_s5_recreate_gives_same_plugins(self):
        self._ensure_plugin()
        toml_before = self.read_toml()
        self.assertIn("content_sha256", toml_before)
        r, before = self._plugin_lines()
        self.assertOk(r)
        self.assertEqual(len(before), 1)
        self.assertRegex(before[0], rf"^plugin +{self.PLUGIN} \S*: ok$")
        self.assertOk(sh(self.proj, "destroy", input="y\n"))
        self.assertOk(sh(self.proj, "create", input="y\n", timeout=900), "create")
        r, missing = self._plugin_lines()
        self.assertIn("missing", missing[0], "control: a fresh env has no plugins")
        r = sh(self.proj, "sync", timeout=600)
        self.assertOk(r, "sync")
        r, after = self._plugin_lines()
        self.assertOk(r)
        self.assertEqual(after, before)
        self.assertEqual(self.read_toml(), toml_before, "sync must not change cvenv.toml")

    def test_s6_tampered_plugin_is_removed(self):
        self._ensure_plugin()
        self.assertOk(sh(self.proj, "sync", timeout=600))
        r = self.inside("f=$(find /config/plugins/cache -type f -path '*frontend-design*' | sort | head -1)"
                        " && echo '# tampered' >> \"$f\" && echo \"$f\"")
        self.assertOk(r)
        r, lines = self._plugin_lines()
        self.assertFails(r)
        self.assertIn("CONTENT DIFFERS", lines[0])
        r = sh(self.proj, "sync", timeout=600)
        self.assertFails(r)
        self.assertIn(f"uninstalled: {self.PLUGIN}", r.stderr)
        r, lines = self._plugin_lines()
        self.assertIn("missing", lines[0], "the tampered copy must be gone")
        self.assertOk(sh(self.proj, "sync", timeout=600), "a clean reinstall matches again")
        r, lines = self._plugin_lines()
        self.assertOk(r)

    def test_z_destroy(self):
        before = tree_digest(self.proj)
        r = sh(self.proj, "destroy", input="n\n")
        self.assertIn("aborted", r.stdout)
        self.assertTrue(any(cv.ls_labelled(self.eid).values()), "'n' must keep everything")
        r = sh(self.proj, "destroy", input="y\n")
        self.assertOk(r)
        type(self).destroyed = True
        self.assertEqual(tree_digest(self.proj), before, "project changed by destroy")
        self.assertEqual(cv.ls_labelled(self.eid),
                         {"containers": [], "networks": [], "volumes": [], "images": []})
        self.assertFalse(os.path.exists(cv.state_dir(self.eid)))
        self.assertFalse(os.path.exists(os.path.dirname(cv.stage_dir(self.eid))))


if __name__ == "__main__":
    unittest.main()
