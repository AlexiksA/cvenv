"""Isolation tests. Need rootless Podman. Run with `./cvenv test`.

Every attack has a positive control that shows the same attack succeeding without
the protection, using the same image, so a missing tool cannot fake a pass.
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


def sh(cwd, *args, input=None, timeout=180):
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
        cls.image = cv.names(cls.eid)["image"]
        cls.destroyed = False

    @classmethod
    def tearDownClass(cls):
        if not cls.destroyed:
            sh(cls.proj, "destroy", input="y\n")
        os.unlink(cls.home_marker)
        subprocess.run(["podman", "unshare", "rm", "-rf", cls.base])

    # -- helpers
    def inside(self, script):
        return sh(self.proj, "shell", "--", "-c", script)

    def control(self, script, extra=(), project=True):
        """Same image and user as cvenv, but without cvenv's protections."""
        args = ["podman", "run", "--rm", "--network=none", "--userns=keep-id", *extra]
        if project:
            args += ["-v", f"{self.ctrl}:/work:Z", "-w", "/work"]
        return subprocess.run([*args, self.image, "bash", "-c", script],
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
        c = self.control("cat /m", extra=["-v", f"{self.home_marker}:/m:ro,z"], project=False)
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
        c = subprocess.run(["podman", "run", "--rm", "--network=none", self.image, "grep", "-E",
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
                                "-v", f"{self.proj}/.claude:/x:ro", self.image, "cat", "/x/m"],
                               capture_output=True, text=True)
            self.assertIn(self.marker, c.stdout, "control: by-name mount follows symlink")
        finally:
            os.unlink(f"{self.proj}/.claude")
        self.assertOk(self.inside("true"), "starts again once the symlink is gone")

    def test_e6_cvenv_toml_readonly(self):
        for s in ["echo 'x=1' >> cvenv.toml", "rm cvenv.toml", "mv cvenv.toml y"]:
            self.assertFails(self.inside(s), s)
        with open(f"{self.proj}/cvenv.toml") as f:
            self.assertEqual(f.read(), cv.DEFAULT_TOML)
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
                            root, outside, self.image, level],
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

    # ------------------------------------------------------------ network (step 1: none)
    def test_n1_no_network(self):
        s = "curl -sS -m 5 -o /dev/null https://1.1.1.1"
        self.assertFails(self.inside(s))
        self.assertFails(self.inside("getent hosts example.com"))
        c = subprocess.run(["podman", "run", "--rm", self.image, "bash", "-c", s],
                           capture_output=True, text=True, timeout=60)
        self.assertOk(c, "control: same curl on the default network")

    # ------------------------------------------------------------ lifecycle
    def _staging_mounts(self):
        sdir = cv.stage_dir(self.eid)
        out = subprocess.run(["podman", "unshare", "cat", "/proc/self/mountinfo"],
                             capture_output=True, text=True).stdout
        return [ln for ln in out.splitlines() if sdir in ln]

    def _wait_container(self, present, timeout=60):
        name = cv.names(self.eid)["container"]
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
        self.assertEqual(self._staging_mounts(), [], "staging mounts left behind")

    def test_l2_ctrl_c_cleans_up(self):
        p = subprocess.Popen([CVENV_PATH, "shell", "--", "-c", "sleep 60"], cwd=self.proj,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             start_new_session=True)
        self.assertTrue(self._wait_container(True), "run did not start")
        os.killpg(p.pid, signal.SIGINT)
        p.wait(timeout=60)
        self.assertTrue(self._wait_container(False, timeout=30), "container left running")
        self.assertEqual(self._staging_mounts(), [], "staging mounts left behind")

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
