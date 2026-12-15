"""Unit tests: no Podman needed."""
import os
import re
import tempfile
import tomllib
import unittest

from _load import load_cvenv

cv = load_cvenv()


class TestIdentity(unittest.TestCase):
    def test_env_id_stable_and_path_dependent(self):
        a = cv.env_id("/home/u/My Project")
        self.assertEqual(a, cv.env_id("/home/u/My Project"))
        self.assertRegex(a, r"^my-project-[0-9a-f]{10}$")
        self.assertNotEqual(a, cv.env_id("/home/v/My Project"))

    def test_env_id_hostile_name(self):
        self.assertRegex(cv.env_id("/x/$(rm -rf ~);:"), r"^rm-rf-[0-9a-f]{10}$")
        self.assertRegex(cv.env_id("/x/..."), r"^env-[0-9a-f]{10}$")

    def test_mcs_level_valid(self):
        for i in range(2000):
            m = re.fullmatch(r"s0:c(\d+),c(\d+)", cv.mcs_level(f"e{i}"))
            self.assertIsNotNone(m)
            a, b = int(m[1]), int(m[2])
            self.assertTrue(0 <= a < b <= 1023)


class TestCheckRoot(unittest.TestCase):
    HOME = "/home/u"

    def refused(self, p):
        with self.assertRaises(cv.CvenvError):
            cv.check_root(p, home=self.HOME)

    def test_refusals(self):
        for p in ["/", "/home", "/home/u", "/usr", "/usr/src/x", "/etc/foo", "/tmp",
                  "/var/tmp", "/proc/1", "/home/u/.ssh", "/home/u/.config/app",
                  "/home/u/.local/share/x", "/home/u/.claude"]:
            with self.subTest(p=p):
                self.refused(p)

    def test_not_normalised(self):
        self.refused("/home/u/a/../b")
        self.refused("relative/path")

    def test_accepted(self):
        for p in ["/home/u/proj", "/home/u/code/a b", "/tmp/x", "/mnt/data/p"]:
            with self.subTest(p=p):
                cv.check_root(p, home=self.HOME)


class TestProtectedPaths(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name
        os.makedirs(f"{self.root}/.git/hooks")
        open(f"{self.root}/.git/config", "w").close()
        open(f"{self.root}/cvenv.toml", "w").close()
        self.outside = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.tmp.cleanup()
        self.outside.cleanup()

    def collect(self):
        fd = cv.open_root(self.root)
        try:
            got = cv.collect_protected(fd)
            for f in got.values():
                os.close(f)
            return set(got)
        finally:
            os.close(fd)

    def assertRefused(self, pattern):
        with self.assertRaisesRegex(cv.CvenvError, pattern):
            self.collect()

    def test_ok_minimal(self):
        self.assertEqual(self.collect(), {"git", "hooks", "gitconfig", "toml"})

    def test_ok_full(self):
        os.mkdir(f"{self.root}/.claude")
        open(f"{self.root}/.mcp.json", "w").close()
        self.assertEqual(self.collect(),
                         {"git", "hooks", "gitconfig", "toml", "claude", "mcp"})

    def test_no_git_ok(self):
        import shutil
        shutil.rmtree(f"{self.root}/.git")
        self.assertEqual(self.collect(), {"toml"})

    def test_symlink_claude(self):
        os.symlink(self.outside.name, f"{self.root}/.claude")
        self.assertRefused(r"\.claude is a symlink")

    def test_symlink_mcp(self):
        os.symlink("/etc/passwd", f"{self.root}/.mcp.json")
        self.assertRefused(r"\.mcp\.json is a symlink")

    def test_symlink_hooks(self):
        os.rmdir(f"{self.root}/.git/hooks")
        os.symlink(self.outside.name, f"{self.root}/.git/hooks")
        self.assertRefused(r"\.git/hooks is a symlink")

    def test_symlink_git_parent(self):
        import shutil
        shutil.move(f"{self.root}/.git", f"{self.outside.name}/realgit")
        os.symlink(f"{self.outside.name}/realgit", f"{self.root}/.git")
        self.assertRefused(r"\.git is a symlink")

    def test_symlink_toml(self):
        os.unlink(f"{self.root}/cvenv.toml")
        os.symlink("/etc/passwd", f"{self.root}/cvenv.toml")
        self.assertRefused(r"cvenv\.toml is a symlink")

    def test_git_file_refused(self):
        import shutil
        shutil.rmtree(f"{self.root}/.git")
        with open(f"{self.root}/.git", "w") as f:
            f.write("gitdir: /elsewhere\n")
        self.assertRefused(r"\.git is not a directory")

    def test_submodules_refused(self):
        open(f"{self.root}/.gitmodules", "w").close()
        self.assertRefused("submodules")

    def test_missing_toml(self):
        os.unlink(f"{self.root}/cvenv.toml")
        self.assertRefused(r"cvenv\.toml is missing")

    def test_missing_hooks(self):
        os.rmdir(f"{self.root}/.git/hooks")
        self.assertRefused(r"\.git/hooks is missing")

    def test_wrong_kind(self):
        open(f"{self.root}/.claude", "w").close()
        self.assertRefused(r"\.claude must be a directory")

    def test_root_symlink_refused(self):
        link = f"{self.outside.name}/link"
        os.symlink(self.root, link)
        with self.assertRaises(OSError):
            cv.open_root(link)


class TestNetwork(unittest.TestCase):
    def test_domains_valid(self):
        for d in ["api.anthropic.com", "claude.ai", "a-b.example.co"]:
            self.assertEqual(cv.validate_domain(d), d)

    def test_domains_rejected(self):
        for d in ["*.anthropic.com", ".claude.ai", "1.2.3.4", "claude.ai:443", "https://claude.ai",
                  "Claude.AI", "claude.ai ", "claude ai", "", "localhost", "a..b.com",
                  "-a.com", "claude.ai\nhttp_access allow all", "x" * 64 + ".com", None]:
            with self.subTest(d=d), self.assertRaises(cv.CvenvError):
                cv.validate_domain(d)

    def test_squid_conf(self):
        c = cv.squid_conf(cv.RUN_DOMAINS)
        self.assertIn("acl allowed dstdomain -n api.anthropic.com platform.claude.com claude.ai", c)
        rules = [ln for ln in c.splitlines() if ln.startswith("http_access")]
        self.assertEqual(rules[-1], "http_access deny all")
        self.assertEqual([r for r in rules if " allow " in r], ["http_access allow CONNECT allowed"])
        self.assertNotIn("github.com", c)
        self.assertIn("acl ip_literal dstdom_regex -n ^[0-9.]+$ ^\\[ :", c)
        with self.assertRaises(cv.CvenvError):
            cv.squid_conf(["claude.ai", "evil.com\nhttp_access allow all"])


class TestRunArgs(unittest.TestCase):
    def args(self):
        staged = {n: f"/stage/{n}" for n in ["root", "git", "hooks", "gitconfig", "toml",
                                             "claude", "mcp"]}
        return cv.run_args("p-0123456789", staged, ["bash"], False, "10.89.0.2")

    def test_required_flags(self):
        a = self.args()
        for flag in ["--userns=keep-id", "--cap-drop=all", "--security-opt=no-new-privileges",
                     "--read-only", "--rm", "--network=cvenv-p-0123456789-int",
                     "--pids-limit=2048", "--memory=8g"]:
            self.assertIn(flag, a)

    def test_forbidden_flags(self):
        joined = " ".join(self.args())
        for bad in ["--privileged", "--network=host", "label=disable", "--cap-add",
                    "podman.sock", "docker.sock", "SSH_AUTH_SOCK", os.path.expanduser("~") + ":"]:
            self.assertNotIn(bad, joined)

    def test_protected_mounts_readonly(self):
        a = self.args()
        vols = [a[i + 1] for i, x in enumerate(a) if x == "-v"]
        for dest in [".git/hooks", ".git/config", ".claude", ".mcp.json", "cvenv.toml"]:
            self.assertTrue(any(v.endswith(f":/work/{dest}:ro") for v in vols), dest)
        self.assertIn("/stage/git:/work/.git", vols)
        self.assertIn("/stage/root:/work", vols)
        # .git must be mounted before its read-only children
        idx = {v.split(":")[1]: i for i, v in enumerate(vols)}
        self.assertLess(idx["/work/.git"], idx["/work/.git/hooks"])

    def test_proxy_env(self):
        a = self.args()
        self.assertIn("HTTPS_PROXY=http://proxy:3128", a)
        self.assertIn("proxy:10.89.0.2", a)
        self.assertIn("--dns=none", a)

    def test_proxy_ip_checked(self):
        for bad in ["8.8.8.8", "127.0.0.1", "::1", "10.0.0.1; rm", "fd00::1", ""]:
            with self.assertRaises((cv.CvenvError, ValueError)):
                cv.check_proxy_ip(bad)
        self.assertEqual(cv.check_proxy_ip("10.89.0.2"), "10.89.0.2")

    def test_default_toml_parses(self):
        self.assertEqual(tomllib.loads(cv.DEFAULT_TOML)["version"], 1)


if __name__ == "__main__":
    unittest.main()
