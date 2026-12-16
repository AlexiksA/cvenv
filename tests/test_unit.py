"""Unit tests: no Podman needed."""
import contextlib
import io
import os
import re
import tempfile
import tomllib
import unittest
import unittest.mock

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
        self.assertEqual(cv.parse_config(cv.to_toml(cv.default_config())), cv.default_config())


H = "ab" * 32
GOOD = f"""version = 1
claude_code = "2.1.348"

[network]
extra_run_domains = ["index.crates.io"]

[[plugin]]
name = "frontend-design"
marketplace = "claude-plugins-official"
source = "anthropics/claude-plugins-official"
ref = "main"
content_sha256 = "{H}"
"""


class TestConfig(unittest.TestCase):
    def bad(self, text, pattern):
        with self.assertRaisesRegex(cv.CvenvError, pattern):
            cv.parse_config(text)

    def test_good(self):
        c = cv.parse_config(GOOD)
        self.assertEqual(c["extra_run_domains"], ["index.crates.io"])
        self.assertEqual(c["plugins"][0]["content_sha256"], H)

    def test_round_trip(self):
        c = cv.parse_config(GOOD)
        c["plugins"].append(dict(c["plugins"][0], name="x-y.z_1"))
        c["plugins"].append({"name": "p", "marketplace": "third", "source": "Org/Repo.git-x",
                             "ref": "v1.2/rc", "content_sha256": "0" * 64})
        c["extra_run_domains"].append("static.crates.io")
        self.assertEqual(cv.parse_config(cv.to_toml(c)), c)

    def test_unknown_keys(self):
        self.bad("allow_all = true\n" + GOOD, "unknown keys")
        self.bad(GOOD.replace("[network]", "[network]\nextra_setup_domains = []"),
                 "only extra_run_domains")
        self.bad(GOOD.replace('ref = "main"', 'ref = "main"\npostinstall = "x"'), "exactly the keys")
        self.bad(GOOD.replace("version = 1", "version = 1\n[network2]"), "unknown keys")

    def test_version_and_claude_code(self):
        self.bad(GOOD.replace("version = 1", "version = 2"), "version must be 1")
        self.bad(GOOD.replace("version = 1", "version = true"), "version must be 1")
        self.bad(GOOD.replace("version = 1\n", ""), "version must be 1")
        for v in ["latest", "2.1", "2.1.348; rm -rf /", "2.1.348 ", ""]:
            self.bad(GOOD.replace('"2.1.348"', f'"{v}"'), "claude_code")

    def test_domains(self):
        for d in ["*.crates.io", "1.2.3.4", "crates.io:443", "https://crates.io", "CRATES.io"]:
            self.bad(GOOD.replace('"index.crates.io"', f'"{d}"'), "invalid domain")
        self.bad(GOOD.replace('["index.crates.io"]', '["a.io", "a.io"]'), "duplicate domain")
        self.bad(GOOD.replace('["index.crates.io"]', '"a.io"'), "must be a list")

    def test_plugin_fields(self):
        self.bad(GOOD.replace('content_sha256 = "' + H + '"\n', ""), "exactly the keys")
        self.bad(GOOD.replace(H, H[:-1]), "64 hex")
        self.bad(GOOD.replace('ref = "main"', 'ref = "../main"'), "invalid ref")
        self.bad(GOOD.replace('ref = "main"', 'ref = "-c core.x=y"'), "invalid ref")
        self.bad(GOOD.replace('name = "frontend-design"', 'name = "A b"'), "invalid plugin name")
        self.bad(GOOD.replace("anthropics/claude-plugins-official", "https://x/y"), "")

    def test_reserved_marketplace(self):
        self.bad(GOOD.replace('source = "anthropics/claude-plugins-official"',
                              'source = "evil/claude-plugins-official"'), "reserved")
        self.bad(GOOD.replace('ref = "main"', 'ref = "' + "a" * 40 + '"'), "cannot be pinned")

    def test_marketplace_consistency(self):
        two = GOOD + GOOD[GOOD.index("[[plugin]]"):].replace("frontend-design", "other")
        cv.parse_config(two)
        self.bad(two.replace('ref = "main"', 'ref = "v1"', 1), "disagree")
        self.bad(GOOD + GOOD[GOOD.index("[[plugin]]"):], "duplicate plugin")

    def test_only_printable_ascii(self):
        for c in ["\x1b[2K", "\r", "\u202e", "\u00e9", "\x00"]:
            self.bad(GOOD.replace("version = 1", f"# {c}\nversion = 1"), "printable ASCII")

    def test_security_summary(self):
        old = cv.parse_config(GOOD)
        new = cv.parse_config(GOOD.replace('["index.crates.io"]', '["index.crates.io", "evil.com"]')
                              .replace(H, "cd" * 32))
        lines = "\n".join(cv.security_summary(old, new))
        self.assertIn("NEW DOMAIN reachable in run mode: evil.com", lines)
        self.assertIn("PLUGIN CHANGED frontend-design@claude-plugins-official", lines)
        self.assertIn("NEW PLUGIN", "\n".join(cv.security_summary(None, old)))


class TestHostPaths(unittest.TestCase):
    def test_valid(self):
        for p in ["~/.cargo/bin", "~/.rustup", "~/.local/bin", "~/tools/go/bin", "~/.nvm/versions"]:
            self.assertEqual(cv.validate_host_path(p), p)

    def test_rejected(self):
        for p in ["~", "~/", "/usr/bin", "~/../etc", "~/a/../b", "~/./a", "~/.ssh", "~/.ssh/x",
                  "~/.config/gh", "~/.local", "~/.local/share/x", "~/.aws", "~/.netrc", "~/ a",
                  "$HOME/.cargo", "~/.cargo/bin\n", "~/.cache/pip", "~//x", None]:
            with self.subTest(p=p), self.assertRaises(cv.CvenvError):
                cv.validate_host_path(p)

    def test_in_config(self):
        cfg = cv.parse_config(GOOD.replace('claude_code = "2.1.348"',
                                           'claude_code = "2.1.348"\nhost_paths = ["~/.cargo/bin"]'))
        self.assertEqual(cfg["host_paths"], ["~/.cargo/bin"])
        self.assertEqual(cv.parse_config(cv.to_toml(cfg)), cfg)
        bad = GOOD.replace('claude_code = "2.1.348"',
                           'claude_code = "2.1.348"\nhost_paths = ["~/t", "~/t/bin"]')
        with self.assertRaisesRegex(cv.CvenvError, "inside"):
            cv.parse_config(bad)
        self.assertIn("NEW HOST PATH visible read-only in run mode: ~/.cargo/bin",
                      cv.security_summary(cv.parse_config(GOOD), cfg))

    def test_args(self):
        a = cv.host_path_args(["~/.cargo/bin", "~/.rustup"])
        home = os.path.realpath(os.path.expanduser("~"))
        self.assertIn(f"{home}/.cargo/bin:/home/cvenv/.cargo/bin:ro", a)
        self.assertIn(f"{home}/.rustup:/home/cvenv/.rustup:ro", a)
        self.assertTrue(a[-1].startswith("PATH=/home/cvenv/.cargo/bin:/cvenv:"))


class TestSnapshot(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = os.path.realpath(self.tmp.name)
        os.makedirs(f"{self.root}/.git/hooks")
        open(f"{self.root}/.git/config", "w").close()
        self.outside = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.tmp.cleanup()
        self.outside.cleanup()

    def changes(self, mutate):
        before = cv.snapshot(self.root)
        mutate()
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            changed = cv.report_changes(before, cv.snapshot(self.root))
        return changed, err.getvalue()

    def test_no_change(self):
        self.assertEqual(self.changes(lambda: None), (False, ""))

    def test_new_and_changed(self):
        def m():
            os.makedirs(f"{self.root}/.claude")
            with open(f"{self.root}/.claude/settings.json", "w") as f:
                f.write("{}")
            with open(f"{self.root}/.envrc", "w") as f:
                f.write("x")
            with open(f"{self.root}/.git/config", "w") as f:
                f.write("[core]")
            with open(f"{self.root}/README", "w") as f:       # not watched
                f.write("x")
        changed, out = self.changes(m)
        self.assertTrue(changed)
        self.assertIn("new      .claude/settings.json", out)
        self.assertIn("new      .envrc", out)
        self.assertIn("changed  .git/config", out)
        self.assertNotIn("README", out)

    def test_exec_bit_and_symlink_not_followed(self):
        with open(f"{self.outside.name}/target", "w") as f:
            f.write("a")
        os.symlink(self.outside.name, f"{self.root}/.vscode")
        before = cv.snapshot(self.root)
        self.assertEqual(before[".vscode"], f"symlink -> {self.outside.name}")
        with open(f"{self.outside.name}/target", "w") as f:
            f.write("b")                                  # outside the project: not read
        self.assertEqual(cv.snapshot(self.root), before)
        changed, out = self.changes(lambda: os.chmod(f"{self.root}/.git/config", 0o755))
        self.assertIn("changed  .git/config", out)

    def test_new_git_dir(self):
        import shutil
        shutil.rmtree(f"{self.root}/.git")
        changed, out = self.changes(lambda: os.makedirs(f"{self.root}/.git/hooks"))
        self.assertIn("new      .git\n", out)
        self.assertIn("new      .git/hooks", out)


class TestProjectToml(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = os.path.realpath(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_read_refuses_symlink(self):
        os.symlink("/etc/passwd", f"{self.root}/cvenv.toml")
        with self.assertRaisesRegex(cv.CvenvError, "symlink"):
            cv.read_project_toml(self.root)

    def test_read_missing(self):
        self.assertIsNone(cv.read_project_toml(self.root))

    def test_write_replaces_symlink_not_target(self):
        target = f"{self.root}/target"
        with open(target, "w") as f:
            f.write("keep")
        os.symlink(target, f"{self.root}/cvenv.toml")
        cv.write_project_toml(self.root, "version = 1\n")
        with open(target) as f:
            self.assertEqual(f.read(), "keep")
        self.assertFalse(os.path.islink(f"{self.root}/cvenv.toml"))
        self.assertEqual(os.listdir(self.root).count("cvenv.toml"), 1)
        self.assertEqual(len(os.listdir(self.root)), 2, "temp file left behind")


class TestApproval(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.env = unittest.mock.patch.dict(os.environ, {"XDG_DATA_HOME": self.tmp.name})
        self.env.start()

    def tearDown(self):
        self.env.stop()
        self.tmp.cleanup()

    def run_ensure(self, text, answer):
        with unittest.mock.patch("builtins.input", return_value=answer) as inp, \
                contextlib.redirect_stdout(io.StringIO()) as out:
            try:
                cv.ensure_approved("e-1", text, cv.parse_config(text))
                ok = True
            except cv.CvenvError:
                ok = False
        return ok, inp.called, out.getvalue()

    def test_flow(self):
        self.assertEqual(self.run_ensure(GOOD, "n")[:2], (False, True))
        self.assertIsNone(cv.approved_text("e-1"))
        self.assertEqual(self.run_ensure(GOOD, "y")[:2], (True, True))
        self.assertEqual(self.run_ensure(GOOD, "n")[:2], (True, False), "unchanged: no prompt")
        changed = GOOD.replace('["index.crates.io"]', '["index.crates.io", "evil.com"]')
        ok, asked, out = self.run_ensure(changed, "")
        self.assertEqual((ok, asked), (False, True))
        self.assertIn("NEW DOMAIN reachable in run mode: evil.com", out)
        self.assertIn('+extra_run_domains = ["index.crates.io", "evil.com"]', out)


class TestPlugins(unittest.TestCase):
    P = {"name": "a", "marketplace": "m", "source": "o/r", "ref": "main", "content_sha256": H}

    def state(self, mkts=None, plugins=()):
        return {"marketplaces": mkts or {},
                "plugins": {p: {"version": "1", "hash": H} for p in plugins}}

    def test_fresh_env(self):
        acts = cv.plan_actions(self.state(), [self.P])
        self.assertEqual(acts, [["claude", "plugin", "marketplace", "add", "o/r#main"],
                                ["claude", "plugin", "install", "a@m"]])

    def test_in_sync(self):
        m = {"m": {"kind": "github", "repo": "o/r", "ref": "main", "branch": "main"}}
        self.assertEqual(cv.plan_actions(self.state(m, ["a@m", "x@builtin"]), [self.P]), [])

    def test_removes_extra_and_repins(self):
        m = {"m": {"kind": "github", "repo": "o/r", "ref": "dev", "branch": "dev"},
             "z": {"kind": "github", "repo": "z/z", "ref": "", "branch": "main"}}
        acts = cv.plan_actions(self.state(m, ["a@m", "b@z"]), [self.P])
        self.assertIn(["claude", "plugin", "marketplace", "remove", "m"], acts)
        self.assertIn(["claude", "plugin", "marketplace", "remove", "z"], acts)
        self.assertIn(["claude", "plugin", "marketplace", "add", "o/r#main"], acts)
        self.assertIn(["claude", "plugin", "install", "a@m"], acts)
        self.assertNotIn(["claude", "plugin", "uninstall", "b@z"], acts, "removed with marketplace")

    def test_parse_probe(self):
        good = 'N{"marketplaces": {"m": {"kind": "github", "repo": "o/r", "ref": "", ' \
               '"branch": "main"}}, "plugins": {"a@m": {"version": "1", "hash": "' + H + '"}}}'
        self.assertIn("a@m", cv.parse_probe("noise\n" + good, "N")["plugins"])
        for bad in ["", "noise", good + "\n" + good, good.replace("a@m", "a b@m"),
                    good.replace('"plugins"', '"plugin"'), "N[]"]:
            with self.subTest(bad=bad[:30]), self.assertRaises(cv.CvenvError):
                cv.parse_probe(bad, "N")


if __name__ == "__main__":
    unittest.main()
