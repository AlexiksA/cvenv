"""Run under `podman unshare`. Stages a project, then swaps .claude for a symlink to
an outside dummy dir, then mounts both by name (control) and by staging path.
Prints one line per mount: '<label> <file content or error>'."""
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _load import load_cvenv  # noqa: E402

cv = load_cvenv()
root, outside, eid = sys.argv[1:4]
label_level = cv.mcs_level(eid)

root_fd = cv.open_root(root)
fds = cv.collect_protected(root_fd)
sdir = os.path.join(os.path.dirname(root), "stage")
os.makedirs(sdir, mode=0o700, exist_ok=True)
staged = cv.stage(sdir, {"claude": fds["claude"]})
try:
    # attacker swaps after the check
    os.rename(f"{root}/.claude", f"{root}/.claude.moved")
    os.symlink(outside, f"{root}/.claude")

    def cat(label, src):
        r = subprocess.run(["podman", "run", "--rm", "--network=none", "--userns=keep-id",
                            f"--security-opt=label=level:{label_level}",
                            "-v", f"{src}:/tmp/x:ro", *cv.host_root_args(eid),
                            *cv.rootfs_tail(eid), "cat", "/tmp/x/m"],
                           capture_output=True, text=True)
        print(label, (r.stdout.strip() or r.stderr.strip()).replace("\n", " "))

    cat("byname", f"{root}/.claude")
    cat("staged", staged["claude"])
finally:
    cv.unstage(sdir)
    os.unlink(f"{root}/.claude")
    os.rename(f"{root}/.claude.moved", f"{root}/.claude")
