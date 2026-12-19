"""Check out Ath12k source commits before the upstream fetcher resolves moving refs."""

import json
from pathlib import Path
import subprocess


def git(directory, *args):
    subprocess.run(["git", "-C", str(directory), *args], check=True)


sources = json.loads(Path("tools/source-lock.json").read_text())
for name in ("linux", "freebsd"):
    source = sources[name]
    directory = Path("deps") / name
    # An existing checkout is left for the upstream verifier to check.
    if directory.exists():
        continue
    directory.mkdir(parents=True)
    git(directory, "init", "--quiet")
    url = source["url"]
    if url == "https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git":
        # The stable maintainer's mirror supports filtered fetches. Keep the locked commit.
        url = "https://github.com/gregkh/linux.git"
    git(directory, "remote", "add", "origin", url)
    git(directory, "config", "remote.origin.promisor", "true")
    git(directory, "config", "remote.origin.partialclonefilter", "blob:none")
    git(directory, "sparse-checkout", "init", "--cone")
    git(directory, "fetch", "--no-tags", "--depth=1", "--filter=blob:none", "origin", source["commit"])
    git(directory, "checkout", "--detach", "FETCH_HEAD")
