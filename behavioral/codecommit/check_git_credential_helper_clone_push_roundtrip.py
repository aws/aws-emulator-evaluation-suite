"""git-credential-helper-clone-push-roundtrip."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile

from fidelity_tests_runner import require_tools

from behavioral_harness import tags

CHECK = "git-credential-helper-clone-push-roundtrip"
GROUP = "data-plane"
SERVICES = ["codecommit"]


@tags("axis:happy-path", "concern:data-plane", "dp:native", "plane:data", "cap:c1")
def run(ctx) -> None:
    """The `aws codecommit credential-helper` SigV4 authentication path clones and pushes over the HTTPS transport, and the pushed commit is reported by GetBranch.

    Reference: https://docs.aws.amazon.com/codecommit/latest/userguide/temporary-access.html
    """
    require_tools("git", "aws")
    cc = ctx.client("codecommit")

    repo = ctx.unique_name("sim2real-behav-cchelper-")
    meta = cc.create_repository(repositoryName=repo)["repositoryMetadata"]
    ctx.on_cleanup(lambda: cc.delete_repository(repositoryName=repo))
    cc.put_file(
        repositoryName=repo,
        branchName="main",
        filePath="README.md",
        fileContent=b"seed\n",
        commitMessage="seed",
    )

    target_url, headers = ctx.endpoint_route(meta["cloneUrlHttp"])
    env = dict(ctx.subprocess_env())
    env["GIT_TERMINAL_PROMPT"] = "0"
    # Hermetic git: no user or system config, so no credential helper authenticates for us.
    env["GIT_CONFIG_GLOBAL"] = os.devnull
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    helper = [
        "-c",
        "credential.helper=!aws codecommit credential-helper $@",
        "-c",
        "credential.UseHttpPath=true",
    ]
    if headers:
        helper += ["-c", f"http.extraHeader=Host: {headers['Host']}"]

    work = tempfile.mkdtemp(prefix="sim2real-cchelper-")
    ctx.on_cleanup(lambda: shutil.rmtree(work, ignore_errors=True))
    clone_dir = os.path.join(work, "clone")
    clone = subprocess.run(
        ["git", *helper, "clone", "--quiet", target_url, clone_dir],
        capture_output=True,
        text=True,
        env=env,
        timeout=150,
    )
    assert clone.returncode == 0, (
        f"credential-helper clone exited {clone.returncode}; stderr={clone.stderr[-300:]!r}"
    )

    _g(clone_dir, "config", "user.email", "sim2real@example.com")
    _g(clone_dir, "config", "user.name", "sim2real")
    with open(os.path.join(clone_dir, "helper.txt"), "w") as fh:
        fh.write("pushed via the credential helper\n")
    _g(clone_dir, "add", "-A")
    _g(clone_dir, "commit", "-q", "-m", "credential-helper push")
    head = _g(clone_dir, "rev-parse", "HEAD")
    push = subprocess.run(
        ["git", "-C", clone_dir, *helper, "push", "--quiet", "origin", "main"],
        capture_output=True,
        text=True,
        env=env,
        timeout=180,
    )
    assert push.returncode == 0, (
        f"credential-helper push exited {push.returncode}; stderr={push.stderr[-300:]!r}"
    )
    served = cc.get_branch(repositoryName=repo, branchName="main")["branch"]["commitId"]
    assert served == head, f"GetBranch('main') reports {served!r}; git pushed {head!r}"


def _g(cwd, *args):
    r = subprocess.run(["git", "-C", cwd, *args], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, f"git {' '.join(args)} exited {r.returncode}: {r.stderr[-300:]!r}"
    return r.stdout.strip()


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
