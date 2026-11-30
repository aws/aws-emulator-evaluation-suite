"""git-push-annotated-tag-visible-via-api."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import time
from urllib.parse import quote

from fidelity_tests_runner import require_tools

from behavioral_harness import tags

CHECK = "git-push-annotated-tag-visible-via-api"
GROUP = "data-plane"
SERVICES = ["codecommit"]


@tags("axis:happy-path", "concern:data-plane", "dp:native", "plane:data", "cap:c1")
def run(ctx) -> None:
    """A tag pushed over git (the only way to create one, since no CodeCommit API makes a
    tag) resolves as a commit specifier through the API: GetFile at the tag returns the
    tagged commit's content and reports the tagged commit's id.
    """
    require_tools("git")
    cc = ctx.client("codecommit")
    iam = ctx.client("iam")

    repo = ctx.unique_name("sim2real-behav-cctag-")
    meta = cc.create_repository(repositoryName=repo)["repositoryMetadata"]
    ctx.on_cleanup(lambda: cc.delete_repository(repositoryName=repo))
    cc.put_file(
        repositoryName=repo,
        branchName="main",
        filePath="README.md",
        fileContent=b"seed\n",
        commitMessage="seed",
    )

    cred = _mint(ctx, iam, meta["Arn"], "cctag")
    target_url, headers = ctx.endpoint_route(meta["cloneUrlHttp"])
    env = dict(ctx.subprocess_env())
    env["GIT_TERMINAL_PROMPT"] = "0"
    # Hermetic git: no user or system config, so no credential helper authenticates for us.
    env["GIT_CONFIG_GLOBAL"] = os.devnull
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    if headers:
        env.update(
            GIT_CONFIG_COUNT="1",
            GIT_CONFIG_KEY_0="http.extraHeader",
            GIT_CONFIG_VALUE_0=f"Host: {headers['Host']}",
        )
    scheme, sep, rest = target_url.partition("://")
    authed = (
        f"{scheme}{sep}{quote(cred['ServiceUserName'], safe='')}:"
        f"{quote(cred['ServicePassword'], safe='')}@{rest}"
    )
    work = tempfile.mkdtemp(prefix="sim2real-cctag-")
    ctx.on_cleanup(lambda: shutil.rmtree(work, ignore_errors=True))
    clone_dir = os.path.join(work, "clone")
    clone = _retry_git(
        lambda: subprocess.run(
            ["git", "clone", "--quiet", authed, clone_dir],
            capture_output=True,
            text=True,
            env=env,
            timeout=120,
        ),
        between=lambda: shutil.rmtree(clone_dir, ignore_errors=True),
        timeout_s=150.0,
    )
    assert clone.returncode == 0, f"clone exited {clone.returncode}; stderr={clone.stderr[-300:]!r}"

    _g(clone_dir, "config", "user.email", "sim2real@example.com")
    _g(clone_dir, "config", "user.name", "sim2real")
    with open(os.path.join(clone_dir, "tagged.txt"), "w") as fh:
        fh.write("content at the tag\n")
    _g(clone_dir, "add", "-A")
    _g(clone_dir, "commit", "-q", "-m", "commit to tag")
    pmain = subprocess.run(
        ["git", "-C", clone_dir, "push", "--quiet", "origin", "main"],
        capture_output=True,
        text=True,
        env=env,
        timeout=180,
    )
    assert pmain.returncode == 0, (
        f"push main exited {pmain.returncode}; stderr={pmain.stderr[-300:]!r}"
    )
    tagged_head = _g(clone_dir, "rev-parse", "HEAD")
    tag_name = ctx.unique_name("sim2real-behav-tag-")
    _g(clone_dir, "tag", "-a", tag_name, "-m", "annotated")
    push = subprocess.run(
        ["git", "-C", clone_dir, "push", "--quiet", "origin", f"refs/tags/{tag_name}"],
        capture_output=True,
        text=True,
        env=env,
        timeout=180,
    )
    assert push.returncode == 0, f"tag push exited {push.returncode}; stderr={push.stderr[-300:]!r}"

    # The API resolves the tag name as a commit specifier.
    got = cc.get_file(repositoryName=repo, commitSpecifier=tag_name, filePath="tagged.txt")
    assert got["fileContent"] == b"content at the tag\n", (
        f"GetFile at tag returned {got['fileContent']!r}, not the tagged content"
    )
    assert got["commitId"] == tagged_head, (
        f"GetFile at tag resolved to commit {got['commitId']!r}; the tag points at {tagged_head!r}"
    )


def _mint(ctx, iam, repo_arn, slug):
    user = ctx.unique_name(f"sim2real-behav-{slug}-u-")
    iam.create_user(UserName=user)
    ctx.on_cleanup(lambda: iam.delete_user(UserName=user))
    iam.put_user_policy(
        UserName=user,
        PolicyName="codecommit-git-access",
        PolicyDocument=(
            '{"Version":"2012-10-17","Statement":[{"Effect":"Allow",'
            '"Action":["codecommit:GitPull","codecommit:GitPush"],'
            f'"Resource":"{repo_arn}"}}]}}'
        ),
    )
    ctx.on_cleanup(
        lambda: iam.delete_user_policy(UserName=user, PolicyName="codecommit-git-access")
    )
    cred = iam.create_service_specific_credential(
        UserName=user, ServiceName="codecommit.amazonaws.com"
    )["ServiceSpecificCredential"]
    ctx.on_cleanup(
        lambda: iam.delete_service_specific_credential(
            UserName=user, ServiceSpecificCredentialId=cred["ServiceSpecificCredentialId"]
        )
    )
    return cred


def _g(cwd, *args):
    r = subprocess.run(["git", "-C", cwd, *args], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, f"git {' '.join(args)} exited {r.returncode}: {r.stderr[-300:]!r}"
    return r.stdout.strip()


def _retry_git(attempt, *, between, timeout_s: float, interval_s: float = 5.0):
    """Retry a git subprocess until it exits 0 or the window closes (IAM credential propagation)."""
    deadline = time.monotonic() + timeout_s
    result = attempt()
    while result.returncode != 0 and time.monotonic() < deadline:
        between()
        time.sleep(interval_s)
        result = attempt()
    return result


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
