"""git-push-deleting-the-default-branch-rejected."""
from __future__ import annotations

import base64
import json
import os
import re
import shutil
import subprocess
import tempfile
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "git-push-deleting-the-default-branch-rejected"
GROUP = "state"
SERVICES = ["codecommit"]

_GIT_TIMEOUT_S = 120


@tags("axis:rejection", "concern:negative-classes", "concern:data-plane", "dp:native", "plane:data", "cap:c1")
def run(ctx) -> None:
    """A git push over HTTPS that deletes the repository's default branch is refused and the branch
    keeps its tip, while deleting another branch the same way succeeds; once UpdateDefaultBranch
    names a different branch, the identical delete push removes the former default.

    Reference: https://docs.aws.amazon.com/codecommit/latest/userguide/how-to-delete-branch.html
    """
    from fidelity_tests_runner import require_tools

    require_tools("git")
    cc = ctx.client("codecommit")
    iam = ctx.client("iam")

    repo = ctx.unique_name("sim2real-behav-ccdef-")
    made = cc.create_repository(repositoryName=repo, tags={"sim2real": "ccdef"})
    ctx.on_cleanup(_teardown(lambda: cc.delete_repository(repositoryName=repo),
                             "RepositoryDoesNotExistException"))
    meta = made["repositoryMetadata"]
    first = cc.put_file(repositoryName=repo, branchName="trunk", filePath="notes.txt",
                        fileContent=b"first commit on trunk\n",
                        commitMessage="start trunk")["commitId"]
    assert re.fullmatch(r"[0-9a-f]{40}", first), f"PutFile commitId {first!r} is not 40 hex"
    default = cc.get_repository(repositoryName=repo)["repositoryMetadata"].get("defaultBranch")
    assert default == "trunk", f"the first commit's branch should be the default; got {default!r}"
    cc.create_branch(repositoryName=repo, branchName="scratch", commitId=first)
    cc.create_branch(repositoryName=repo, branchName="successor", commitId=first)

    user, password = _git_identity(ctx, iam, meta["Arn"])
    env = _git_env(ctx, meta["cloneUrlHttp"], user, password)
    url, _ = ctx.endpoint_route(meta["cloneUrlHttp"])
    work = tempfile.mkdtemp(prefix="sim2real-ccdef-")
    ctx.on_cleanup(lambda: shutil.rmtree(work, ignore_errors=True))
    local = os.path.join(work, "wc")
    _clone_when_usable(url, local, env)

    # Positive control: a branch that is not the default is deleted by a git push.
    gone = _push(local, env, ":refs/heads/scratch")
    assert gone.returncode == 0, (
        f"deleting the non-default branch over git exited {gone.returncode}; "
        f"stderr={gone.stderr[-400:]!r}"
    )
    got = _error(lambda: cc.get_branch(repositoryName=repo, branchName="scratch"))
    assert got == ("BranchDoesNotExistException", ""), f"GetBranch(scratch) answered {got!r}"

    # Break: the same delete names the default branch.
    refused = _push(local, env, ":refs/heads/trunk")
    assert refused.returncode != 0, (
        f"a git push deleting the default branch was accepted; stderr={refused.stderr[-400:]!r}"
    )
    said = _remote_lines(refused.stderr)
    assert said == ["remote: error: refusing to delete the current default branch 'refs/heads/trunk'."], (
        f"the server's answer to deleting the default branch was {said!r}; "
        f"stderr={refused.stderr[-400:]!r}"
    )
    tip = cc.get_branch(repositoryName=repo, branchName="trunk")["branch"]["commitId"]
    assert tip == first, f"trunk is at {tip!r} after the refused delete; it was {first!r}"

    # Restore: another branch becomes the default, and the identical push now deletes trunk.
    cc.update_default_branch(repositoryName=repo, defaultBranchName="successor")
    now = cc.get_repository(repositoryName=repo)["repositoryMetadata"].get("defaultBranch")
    assert now == "successor", f"UpdateDefaultBranch left the default at {now!r}"
    again = _push(local, env, ":refs/heads/trunk")
    assert again.returncode == 0, (
        f"deleting trunk after it stopped being the default exited {again.returncode}; "
        f"stderr={again.stderr[-400:]!r}"
    )
    got = _error(lambda: cc.get_branch(repositoryName=repo, branchName="trunk"))
    assert got == ("BranchDoesNotExistException", ""), f"GetBranch(trunk) answered {got!r}"
    names = set()
    for page in cc.get_paginator("list_branches").paginate(repositoryName=repo):
        names.update(page["branches"])
    assert names == {"successor"}, f"ListBranches lists {sorted(names)!r}; expected successor"


def _teardown(undo, *not_found: str):
    """A cleanup that raises on any failure except the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(call) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``call`` raises; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


def _git_identity(ctx, iam, repo_arn: str) -> tuple[str, str]:
    """An IAM user allowed git pull and push on one repository, and its HTTPS git login."""
    name = ctx.unique_name("sim2real-behav-ccdef-u-")
    iam.create_user(UserName=name, Tags=[{"Key": "sim2real", "Value": "ccdef"}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_user(UserName=name), "NoSuchEntity"))
    doc = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": ["codecommit:GitPull", "codecommit:GitPush"],
        "Resource": repo_arn}]}
    iam.put_user_policy(UserName=name, PolicyName="repo-git", PolicyDocument=json.dumps(doc))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_user_policy(UserName=name, PolicyName="repo-git"), "NoSuchEntity"))
    made = iam.create_service_specific_credential(
        UserName=name, ServiceName="codecommit.amazonaws.com")["ServiceSpecificCredential"]
    cred_id = made["ServiceSpecificCredentialId"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_service_specific_credential(
        UserName=name, ServiceSpecificCredentialId=cred_id), "NoSuchEntity"))
    return made["ServiceUserName"], made["ServicePassword"]


def _git_env(ctx, clone_url: str, user: str, password: str) -> dict:
    """A hermetic git environment that sends the login as a Basic header, never in the URL."""
    _, route = ctx.endpoint_route(clone_url)
    env = dict(ctx.subprocess_env())
    env.update(GIT_TERMINAL_PROMPT="0", GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
    token = base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")
    headers = [f"Authorization: Basic {token}"]
    if route:
        headers.append(f"Host: {route['Host']}")
    env["GIT_CONFIG_COUNT"] = str(len(headers))
    for i, value in enumerate(headers):
        env[f"GIT_CONFIG_KEY_{i}"] = "http.extraHeader"
        env[f"GIT_CONFIG_VALUE_{i}"] = value
    return env


def _clone_when_usable(url: str, dest: str, env: dict) -> None:
    """Clone once the new git login is accepted; IAM offers no readiness signal to poll."""
    deadline = time.monotonic() + 180.0
    for _attempt in range(10):
        shutil.rmtree(dest, ignore_errors=True)
        r = subprocess.run(["git", "clone", "--quiet", url, dest], capture_output=True,
                           text=True, env=env, timeout=_GIT_TIMEOUT_S)
        if r.returncode == 0 or time.monotonic() > deadline:
            break
        time.sleep(min(2.0 * 2 ** _attempt, 20.0))
    assert r.returncode == 0, f"git clone never succeeded: stderr={r.stderr[-400:]!r}"


def _push(cwd: str, env: dict, refspec: str) -> subprocess.CompletedProcess:
    """One git push of ``refspec`` to origin."""
    return subprocess.run(["git", "-C", cwd, "push", "origin", refspec],
                          capture_output=True, text=True, env=env, timeout=_GIT_TIMEOUT_S)


def _remote_lines(stderr: str) -> list[str]:
    """The non-empty lines git relayed from the server (prefixed ``remote:``)."""
    return [ln.rstrip() for ln in stderr.splitlines()
            if ln.startswith("remote:") and ln[len("remote:"):].strip()]


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
