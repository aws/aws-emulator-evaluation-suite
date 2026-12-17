"""git-push-of-a-forty-hex-branch-name-rejected."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "git-push-of-a-forty-hex-branch-name-rejected"
GROUP = "validation"
SERVICES = ["codecommit"]

_GIT_TIMEOUT_S = 120


@tags("axis:rejection", "concern:negative-classes", "concern:data-plane", "dp:native", "plane:data", "cap:c1")
def run(ctx) -> None:
    """A git push over HTTPS that creates a branch named by exactly 40 hex characters is refused by
    the server and no such branch exists, while the same push to a 40-character name ending in a
    non-hex letter creates the branch at the pushed commit.

    Reference: https://docs.aws.amazon.com/codecommit/latest/userguide/limits.html
    """
    from fidelity_tests_runner import require_tools

    require_tools("git")
    cc = ctx.client("codecommit")
    iam = ctx.client("iam")

    repo = ctx.unique_name("sim2real-behav-cchex-")
    made = cc.create_repository(repositoryName=repo, tags={"sim2real": "cchex"})
    ctx.on_cleanup(_teardown(lambda: cc.delete_repository(repositoryName=repo),
                             "RepositoryDoesNotExistException"))
    meta = made["repositoryMetadata"]
    assert meta["repositoryName"] == repo, f"CreateRepository named {meta['repositoryName']!r}"
    seed = cc.put_file(repositoryName=repo, branchName="main", filePath="seed.txt",
                       fileContent=b"seed for the hex-name push\n",
                       commitMessage="seed")["commitId"]
    assert re.fullmatch(r"[0-9a-f]{40}", seed), f"PutFile commitId {seed!r} is not a 40-hex id"

    user, password = _git_identity(ctx, iam, meta["Arn"])
    env = _git_env(ctx, meta["cloneUrlHttp"], user, password)
    url, _ = ctx.endpoint_route(meta["cloneUrlHttp"])

    work = tempfile.mkdtemp(prefix="sim2real-cchex-")
    ctx.on_cleanup(lambda: shutil.rmtree(work, ignore_errors=True))
    local = os.path.join(work, "wc")
    _clone_when_usable(url, local, env)
    _local_git(local, "config", "user.name", "hex name pusher")
    _local_git(local, "config", "user.email", "pusher@example.com")
    with open(os.path.join(local, "change.txt"), "w", encoding="utf-8") as fh:
        fh.write("a commit pushed under two candidate branch names\n")
    _local_git(local, "add", "change.txt")
    _local_git(local, "commit", "--quiet", "-m", "change for the hex-name push")
    pushed = _local_git(local, "rev-parse", "HEAD")

    digest = hashlib.sha1(repo.encode("utf-8")).hexdigest()
    hex_name = digest
    neighbour = digest[:39] + "g"
    assert len(hex_name) == 40 and len(neighbour) == 40, (hex_name, neighbour)

    # Positive control: the legal neighbour, 40 characters but not all hex, is created by git.
    ok = _push(local, env, f"HEAD:refs/heads/{neighbour}")
    assert ok.returncode == 0, (
        f"push to the 40-character non-hex branch name exited {ok.returncode}; "
        f"stdout={ok.stdout[-400:]!r} stderr={ok.stderr[-400:]!r}"
    )
    tip = cc.get_branch(repositoryName=repo, branchName=neighbour)["branch"]["commitId"]
    assert tip == pushed, f"GetBranch({neighbour!r}) is at {tip!r}; git pushed {pushed!r}"

    # Break one thing: the name becomes exactly 40 hexadecimal characters.
    refused = _push(local, env, f"HEAD:refs/heads/{hex_name}")
    assert refused.returncode != 0, (
        f"push creating branch {hex_name!r} (40 hex characters) was accepted; "
        f"stdout={refused.stdout[-400:]!r}"
    )
    said = _remote_lines(refused.stderr)
    assert said == [f"remote: error: refusing to create funny ref 'refs/heads/{hex_name}' remotely."], (
        f"the server's answer to the 40-hex push was {said!r}; stderr={refused.stderr[-400:]!r}"
    )

    got = _error(lambda: cc.get_branch(repositoryName=repo, branchName=hex_name))
    assert got == ("BranchDoesNotExistException", ""), (
        f"GetBranch on the refused 40-hex name answered {got!r}"
    )
    names = set()
    for page in cc.get_paginator("list_branches").paginate(repositoryName=repo):
        names.update(page["branches"])
    assert names == {"main", neighbour}, (
        f"ListBranches after the refused push lists {sorted(names)!r}; expected main and the "
        "neighbour only"
    )
    main_tip = cc.get_branch(repositoryName=repo, branchName="main")["branch"]["commitId"]
    assert main_tip == seed, f"main moved to {main_tip!r} although only other refs were pushed"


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
    name = ctx.unique_name("sim2real-behav-cchex-u-")
    iam.create_user(UserName=name, Tags=[{"Key": "sim2real", "Value": "cchex"}])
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


def _local_git(cwd: str, *args: str) -> str:
    """A local git command that talks to no server; its stripped stdout."""
    r = subprocess.run(["git", "-C", cwd, *args], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, f"git {args[0]} exited {r.returncode}: {r.stderr[-300:]!r}"
    return r.stdout.strip()


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
