"""git-branch-delete-with-credentials-removes-ref."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import time
from urllib.parse import quote

from botocore.exceptions import ClientError
from fidelity_tests_runner import require_tools

from behavioral_harness import tags

CHECK = "git-branch-delete-with-credentials-removes-ref"
GROUP = "data-plane"
SERVICES = ["codecommit"]


@tags("axis:happy-path", "concern:data-plane", "dp:native", "plane:data", "cap:c1")
def run(ctx) -> None:
    """An authenticated git ref-deletion push removes a branch, and GetBranch then reports it does not exist."""
    require_tools("git")
    cc = ctx.client("codecommit")
    iam = ctx.client("iam")

    repo = ctx.unique_name("sim2real-behav-ccdelok-")
    meta = cc.create_repository(repositoryName=repo)["repositoryMetadata"]
    ctx.on_cleanup(lambda: cc.delete_repository(repositoryName=repo))
    main_tip = cc.put_file(
        repositoryName=repo,
        branchName="main",
        filePath="README.md",
        fileContent=b"seed\n",
        commitMessage="seed",
    )["commitId"]
    cc.create_branch(repositoryName=repo, branchName="doomed", commitId=main_tip)

    cred = _mint(ctx, iam, meta["Arn"], "ccdelok")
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
    work = tempfile.mkdtemp(prefix="sim2real-ccdelok-")
    ctx.on_cleanup(lambda: shutil.rmtree(work, ignore_errors=True))
    # A push needs a local repository; an empty one can still push a ref deletion.
    subprocess.run(["git", "init", "--quiet", work], capture_output=True, check=True, timeout=60)

    delete = _retry_git(
        lambda: subprocess.run(
            ["git", "push", "--quiet", authed, ":refs/heads/doomed"],
            capture_output=True,
            text=True,
            env=env,
            timeout=120,
            cwd=work,
        ),
        between=lambda: None,
        timeout_s=150.0,
    )
    assert delete.returncode == 0, (
        f"the authenticated ref deletion exited {delete.returncode}; "
        f"stderr={delete.stderr[-300:]!r}"
    )
    try:
        got = cc.get_branch(repositoryName=repo, branchName="doomed")
    except ClientError as err:
        code = err.response["Error"]["Code"]
        assert code == "BranchDoesNotExistException", code
        message = err.response["Error"].get("Message")
        assert message == "", f"unexpected message {message!r}"
        return
    raise AssertionError(f"GetBranch('doomed') still returns a branch after deletion: {got!r}")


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
