"""unauthenticated-branch-delete-refused."""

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

CHECK = "unauthenticated-branch-delete-refused"
GROUP = "auth"
SERVICES = ["codecommit"]


@tags("axis:rejection", "concern:negative-classes", "dp:native", "plane:data", "cap:unclassified")
def run(ctx) -> None:
    """A git ref-deletion push that carries no credential is refused and the branch survives,
    while the same deletion with IAM git credentials removes the ref.

    Reference: https://docs.aws.amazon.com/codecommit/latest/userguide/setting-up-gc.html
    """
    require_tools("git")
    cc = ctx.client("codecommit")
    iam = ctx.client("iam")

    repo = ctx.unique_name("sim2real-behav-ccdel-")
    meta = cc.create_repository(repositoryName=repo)["repositoryMetadata"]
    ctx.on_cleanup(lambda: cc.delete_repository(repositoryName=repo))
    repo_arn, clone_url = meta["Arn"], meta["cloneUrlHttp"]
    main_tip = cc.put_file(
        repositoryName=repo,
        branchName="main",
        filePath="README.md",
        fileContent=b"seed\n",
        commitMessage="seed",
    )["commitId"]
    cc.create_branch(repositoryName=repo, branchName="victim", commitId=main_tip)

    target_url, route_headers = ctx.endpoint_route(clone_url)
    git_env = dict(ctx.subprocess_env())
    git_env["GIT_TERMINAL_PROMPT"] = "0"
    # Hermetic git: no user or system config, so no credential helper authenticates for us.
    git_env["GIT_CONFIG_GLOBAL"] = os.devnull
    git_env["GIT_CONFIG_NOSYSTEM"] = "1"
    if route_headers:
        git_env.update(
            GIT_CONFIG_COUNT="1",
            GIT_CONFIG_KEY_0="http.extraHeader",
            GIT_CONFIG_VALUE_0=f"Host: {route_headers['Host']}",
        )

    work = tempfile.mkdtemp(prefix="sim2real-ccdel-")
    ctx.on_cleanup(lambda: shutil.rmtree(work, ignore_errors=True))
    # A push needs a local repository; an empty one can still push a ref deletion.
    subprocess.run(["git", "init", "--quiet", work], capture_output=True, check=True, timeout=60)

    # NEGATIVE: delete the ref with no credential embedded -> refused, branch survives.
    anon = subprocess.run(
        [
            "git",
            "-c",
            "init.defaultBranch=main",
            "push",
            "--quiet",
            target_url,
            ":refs/heads/victim",
        ],
        capture_output=True,
        text=True,
        env=git_env,
        timeout=120,
        cwd=work,
    )
    assert anon.returncode != 0, (
        "an unauthenticated git ref-deletion push SUCCEEDED; it must be refused. "
        f"stderr={anon.stderr[-300:]!r}"
    )
    assert (
        cc.get_branch(repositoryName=repo, branchName="victim")["branch"]["commitId"] == main_tip
    ), "the 'victim' branch was removed by an unauthenticated deletion; it must survive"

    # POSITIVE CONTROL: the same deletion with real IAM git credentials removes the ref.
    cred = _mint_git_credentials(ctx, iam, repo_arn)
    scheme, sep, rest = target_url.partition("://")
    authed_url = (
        f"{scheme}{sep}{quote(cred['ServiceUserName'], safe='')}:"
        f"{quote(cred['ServicePassword'], safe='')}@{rest}"
    )
    delete = _retry_git(
        lambda: subprocess.run(
            ["git", "push", "--quiet", authed_url, ":refs/heads/victim"],
            capture_output=True,
            text=True,
            env=git_env,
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
    code, message = _error(lambda: cc.get_branch(repositoryName=repo, branchName="victim"))
    assert code == "BranchDoesNotExistException", code
    assert message == "", (
        f"unexpected message after the authenticated deletion: {message!r}"
    )


def _mint_git_credentials(ctx, iam, repo_arn):
    """Create a throwaway IAM user with CodeCommit git access and mint its HTTPS git credentials."""
    user = ctx.unique_name("sim2real-behav-ccdel-u-")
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


def _error(fn):
    """Call fn(); return its ClientError (code, message). A call that succeeds raises."""
    try:
        result = fn()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message")
    raise AssertionError(f"expected a rejection, but the call SUCCEEDED and returned {result!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
