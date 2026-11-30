"""git-transport-after-credential-deleted-refused."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import time
from urllib.parse import quote

from fidelity_tests_runner import require_tools

from behavioral_harness import tags

CHECK = "git-transport-after-credential-deleted-refused"
GROUP = "auth"
SERVICES = ["codecommit"]


@tags("axis:rejection", "concern:negative-classes", "dp:native", "plane:data", "cap:unclassified")
def run(ctx) -> None:
    """A CodeCommit git credential clones while it exists, and once it is deleted the same
    credential is refused: deleting a service-specific credential revokes git access.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_ssh-keys.html
    """
    require_tools("git")
    cc = ctx.client("codecommit")
    iam = ctx.client("iam")

    repo = ctx.unique_name("sim2real-behav-ccrevoke-")
    meta = cc.create_repository(repositoryName=repo)["repositoryMetadata"]
    ctx.on_cleanup(lambda: cc.delete_repository(repositoryName=repo))
    cc.put_file(
        repositoryName=repo,
        branchName="main",
        filePath="README.md",
        fileContent=b"seed\n",
        commitMessage="seed",
    )

    user = ctx.unique_name("sim2real-behav-ccrevoke-u-")
    iam.create_user(UserName=user)
    ctx.on_cleanup(lambda: iam.delete_user(UserName=user))
    iam.put_user_policy(
        UserName=user,
        PolicyName="codecommit-git-access",
        PolicyDocument=(
            '{"Version":"2012-10-17","Statement":[{"Effect":"Allow",'
            '"Action":["codecommit:GitPull","codecommit:GitPush"],'
            f'"Resource":"{meta["Arn"]}"}}]}}'
        ),
    )
    ctx.on_cleanup(
        lambda: iam.delete_user_policy(UserName=user, PolicyName="codecommit-git-access")
    )
    cred = iam.create_service_specific_credential(
        UserName=user, ServiceName="codecommit.amazonaws.com"
    )["ServiceSpecificCredential"]
    cred_id = cred["ServiceSpecificCredentialId"]
    deleted = {"done": False}
    # Deleting it is the subject of the check; the cleanup only deletes it if the check did not.
    ctx.on_cleanup(
        lambda: (
            None
            if deleted["done"]
            else iam.delete_service_specific_credential(
                UserName=user, ServiceSpecificCredentialId=cred_id
            )
        )
    )

    target_url, route_headers = ctx.endpoint_route(meta["cloneUrlHttp"])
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
    scheme, sep, rest = target_url.partition("://")
    authed_url = (
        f"{scheme}{sep}{quote(cred['ServiceUserName'], safe='')}:"
        f"{quote(cred['ServicePassword'], safe='')}@{rest}"
    )

    work = tempfile.mkdtemp(prefix="sim2real-ccrevoke-")
    ctx.on_cleanup(lambda: shutil.rmtree(work, ignore_errors=True))

    # POSITIVE CONTROL: the credential clones while it exists (and absorbs propagation).
    before = _poll_git(
        lambda: subprocess.run(
            ["git", "clone", "--quiet", authed_url, os.path.join(work, "before")],
            capture_output=True,
            text=True,
            env=git_env,
            timeout=120,
        ),
        ok=lambda r: r.returncode == 0,
        between=lambda: shutil.rmtree(os.path.join(work, "before"), ignore_errors=True),
        timeout_s=150.0,
    )
    assert before.returncode == 0, (
        f"the clone before deletion exited {before.returncode}; stderr={before.stderr[-300:]!r}"
    )

    # Revoke it.
    iam.delete_service_specific_credential(UserName=user, ServiceSpecificCredentialId=cred_id)
    deleted["done"] = True

    # NEGATIVE: the revoked credential is refused (revocation is eventually consistent).
    after = _poll_git(
        lambda: subprocess.run(
            ["git", "clone", "--quiet", authed_url, os.path.join(work, "after")],
            capture_output=True,
            text=True,
            env=git_env,
            timeout=120,
        ),
        ok=lambda r: r.returncode != 0,
        between=lambda: shutil.rmtree(os.path.join(work, "after"), ignore_errors=True),
        timeout_s=150.0,
    )
    assert after.returncode != 0, (
        "a clone with a deleted service-specific credential SUCCEEDED; a revoked credential must "
        f"be refused. stdout={after.stdout[-200:]!r} stderr={after.stderr[-300:]!r}"
    )


def _poll_git(attempt, *, ok, between, timeout_s: float, interval_s: float = 5.0):
    """Retry a git subprocess until `ok(result)` or the window closes."""
    deadline = time.monotonic() + timeout_s
    result = attempt()
    while not ok(result) and time.monotonic() < deadline:
        between()
        time.sleep(interval_s)
        result = attempt()
    return result


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
