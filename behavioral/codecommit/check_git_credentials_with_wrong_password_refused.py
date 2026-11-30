"""git-credentials-with-wrong-password-refused."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import time
from urllib.parse import quote

from fidelity_tests_runner import require_tools

from behavioral_harness import tags

CHECK = "git-credentials-with-wrong-password-refused"
GROUP = "auth"
SERVICES = ["codecommit"]


@tags("axis:rejection", "concern:negative-classes", "dp:native", "plane:data", "cap:unclassified")
def run(ctx) -> None:
    """A git clone that presents a valid CodeCommit git user name with a wrong password is refused, while the same user name with its real password clones.

    Reference: https://docs.aws.amazon.com/codecommit/latest/userguide/setting-up-gc.html
    """
    require_tools("git")
    cc = ctx.client("codecommit")
    iam = ctx.client("iam")

    repo = ctx.unique_name("sim2real-behav-ccpw-")
    meta = cc.create_repository(repositoryName=repo)["repositoryMetadata"]
    ctx.on_cleanup(lambda: cc.delete_repository(repositoryName=repo))
    cc.put_file(
        repositoryName=repo,
        branchName="main",
        filePath="README.md",
        fileContent=b"seed\n",
        commitMessage="seed",
    )

    user = ctx.unique_name("sim2real-behav-ccpw-u-")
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
    ctx.on_cleanup(
        lambda: iam.delete_service_specific_credential(
            UserName=user, ServiceSpecificCredentialId=cred["ServiceSpecificCredentialId"]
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
    user_q = quote(cred["ServiceUserName"], safe="")

    work = tempfile.mkdtemp(prefix="sim2real-ccpw-")
    ctx.on_cleanup(lambda: shutil.rmtree(work, ignore_errors=True))

    # POSITIVE CONTROL FIRST: the correct password clones (also absorbs the propagation window),
    # so a later refusal is attributable to the password, not to an unusable new credential.
    good_url = f"{scheme}{sep}{user_q}:{quote(cred['ServicePassword'], safe='')}@{rest}"
    good = _retry_git(
        lambda: subprocess.run(
            ["git", "clone", "--quiet", good_url, os.path.join(work, "good")],
            capture_output=True,
            text=True,
            env=git_env,
            timeout=120,
        ),
        between=lambda: shutil.rmtree(os.path.join(work, "good"), ignore_errors=True),
        timeout_s=150.0,
    )
    assert good.returncode == 0, (
        f"the clone with the correct password exited {good.returncode}; "
        f"stderr={good.stderr[-300:]!r}"
    )

    # NEGATIVE: the same user name with a wrong password is refused.
    bad_url = f"{scheme}{sep}{user_q}:{quote('wrong-' + cred['ServicePassword'], safe='')}@{rest}"
    bad = subprocess.run(
        ["git", "clone", "--quiet", bad_url, os.path.join(work, "bad")],
        capture_output=True,
        text=True,
        env=git_env,
        timeout=120,
    )
    assert bad.returncode != 0, (
        "a git clone with a valid user name but a wrong password SUCCEEDED; it must be refused. "
        f"stderr={bad.stderr[-300:]!r}"
    )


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
