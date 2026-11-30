"""git-clone-reads-api-seeded-content."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import time
from urllib.parse import quote

from fidelity_tests_runner import require_tools

from behavioral_harness import tags

CHECK = "git-clone-reads-api-seeded-content"
GROUP = "data-plane"
SERVICES = ["codecommit"]

_PAYLOADS = {
    "ascii.txt": b"seeded through the API\n",
    "unicode.txt": "caf\u00e9 \u2014 \u00fcber\n".encode("utf-8"),
    "binary.dat": bytes(range(256)),
}


@tags("axis:happy-path", "concern:data-plane", "dp:native", "plane:data", "cap:c1")
def run(ctx) -> None:
    """A git clone over the HTTPS transport returns the files PutFile seeded, byte-identical, at the commit the API reports as the branch tip."""
    require_tools("git")
    cc = ctx.client("codecommit")
    iam = ctx.client("iam")

    repo = ctx.unique_name("sim2real-behav-ccread-")
    meta = cc.create_repository(repositoryName=repo)["repositoryMetadata"]
    ctx.on_cleanup(lambda: cc.delete_repository(repositoryName=repo))
    tip = None
    for name, content in _PAYLOADS.items():
        tip = cc.put_file(
            repositoryName=repo,
            branchName="main",
            filePath=name,
            fileContent=content,
            commitMessage=f"seed {name}",
            **({"parentCommitId": tip} if tip else {}),
        )["commitId"]

    cred = _mint(ctx, iam, meta["Arn"], "ccread")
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
    work = tempfile.mkdtemp(prefix="sim2real-ccread-")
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

    head = subprocess.run(
        ["git", "-C", clone_dir, "rev-parse", "HEAD"], capture_output=True, text=True, timeout=60
    ).stdout.strip()
    assert head == tip, f"clone HEAD {head!r} != API branch tip {tip!r}"
    for name, content in _PAYLOADS.items():
        with open(os.path.join(clone_dir, name), "rb") as fh:
            got = fh.read()
        assert got == content, (
            f"cloned {name} is {len(got)} bytes {got[:32]!r}; API seeded {len(content)} bytes "
            f"{content[:32]!r}"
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
