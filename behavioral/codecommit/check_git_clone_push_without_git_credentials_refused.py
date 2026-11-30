"""git-clone-push-without-git-credentials-refused."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import time
from urllib.parse import quote

from fidelity_tests_runner import require_tools

from behavioral_harness import tags

CHECK = "git-clone-push-without-git-credentials-refused"
GROUP = "auth"
SERVICES = ["codecommit"]


@tags("axis:rejection", "concern:negative-classes", "dp:native", "plane:data", "cap:unclassified")
def run(ctx) -> None:
    """The CodeCommit HTTPS git transport refuses a clone and a push that carry no git credential, and the branch tip the API seeded is left unchanged; the same clone and push succeed once the caller presents IAM service-specific git credentials.

    Reference: https://docs.aws.amazon.com/codecommit/latest/userguide/setting-up-gc.html
    """
    require_tools("git")
    cc = ctx.client("codecommit")
    iam = ctx.client("iam")

    repo = ctx.unique_name("sim2real-behav-ccnoauth-")
    meta = cc.create_repository(repositoryName=repo)["repositoryMetadata"]
    ctx.on_cleanup(lambda: cc.delete_repository(repositoryName=repo))
    repo_arn, clone_url = meta["Arn"], meta["cloneUrlHttp"]
    seeded = cc.put_file(
        repositoryName=repo,
        branchName="main",
        filePath="README.md",
        fileContent=b"seeded through the API\n",
        commitMessage="seed",
    )["commitId"]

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

    work = tempfile.mkdtemp(prefix="sim2real-ccnoauth-")
    ctx.on_cleanup(lambda: shutil.rmtree(work, ignore_errors=True))

    # NEGATIVE 1: an unauthenticated clone (git-upload-pack) must be refused.
    anon_clone = subprocess.run(
        ["git", "clone", "--quiet", target_url, os.path.join(work, "anon")],
        capture_output=True,
        text=True,
        env=git_env,
        timeout=120,
    )
    assert anon_clone.returncode != 0, (
        "an unauthenticated git clone of the CodeCommit HTTPS transport SUCCEEDED; it must be "
        f"refused. stdout={anon_clone.stdout[-200:]!r} stderr={anon_clone.stderr[-300:]!r}"
    )

    # NEGATIVE 2: an unauthenticated push (git-receive-pack) must be refused, tip unmoved.
    local = os.path.join(work, "local")
    _git(local, "init", "--quiet", _parent=work)
    _git(local, "checkout", "-q", "-b", "main")
    _git(local, "config", "user.email", "sim2real@example.com")
    _git(local, "config", "user.name", "sim2real")
    with open(os.path.join(local, "f.txt"), "w") as fh:
        fh.write("pushed with no credential\n")
    _git(local, "add", "-A")
    _git(local, "commit", "-q", "-m", "no-credential push attempt")
    _git(local, "remote", "add", "origin", target_url)
    anon_push = subprocess.run(
        ["git", "-C", local, "push", "--quiet", "origin", "main"],
        capture_output=True,
        text=True,
        env=git_env,
        timeout=120,
    )
    assert anon_push.returncode != 0, (
        "an unauthenticated git push to the CodeCommit HTTPS transport SUCCEEDED; it must be "
        f"refused. stderr={anon_push.stderr[-300:]!r}"
    )
    tip_after = cc.get_branch(repositoryName=repo, branchName="main")["branch"]["commitId"]
    assert tip_after == seeded, (
        f"the branch tip moved to {tip_after!r} after unauthenticated attempts; the API-seeded "
        f"tip {seeded!r} must be unchanged"
    )

    # POSITIVE CONTROL: the identical transport with real IAM git credentials succeeds.
    cred = _mint_git_credentials(ctx, iam, repo_arn)
    scheme, sep, rest = target_url.partition("://")
    authed_url = (
        f"{scheme}{sep}{quote(cred['ServiceUserName'], safe='')}:"
        f"{quote(cred['ServicePassword'], safe='')}@{rest}"
    )
    clone_dir = os.path.join(work, "authed")
    clone = _retry_git(
        lambda: subprocess.run(
            ["git", "clone", "--quiet", authed_url, clone_dir],
            capture_output=True,
            text=True,
            env=git_env,
            timeout=120,
        ),
        between=lambda: shutil.rmtree(clone_dir, ignore_errors=True),
        timeout_s=150.0,
    )
    assert clone.returncode == 0, (
        f"the authenticated clone exited {clone.returncode} after the credential-propagation "
        f"window; stderr={clone.stderr[-300:]!r}"
    )
    with open(os.path.join(clone_dir, "g.txt"), "w") as fh:
        fh.write("pushed with a real credential\n")
    _git(clone_dir, "config", "user.email", "sim2real@example.com")
    _git(clone_dir, "config", "user.name", "sim2real")
    _git(clone_dir, "add", "-A")
    _git(clone_dir, "commit", "-q", "-m", "authenticated push")
    local_head = _git(clone_dir, "rev-parse", "HEAD")
    push = subprocess.run(
        ["git", "-C", clone_dir, "push", "--quiet", "origin", "main"],
        capture_output=True,
        text=True,
        env=git_env,
        timeout=180,
    )
    assert push.returncode == 0, (
        f"the authenticated push exited {push.returncode}; stderr={push.stderr[-300:]!r}"
    )
    served = cc.get_branch(repositoryName=repo, branchName="main")["branch"]["commitId"]
    assert served == local_head, (
        f"after the authenticated push GetBranch reports {served!r}; the git client pushed "
        f"{local_head!r}"
    )


def _mint_git_credentials(ctx, iam, repo_arn):
    """Create a throwaway IAM user with CodeCommit git access and mint its HTTPS git credentials."""
    user = ctx.unique_name("sim2real-behav-ccnoauth-u-")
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


def _git(cwd: str, *args: str, _parent: str | None = None) -> str:
    """Run a local, credential-free git command and return its stripped stdout."""
    if _parent:
        os.makedirs(cwd, exist_ok=True)
    r = subprocess.run(["git", "-C", cwd, *args], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, f"git {' '.join(args)} exited {r.returncode}: {r.stderr[-300:]!r}"
    return r.stdout.strip()


def _retry_git(attempt, *, between, timeout_s: float, interval_s: float = 5.0):
    """Retry a git subprocess until it exits 0 or the window closes.

    IAM exposes no condition that reports a service-specific credential as usable, so the first
    use of it is the only observable, and it is retried rather than slept on.
    """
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
