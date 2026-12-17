"""delete-file-branch-is-tag-name-rejected."""
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from urllib.parse import quote

from fidelity_tests_runner import require_tools

from behavioral_harness import tags

CHECK = "delete-file-branch-is-tag-name-rejected"
GROUP = "error-semantics"
SERVICES = ["codecommit"]


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """DeleteFile with a branchName that names only a Git tag fails BranchDoesNotExistException, since
    DeleteFile resolves branchName against refs/heads only; the file is left untouched and DeleteFile
    on the real branch still succeeds (positive control)."""
    # The tag is pushed over git to the published cloneUrlHttp: no CodeCommit API creates a tag.
    require_tools("git")
    cc = ctx.client("codecommit")
    iam = ctx.client("iam")
    repo_name = ctx.unique_name("sim2real-behav-cctag-")
    meta = cc.create_repository(repositoryName=repo_name, tags={"sim2real": "cctagdel"})["repositoryMetadata"]
    ctx.on_cleanup(lambda: cc.delete_repository(repositoryName=repo_name))

    put1 = cc.put_file(
        repositoryName=repo_name,
        branchName="main",
        filePath="README.md",
        fileContent=b"hello world",
    )
    tip1 = put1["commitId"]
    put2 = cc.put_file(
        repositoryName=repo_name,
        branchName="main",
        filePath="keep-me.txt",
        fileContent=b"do-not-delete-me",
        parentCommitId=tip1,
    )
    tip2 = put2["commitId"]

    tag_name = "not-a-branch-tag"
    cred = _mint(ctx, iam, meta["Arn"])
    target_url, headers = ctx.endpoint_route(meta["cloneUrlHttp"])
    env = dict(ctx.subprocess_env())
    env["GIT_TERMINAL_PROMPT"] = "0"
    # Hermetic git: no user or system config, so no credential helper authenticates for us.
    env["GIT_CONFIG_GLOBAL"] = os.devnull
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    if headers:
        env.update(GIT_CONFIG_COUNT="1", GIT_CONFIG_KEY_0="http.extraHeader",
                   GIT_CONFIG_VALUE_0=f"Host: {headers['Host']}")
    scheme, sep, rest = target_url.partition("://")
    authed = (f"{scheme}{sep}{quote(cred['ServiceUserName'], safe='')}:"
              f"{quote(cred['ServicePassword'], safe='')}@{rest}")
    with tempfile.TemporaryDirectory() as tmp:
        clone_dir = str(Path(tmp) / "repo")
        clone = _retry_git(
            lambda: subprocess.run(["git", "clone", "--quiet", authed, clone_dir],
                                   env=env, capture_output=True, text=True, timeout=120),
            between=lambda: shutil.rmtree(clone_dir, ignore_errors=True), timeout_s=150.0,
        )
        assert clone.returncode == 0, f"clone exited {clone.returncode}; stderr={clone.stderr[-300:]!r}"
        subprocess.run(
            ["git", "tag", tag_name],
            cwd=clone_dir, env=env, check=True, capture_output=True, text=True,
        )
        push = subprocess.run(
            ["git", "push", "origin", tag_name],
            cwd=clone_dir, env=env, capture_output=True, text=True, timeout=180,
        )
        assert push.returncode == 0, f"tag push exited {push.returncode}; stderr={push.stderr[-300:]!r}"

    code, message = _error(
        lambda: cc.delete_file(
            repositoryName=repo_name,
            branchName=tag_name,
            filePath="keep-me.txt",
            parentCommitId=tip2,
        )
    )
    assert code == "BranchDoesNotExistException", (
        f"expected BranchDoesNotExistException (branchName resolves against refs/heads "
        f"only, and {tag_name!r} exists solely as a tag), got {code!r}"
    )
    expected = "The specified branch does not exist"
    assert message == expected, f"expected message {expected!r}, got {message!r}"

    # effect absent: the file targeted by the rejected call is still present on main
    folder = cc.get_folder(repositoryName=repo_name, folderPath="/")
    assert any(f["absolutePath"] == "keep-me.txt" for f in folder["files"]), (
        f"keep-me.txt missing from / after the rejected DeleteFile: {folder['files']}"
    )

    # positive control: DeleteFile against the real branch name succeeds
    delete_result = cc.delete_file(
        repositoryName=repo_name,
        branchName="main",
        filePath="keep-me.txt",
        parentCommitId=tip2,
    )
    assert delete_result["filePath"] == "keep-me.txt", delete_result
    folder_after = cc.get_folder(repositoryName=repo_name, folderPath="/")
    assert not any(f["absolutePath"] == "keep-me.txt" for f in folder_after.get("files", [])), (
        f"keep-me.txt still present after a successful DeleteFile: {folder_after.get('files')}"
    )


def _error(fn):
    """Call fn(); return its error (code, message). A call that succeeds raises AssertionError."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message")
    raise AssertionError(f"expected a rejection, but the call SUCCEEDED and returned {result!r}")


def _mint(ctx, iam, repo_arn):
    """An IAM user allowed GitPull/GitPush on this repository only, and its HTTPS Git credential."""
    user = ctx.unique_name("sim2real-behav-cctagdel-u-")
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
    ctx.on_cleanup(lambda: iam.delete_user_policy(UserName=user, PolicyName="codecommit-git-access"))
    cred = iam.create_service_specific_credential(
        UserName=user, ServiceName="codecommit.amazonaws.com"
    )["ServiceSpecificCredential"]
    ctx.on_cleanup(lambda: iam.delete_service_specific_credential(
        UserName=user, ServiceSpecificCredentialId=cred["ServiceSpecificCredentialId"]))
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
