"""repository-created-with-customer-key-reads-back-its-settings."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "repository-created-with-customer-key-reads-back-its-settings"
GROUP = "repositories"
SERVICES = ["codecommit"]


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()`` and raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_repository_and_wait(cc, name: str, budget_s: float = 60.0) -> None:
    """Delete the repository, then read until it is gone so its key outlives every use of it."""
    try:
        cc.delete_repository(repositoryName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "RepositoryDoesNotExistException":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            cc.get_repository(repositoryName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "RepositoryDoesNotExistException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"repository still readable {budget_s}s after its delete")
        time.sleep(1.0)


def _schedule_key_deletion(kms, key_id: str) -> None:
    kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """GetRepository returns the id, name, description and customer managed key CreateRepository
    set, and a repository created with that key accepts a file that GetFile returns byte for byte.
    """
    cc = ctx.client("codecommit")
    kms = ctx.client("kms")

    key = kms.create_key(
        Description="sim2real repository settings read-back key",
        Tags=[{"TagKey": "sim2real", "TagValue": "repo-key-settings"}],
    )["KeyMetadata"]
    key_id, key_arn = key["KeyId"], key["Arn"]
    # Registered first so it runs last, after the repository is confirmed gone.
    ctx.on_cleanup(lambda: _schedule_key_deletion(kms, key_id))
    assert re.fullmatch(rf"arn:[^:]+:kms:{re.escape(ctx.region)}:{ctx.account}:key/{re.escape(key_id)}", key_arn), (
        f"key ARN has an unexpected form: {key_arn!r}"
    )

    name = ctx.unique_name("sim2real-repo-key-")
    description = "Repository <settings> & ünïcode ✓ — read back verbatim"
    created = cc.create_repository(
        repositoryName=name,
        repositoryDescription=description,
        kmsKeyId=key_arn,
        tags={"sim2real": "repo-key-settings"},
    )["repositoryMetadata"]
    ctx.on_cleanup(lambda: _delete_repository_and_wait(cc, name))
    repo_id = created.get("repositoryId")
    assert isinstance(repo_id, str) and re.fullmatch(
        r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", repo_id
    ), f"CreateRepository repositoryId is not a lowercase UUID: {type(repo_id).__name__}"

    got = cc.get_repository(repositoryName=name)["repositoryMetadata"]
    assert got.get("repositoryId") == repo_id, "GetRepository reports another repositoryId"
    assert got.get("repositoryName") == name, f"repositoryName read back as {got.get('repositoryName')!r}"
    assert got.get("repositoryDescription") == description, (
        f"repositoryDescription read back as {got.get('repositoryDescription')!r}, expected {description!r}"
    )
    assert got.get("kmsKeyId") == key_arn, (
        f"kmsKeyId read back as {got.get('kmsKeyId')!r}, expected the key ARN the create named"
    )
    assert got.get("accountId") == ctx.account, "accountId is not the caller's account"
    assert re.fullmatch(rf"arn:[^:]+:codecommit:{re.escape(ctx.region)}:{ctx.account}:{re.escape(name)}", got.get("Arn") or ""), (
        "repository Arn does not name the region, account and repository"
    )

    content = "encrypted under the repository key ✓\n".encode()
    put = cc.put_file(
        repositoryName=name,
        branchName="trunk",
        fileContent=content,
        filePath="docs/key.txt",
        commitMessage="write under the customer key",
    )
    commit_id = put["commitId"]
    assert re.fullmatch(r"[0-9a-f]{40}", commit_id or ""), f"commit id has an unexpected form: {commit_id!r}"
    read = cc.get_file(repositoryName=name, commitSpecifier="trunk", filePath="docs/key.txt")
    assert read["fileContent"] == content, f"file read back as {read['fileContent']!r}, expected {content!r}"
    assert read["commitId"] == commit_id, "GetFile resolved the branch to another commit than PutFile made"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
