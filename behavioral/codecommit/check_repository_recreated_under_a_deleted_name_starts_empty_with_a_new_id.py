"""repository-recreated-under-a-deleted-name-starts-empty-with-a-new-id."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "repository-recreated-under-a-deleted-name-starts-empty-with-a-new-id"
GROUP = "repositories"
SERVICES = ["codecommit"]

_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _tags_until(cc, arn: str, want: dict, budget_s: float = 60.0) -> dict:
    """Poll ListTagsForResource until it equals ``want``; raise with the last answer."""
    deadline = time.monotonic() + budget_s
    while True:
        got = cc.list_tags_for_resource(resourceArn=arn).get("tags", {})
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"the repository's tags read {got!r}, expected {want!r}")
        time.sleep(1.0)


def _branches(cc, repo: str) -> list:
    names: list = []
    for page in cc.get_paginator("list_branches").paginate(repositoryName=repo):
        names.extend(page["branches"])
    return sorted(names)


def _purge(cc, name: str):
    def undo() -> None:
        try:
            cc.delete_repository(repositoryName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "RepositoryDoesNotExistException":
                raise

    return undo


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """DeleteRepository returns the id the repository was created with; a repository created again
    under that name gets a new id and none of the old one's commits, branches or tags.

    Reference: https://docs.aws.amazon.com/codecommit/latest/userguide/how-to-delete-repository.html
    """
    cc = ctx.client("codecommit")
    name = ctx.unique_name("sim2real-cc-reuse-")

    first = cc.create_repository(
        repositoryName=name, tags={"sim2real": CHECK, "generation": "first"}
    )["repositoryMetadata"]
    ctx.on_cleanup(_purge(cc, name))
    first_id = first["repositoryId"]
    assert re.fullmatch(_UUID, first_id), f"repositoryId has an unexpected form: {first_id!r}"
    arn = first["Arn"]
    assert re.fullmatch(
        rf"arn:[^:]+:codecommit:{re.escape(ctx.region)}:{ctx.account}:{re.escape(name)}", arn
    ), f"the repository ARN has an unexpected form: {arn!r}"
    _tags_until(cc, arn, {"sim2real": CHECK, "generation": "first"})

    old_commit = cc.create_commit(
        repositoryName=name, branchName="trunk", commitMessage="history",
        putFiles=[{"filePath": "history.txt", "fileContent": b"written before the delete\n"}],
    )["commitId"]
    assert re.fullmatch(r"[0-9a-f]{40}", old_commit), f"commitId has an unexpected form: {old_commit!r}"
    cc.create_branch(repositoryName=name, branchName="feature", commitId=old_commit)
    assert _branches(cc, name) == ["feature", "trunk"], "the first repository lacks its branches"

    deleted = cc.delete_repository(repositoryName=name)
    assert deleted.get("repositoryId") == first_id, (
        f"DeleteRepository returned repositoryId {deleted.get('repositoryId')!r}, "
        "expected the id CreateRepository returned"
    )
    missing = _refusal(lambda: cc.get_repository(repositoryName=name))
    assert missing == ("RepositoryDoesNotExistException", f"{name} for {ctx.account}"), (
        f"reading the deleted repository answered {missing!r}"
    )

    second = cc.create_repository(
        repositoryName=name, tags={"sim2real": CHECK, "generation": "second"}
    )["repositoryMetadata"]
    ctx.on_cleanup(_purge(cc, name))
    second_id = second["repositoryId"]
    assert re.fullmatch(_UUID, second_id), f"repositoryId has an unexpected form: {second_id!r}"
    assert second_id != first_id, "the recreated repository reused the deleted repository's id"
    assert second["Arn"] == arn, "the recreated repository has another ARN than its name gives"

    read = cc.get_repository(repositoryName=name)["repositoryMetadata"]
    assert read["repositoryId"] == second_id, "GetRepository names another repository id"
    assert "defaultBranch" not in read, f"the new repository has defaultBranch {read['defaultBranch']!r}"
    assert _branches(cc, name) == [], "the new repository lists branches of the deleted one"
    lost = _refusal(lambda: cc.get_commit(repositoryName=name, commitId=old_commit))
    assert lost == ("CommitIdDoesNotExistException", f"Could not retrieve {old_commit}"), (
        f"reading the deleted repository's commit in the new one answered {lost!r}"
    )
    _tags_until(cc, arn, {"sim2real": CHECK, "generation": "second"})


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
