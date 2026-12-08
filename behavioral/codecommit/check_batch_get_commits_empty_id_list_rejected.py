"""batch-get-commits-empty-id-list-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-commits-empty-id-list-rejected"
GROUP = "commit-reads"
SERVICES = ["codecommit"]

_SHA = re.compile(r"^[0-9a-f]{40}$")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """``(code, message)`` of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """BatchGetCommits refuses an empty commitIds list with CommitIdsListRequiredException, while
    the same request naming one existing commit returns that commit.

    Reference: https://docs.aws.amazon.com/codecommit/latest/APIReference/API_BatchGetCommits.html
    """
    cc = ctx.client("codecommit")
    repo = ctx.unique_name()
    cc.create_repository(repositoryName=repo, tags={"purpose": "batch-get-commits-empty"})
    ctx.on_cleanup(
        _teardown(lambda r=repo: cc.delete_repository(repositoryName=r),
                  "RepositoryDoesNotExistException")
    )

    made = cc.create_commit(
        repositoryName=repo,
        branchName="trunk",
        authorName="Cleo Tester",
        email="cleo@example.com",
        commitMessage="seed readme",
        putFiles=[{"filePath": "README", "fileContent": b"seed\n"}],
    )
    commit_id = made["commitId"]
    assert _SHA.match(commit_id), f"commitId is not a 40-hex SHA: {commit_id!r}"

    before = cc.batch_get_commits(repositoryName=repo, commitIds=[commit_id])
    assert [c["commitId"] for c in before["commits"]] == [commit_id], (
        f"the one-id control returned {len(before['commits'])} commit(s), expected the seed commit"
    )
    assert before["errors"] == [], f"the one-id control reported errors: {before['errors']!r}"

    got = _refusal(lambda: cc.batch_get_commits(repositoryName=repo, commitIds=[]))
    required_msg = (
        "The operation cannot be completed. A list containing one or more commit IDs is required,"
        " but the list was either empty or contained null values. Modify your request and then"
        " try again."
    )
    assert got == ("CommitIdsListRequiredException", required_msg), (
        f"an empty commitIds list returned {got!r}"
    )

    after = cc.batch_get_commits(repositoryName=repo, commitIds=[commit_id])
    assert [c["message"] for c in after["commits"]] == ["seed readme"], (
        f"after the refusal the one-id request returned {after['commits']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
