"""batch-get-commits-returns-created-commits-and-per-id-errors."""
from __future__ import annotations

import hashlib
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-commits-returns-created-commits-and-per-id-errors"
GROUP = "commit-reads"
SERVICES = ["codecommit"]

_SHA = re.compile(r"^[0-9a-f]{40}$")
_GIT_DATE = re.compile(r"^\d+ [+-]\d{4}$")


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


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """BatchGetCommits returns every commit it can resolve with its tree, parents, message and
    author, and lists each id it cannot resolve under errors instead of failing the batch.

    Reference: https://docs.aws.amazon.com/codecommit/latest/APIReference/API_BatchGetCommits.html
    Reference: https://docs.aws.amazon.com/codecommit/latest/userguide/how-to-view-commit-details.html
    """
    cc = ctx.client("codecommit")
    repo = ctx.unique_name()
    cc.create_repository(repositoryName=repo, tags={"purpose": "batch-get-commits"})
    ctx.on_cleanup(
        _teardown(lambda r=repo: cc.delete_repository(repositoryName=r),
                  "RepositoryDoesNotExistException")
    )

    first = cc.create_commit(
        repositoryName=repo,
        branchName="trunk",
        authorName="Ana Writer",
        email="ana@example.com",
        commitMessage="add notes file",
        putFiles=[{"filePath": "notes.txt", "fileContent": b"first line\n"}],
    )
    first_id = first["commitId"]
    assert _SHA.match(first_id), f"first commitId is not a 40-hex SHA: {first_id!r}"
    assert _SHA.match(first["treeId"]), f"first treeId is not a 40-hex SHA: {first['treeId']!r}"

    second = cc.create_commit(
        repositoryName=repo,
        branchName="trunk",
        parentCommitId=first_id,
        authorName="Ben Editor",
        email="ben@example.com",
        commitMessage="add todo file",
        putFiles=[{"filePath": "todo.txt", "fileContent": b"second file\n"}],
    )
    second_id = second["commitId"]
    assert _SHA.match(second_id), f"second commitId is not a 40-hex SHA: {second_id!r}"
    assert second_id != first_id, "the second commit reused the first commit's id"
    assert _SHA.match(second["treeId"]), (
        f"second treeId is not a 40-hex SHA: {second['treeId']!r}"
    )

    unknown_id = hashlib.sha1(repo.encode()).hexdigest()
    short_id = first_id[:7]
    out = cc.batch_get_commits(
        repositoryName=repo, commitIds=[first_id, second_id, unknown_id, short_id]
    )

    commits = {c["commitId"]: c for c in out["commits"]}
    assert set(commits) == {first_id, second_id}, (
        f"commits returned {len(commits)} id(s); expected exactly the two created commits"
    )
    expect = {
        first_id: ("add notes file", "Ana Writer", "ana@example.com", [], first["treeId"]),
        second_id: ("add todo file", "Ben Editor", "ben@example.com", [first_id], second["treeId"]),
    }
    for cid, (msg, name, email, parents, tree) in expect.items():
        c = commits[cid]
        label = "first" if cid == first_id else "second"
        assert c["message"] == msg, f"{label} commit message {c.get('message')!r}, expected {msg!r}"
        assert c["parents"] == parents, (
            f"{label} commit parents {c.get('parents')!r} do not match the created history"
        )
        assert c["treeId"] == tree, f"{label} commit treeId differs from CreateCommit's treeId"
        author = c["author"]
        assert (author["name"], author["email"]) == (name, email), (
            f"{label} commit author {author!r}, expected name {name!r} and email {email!r}"
        )
        assert _GIT_DATE.match(author["date"]), f"{label} author date {author['date']!r}"
        committer = c["committer"]
        assert (committer["name"], committer["email"]) == (name, email), (
            f"{label} commit committer {committer!r}, expected name {name!r} and email {email!r}"
        )
        single = cc.get_commit(repositoryName=repo, commitId=cid)["commit"]
        assert single["treeId"] == c["treeId"] and single["parents"] == c["parents"], (
            f"GetCommit and BatchGetCommits disagree on the {label} commit's tree or parents"
        )
    assert commits[first_id]["treeId"] != commits[second_id]["treeId"], (
        "adding a file left the second commit on the first commit's tree"
    )

    # Each per-id message names the id it could not resolve; the id is masked as <id>.
    errors = {}
    for e in out["errors"]:
        masked_msg = (e.get("errorMessage") or "").replace(e["commitId"], "<id>")
        errors[e["commitId"]] = (e.get("errorCode"), masked_msg)
    assert set(errors) == {unknown_id, short_id}, (
        f"errors named {len(errors)} id(s); expected the unknown and the shortened id: {errors!r}"
    )
    missing_msg = (
        "The operation completed, but an error occurred. The specified commit ID does not exist,"
        " and so no information could be returned about it. The specified ID was: "
        "<id>. Review the ID and make sure that it exists, and then try again."
    )
    assert errors[unknown_id] == ("CommitIdDoesNotExistException", missing_msg), (
        f"unknown commit id error {errors[unknown_id]!r}"
    )
    invalid_msg = (
        "The operation completed, but an error occurred. A specified commit ID is not a valid Git"
        " object ID. The specified ID was: <id>. Make sure that your request includes only"
        " valid commit IDs, and then try again."
    )
    assert errors[short_id] == ("InvalidCommitIdException", invalid_msg), (
        f"shortened commit id error {errors[short_id]!r}"
    )

    cc.delete_repository(repositoryName=repo)
    code, message = _refusal(
        lambda: cc.batch_get_commits(repositoryName=repo, commitIds=[first_id])
    )
    # The message names the repository and the owning account; both are masked.
    masked = (message or "").replace(repo, "<repo>").replace(ctx.account, "<account>")
    assert (code, masked) == ("RepositoryDoesNotExistException", "<repo> for <account>"), (
        f"BatchGetCommits on the deleted repository returned {(code, masked)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
