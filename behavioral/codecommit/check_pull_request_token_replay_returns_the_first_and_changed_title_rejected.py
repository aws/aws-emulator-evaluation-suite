"""pull-request-token-replay-returns-the-first-and-changed-title-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pull-request-token-replay-returns-the-first-and-changed-title-rejected"
GROUP = "pull-requests"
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


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn()`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _open_ids(cc, repo: str) -> set:
    pages = cc.get_paginator("list_pull_requests").paginate(repositoryName=repo, pullRequestStatus="OPEN")
    return {pid for page in pages for pid in page["pullRequestIds"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CreatePullRequest replayed with its client token returns the first pull request and makes
    no second one; the token with a changed title is IdempotencyParameterMismatchException.
    """
    cc = ctx.client("codecommit")
    repo = ctx.unique_name("sim2real-pr-token-")
    cc.create_repository(repositoryName=repo, tags={"sim2real": "pr-token"})
    ctx.on_cleanup(
        _teardown(lambda: cc.delete_repository(repositoryName=repo), "RepositoryDoesNotExistException")
    )
    base = cc.create_commit(
        repositoryName=repo,
        branchName="trunk",
        commitMessage="base",
        putFiles=[{"filePath": "a.txt", "fileContent": b"a\n"}],
    )["commitId"]
    cc.create_branch(repositoryName=repo, branchName="topic", commitId=base)
    cc.create_commit(
        repositoryName=repo,
        branchName="topic",
        parentCommitId=base,
        commitMessage="topic change",
        putFiles=[{"filePath": "b.txt", "fileContent": b"b\n"}],
    )

    targets = [{"repositoryName": repo, "sourceReference": "topic", "destinationReference": "trunk"}]
    token = ctx.unique_name("sim2real-pr-token-")
    request = {"title": "Topic change", "description": "first request", "targets": targets}

    first = cc.create_pull_request(clientRequestToken=token, **request)["pullRequest"]
    pr_id = first["pullRequestId"]
    assert re.fullmatch(r"[0-9]+", pr_id or ""), f"pull request id has an unexpected form: {pr_id!r}"
    assert first.get("clientRequestToken") == token, "the created pull request does not carry the token sent"
    first_revision = first.get("revisionId")
    assert isinstance(first_revision, str) and re.fullmatch(r"[0-9a-f]{64}", first_revision), (
        f"the created pull request's revisionId is not 64 lowercase hex digits: {type(first_revision).__name__}"
    )

    replay = cc.create_pull_request(clientRequestToken=token, **request)["pullRequest"]
    assert replay["pullRequestId"] == pr_id, (
        "an identical replay of the token returned another pull request instead of the first"
    )
    assert replay.get("revisionId") == first_revision, "the replay answered with another revision"
    assert _open_ids(cc, repo) == {pr_id}, "the identical replay created a second pull request"

    changed = dict(request, title="Topic change, renamed")
    refusal = _refusal(lambda: cc.create_pull_request(clientRequestToken=token, **changed))
    # AWS sends this refusal with an empty message.
    expected = ("IdempotencyParameterMismatchException", "")
    assert refusal == expected, f"reusing the token with a changed title gave {refusal!r}, expected {expected!r}"

    assert _open_ids(cc, repo) == {pr_id}, "the refused request still created a pull request"
    kept = cc.get_pull_request(pullRequestId=pr_id)["pullRequest"]
    assert kept.get("title") == request["title"], f"the refused request changed the title to {kept.get('title')!r}"

    fresh_token = ctx.unique_name("sim2real-pr-token-")
    second = cc.create_pull_request(clientRequestToken=fresh_token, **changed)["pullRequest"]
    second_id = second["pullRequestId"]
    assert re.fullmatch(r"[0-9]+", second_id or "") and second_id != pr_id, (
        "the changed request under a new token did not create a distinct pull request"
    )
    assert _open_ids(cc, repo) == {pr_id, second_id}, "the open pull requests are not the two created"
    second_title = cc.get_pull_request(pullRequestId=second_id)["pullRequest"].get("title")
    assert second_title == changed["title"], (
        f"the pull request created under the new token has title {second_title!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
