"""pull-request-comment-token-reused-with-changed-content-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pull-request-comment-token-reused-with-changed-content-rejected"
GROUP = "comments"
SERVICES = ["codecommit"]


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises with what came back."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _thread_comments(cc, pr_id: str, repo: str, pair: tuple[str, str]) -> list[dict]:
    """Every comment on the pull request, across all pages and diff anchors."""
    found: list[dict] = []
    pages = cc.get_paginator("get_comments_for_pull_request").paginate(
        pullRequestId=pr_id, repositoryName=repo, beforeCommitId=pair[0], afterCommitId=pair[1]
    )
    for page in pages:
        for block in page["commentsForPullRequestData"]:
            found.extend(block["comments"])
    return found


def _settled(cc, pr_id: str, repo: str, pair: tuple[str, str], at_least: int,
             budget_s: float = 60.0) -> list[dict]:
    """The thread once it lists ``at_least`` comments; listing may trail the post."""
    deadline = time.monotonic() + budget_s
    while True:
        found = _thread_comments(cc, pr_id, repo, pair)
        if len(found) >= at_least:
            return found
        if time.monotonic() > deadline:
            raise AssertionError(f"the thread listed {len(found)} comment(s) after {budget_s}s")
        time.sleep(1)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A pull request comment replayed under its token returns the stored comment, and the same
    token sent with different content is refused without adding or changing a comment.

    Reference: https://docs.aws.amazon.com/codecommit/latest/APIReference/API_PostCommentForPullRequest.html
    """
    cc = ctx.client("codecommit")
    repo = ctx.unique_name("sim2real-behav-cctok-")
    cc.create_repository(repositoryName=repo, repositoryDescription="sim2real comment token",
                         tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: cc.delete_repository(repositoryName=repo),
                             "RepositoryDoesNotExistException"))

    base = cc.create_commit(
        repositoryName=repo, branchName="main", commitMessage="seed notes",
        putFiles=[{"filePath": "notes/plan.md", "fileContent": b"alpha\nbeta\n"}],
    )["commitId"]
    cc.create_branch(repositoryName=repo, branchName="revise", commitId=base)
    cc.create_commit(
        repositoryName=repo, branchName="revise", parentCommitId=base, commitMessage="revise",
        putFiles=[{"filePath": "notes/plan.md", "fileContent": b"alpha\ngamma\n"}],
    )
    pr = cc.create_pull_request(
        title="revise the plan",
        targets=[{"repositoryName": repo, "sourceReference": "revise",
                  "destinationReference": "main"}],
    )["pullRequest"]
    pr_id = pr["pullRequestId"]
    target = pr["pullRequestTargets"][0]
    before, after = target["destinationCommit"], target["sourceCommit"]

    def post(content: str, token: str) -> dict:
        return cc.post_comment_for_pull_request(
            pullRequestId=pr_id, repositoryName=repo, beforeCommitId=before,
            afterCommitId=after, content=content, clientRequestToken=token,
        )["comment"]

    token = f"plan{uuid.uuid4().hex}"
    first = post("Looks good to merge.", token)
    assert first["content"] == "Looks good to merge.", f"stored content was {first['content']!r}"
    assert first["clientRequestToken"] == token, (
        f"the comment reports token {first['clientRequestToken']!r}, not the one sent"
    )

    replay = post("Looks good to merge.", token)
    assert replay["commentId"] == first["commentId"], (
        "replaying the identical request under its token minted a different comment id"
    )

    got = _refusal(lambda: post("Please hold this merge.", token))
    assert got == ("IdempotencyParameterMismatchException", ""), (
        f"reusing the token with changed content answered {got!r}"
    )

    stored = _settled(cc, pr_id, repo, (before, after), 1)
    assert [(c["commentId"], c["content"]) for c in stored] == [
        (first["commentId"], "Looks good to merge.")
    ], f"after the refusal the pull request holds {[(c['content']) for c in stored]!r}"

    fresh = post("Please hold this merge.", f"hold{uuid.uuid4().hex}")
    assert fresh["commentId"] != first["commentId"], "a fresh token reused the first comment id"
    contents = sorted(c["content"] for c in _settled(cc, pr_id, repo, (before, after), 2))
    assert contents == ["Looks good to merge.", "Please hold this merge."], (
        f"with a fresh token the pull request holds {contents!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
