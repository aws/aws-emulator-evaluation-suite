"""comment-reply-token-reused-with-changed-content-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "comment-reply-token-reused-with-changed-content-rejected"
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


def _replies(cc, repo: str, before: str, after: str, parent: str, want: int,
             budget_s: float = 60.0) -> list[tuple[str, str]]:
    """(commentId, content) of each reply to ``parent``, once ``want`` are listed."""
    deadline = time.monotonic() + budget_s
    while True:
        rows = []
        pages = cc.get_paginator("get_comments_for_compared_commit").paginate(
            repositoryName=repo, beforeCommitId=before, afterCommitId=after
        )
        for page in pages:
            for block in page["commentsForComparedCommitData"]:
                rows.extend((c["commentId"], c["content"]) for c in block["comments"]
                            if c.get("inReplyTo") == parent)
        if len(rows) >= want:
            return sorted(rows, key=lambda r: r[1])
        if time.monotonic() > deadline:
            raise AssertionError(f"the thread listed replies {rows!r} after {budget_s}s")
        time.sleep(1)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A reply replayed under its token returns the stored reply, and the token sent again with
    different content is refused, leaving the thread with the one reply.

    Reference: https://docs.aws.amazon.com/codecommit/latest/APIReference/API_PostCommentReply.html
    """
    cc = ctx.client("codecommit")
    repo = ctx.unique_name("sim2real-behav-ccrep-")
    cc.create_repository(repositoryName=repo, repositoryDescription="sim2real reply token",
                         tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: cc.delete_repository(repositoryName=repo),
                             "RepositoryDoesNotExistException"))

    before = cc.create_commit(
        repositoryName=repo, branchName="main", commitMessage="recipe",
        putFiles=[{"filePath": "recipe.txt", "fileContent": b"flour\nwater\n"}],
    )["commitId"]
    after = cc.create_commit(
        repositoryName=repo, branchName="main", parentCommitId=before, commitMessage="salt",
        putFiles=[{"filePath": "recipe.txt", "fileContent": b"flour\nwater\nsalt\n"}],
    )["commitId"]
    parent = cc.post_comment_for_compared_commit(
        repositoryName=repo, beforeCommitId=before, afterCommitId=after,
        content="How much salt?", clientRequestToken=f"ask{uuid.uuid4().hex}",
    )["comment"]["commentId"]

    def reply(content: str, token: str) -> dict:
        return cc.post_comment_reply(inReplyTo=parent, content=content,
                                     clientRequestToken=token)["comment"]

    token = f"ans{uuid.uuid4().hex}"
    first = reply("Two grams.", token)
    assert first["inReplyTo"] == parent, f"the reply points at {first.get('inReplyTo')!r}"
    again = reply("Two grams.", token)
    assert again["commentId"] == first["commentId"], (
        "replaying the identical reply under its token minted a different comment id"
    )

    got = _refusal(lambda: reply("Five grams.", token))
    assert got == ("IdempotencyParameterMismatchException", ""), (
        f"reusing the reply token with changed content answered {got!r}"
    )
    rows = _replies(cc, repo, before, after, parent, 1)
    assert rows == [(first["commentId"], "Two grams.")], (
        f"after the refusal the thread holds replies {[r[1] for r in rows]!r}"
    )

    other = reply("Five grams.", f"ans{uuid.uuid4().hex}")
    rows = _replies(cc, repo, before, after, parent, 2)
    assert rows == [(other["commentId"], "Five grams."), (first["commentId"], "Two grams.")], (
        f"with a fresh token the thread holds replies {[r[1] for r in rows]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
