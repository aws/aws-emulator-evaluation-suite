"""comment-token-reused-with-changed-content-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "comment-token-reused-with-changed-content-rejected"
GROUP = "idempotency"
SERVICES = ["codecommit"]

_MISMATCH = "IdempotencyParameterMismatchException"
_UUID = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_COMMENT_ID = re.compile(f"{_UUID}:{_UUID}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _minted_id(comment: dict, what: str) -> str:
    """The commentId of a newly posted ``comment``, asserted to be two colon-joined UUIDs."""
    cid = comment.get("commentId")
    assert isinstance(cid, str) and _COMMENT_ID.fullmatch(cid), (
        f"the {what} came back with a commentId that is not two colon-joined lowercase UUIDs "
        f"(type {type(cid).__name__}, length {len(cid) if isinstance(cid, str) else 0})"
    )
    return cid


def _listed(cc, repo: str, before: str, after: str) -> dict[str, str]:
    """commentId -> content for every comment on the comparison, across all pages."""
    out: dict[str, str] = {}
    pages = cc.get_paginator("get_comments_for_compared_commit").paginate(
        repositoryName=repo, beforeCommitId=before, afterCommitId=after
    )
    for page in pages:
        for group in page["commentsForComparedCommitData"]:
            for comment in group["comments"]:
                out[comment["commentId"]] = comment.get("content")
    return out


def _listed_until(cc, repo: str, before: str, after: str, want: dict[str, str]) -> dict[str, str]:
    """Poll the comparison's comments until they equal ``want`` or 30 s pass; return the last read."""
    deadline = time.monotonic() + 30
    while True:
        seen = _listed(cc, repo, before, after)
        if seen == want or time.monotonic() > deadline:
            return seen
        time.sleep(1)


@tags(
    "axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
    "dp:api", "plane:data",
)
def run(ctx) -> None:
    """A comment or reply token reused with different content is refused with no message and
    stores nothing, while the identical retry returns the stored comment and a fresh token
    carrying the changed content is accepted.

    Reference: https://docs.aws.amazon.com/codecommit/latest/APIReference/API_PostCommentForComparedCommit.html
    Reference: https://docs.aws.amazon.com/codecommit/latest/APIReference/API_PostCommentReply.html
    """
    cc = ctx.client("codecommit")
    repo = ctx.unique_name("sim2real-behav-cc-tok-")
    cc.create_repository(
        repositoryName=repo,
        repositoryDescription="sim2real comment token reuse",
        tags={"sim2real": "cc-comment-token-reuse"},
    )
    ctx.on_cleanup(_teardown(lambda: cc.delete_repository(repositoryName=repo),
                             "RepositoryDoesNotExistException"))

    first = cc.create_commit(
        repositoryName=repo, branchName="main", commitMessage="limits",
        authorName="sim2real", email="sim2real@example.com",
        putFiles=[{"filePath": "limits.ini", "fileContent": b"burst=10\nrate=2\n"}],
    )["commitId"]
    second = cc.create_commit(
        repositoryName=repo, branchName="main", parentCommitId=first, commitMessage="raise rate",
        authorName="sim2real", email="sim2real@example.com",
        putFiles=[{"filePath": "limits.ini", "fileContent": b"burst=10\nrate=4\n"}],
    )["commitId"]

    where = {"filePath": "limits.ini", "filePosition": 2, "relativeFileVersion": "AFTER"}
    top_token = ctx.unique_name("sim2real-top-")

    def post_top(content: str, token: str) -> dict:
        return cc.post_comment_for_compared_commit(
            repositoryName=repo, beforeCommitId=first, afterCommitId=second,
            location=where, content=content, clientRequestToken=token,
        )["comment"]

    top = post_top("is rate=4 safe?", top_token)
    top_id = _minted_id(top, "comment")

    retried = post_top("is rate=4 safe?", top_token)
    assert retried["commentId"] == top_id, (
        f"an identical retry under the same token returned comment {retried['commentId']!r}, "
        f"not the stored one {top_id!r}"
    )

    got = _refusal(lambda: post_top("is rate=8 safe?", top_token))
    assert got == (_MISMATCH, ""), (
        f"reusing the comment token with new content gave {got!r}, expected ({_MISMATCH!r}, '')"
    )

    reply_token = ctx.unique_name("sim2real-reply-")
    reply = cc.post_comment_reply(
        inReplyTo=top_id, content="yes, measured", clientRequestToken=reply_token
    )["comment"]
    reply_id = _minted_id(reply, "reply")
    reply_again = cc.post_comment_reply(
        inReplyTo=top_id, content="yes, measured", clientRequestToken=reply_token
    )["comment"]
    assert reply_again["commentId"] == reply_id, (
        f"an identical reply retry returned {reply_again['commentId']!r}, not {reply_id!r}"
    )

    got = _refusal(lambda: cc.post_comment_reply(
        inReplyTo=top_id, content="no, revert it", clientRequestToken=reply_token
    ))
    assert got == (_MISMATCH, ""), (
        f"reusing the reply token with new content gave {got!r}, expected ({_MISMATCH!r}, '')"
    )

    want = {top_id: "is rate=4 safe?", reply_id: "yes, measured"}
    listed = _listed_until(cc, repo, first, second, want)
    assert listed == want, (
        f"after two refused reuses the comparison lists {listed!r}; expected only the original "
        "comment and reply with their first content"
    )
    stored = cc.get_comment(commentId=top_id)["comment"]
    assert stored["content"] == "is rate=4 safe?", (
        f"the stored comment now reads {stored['content']!r} after a refused token reuse"
    )

    # The changed content is accepted once it carries a token of its own.
    fresh = post_top("is rate=8 safe?", ctx.unique_name("sim2real-top2-"))
    _minted_id(fresh, "fresh-token comment")
    assert fresh["commentId"] not in (top_id, reply_id), (
        f"a fresh token returned an existing comment id {fresh['commentId']!r}"
    )
    want = dict(want, **{fresh["commentId"]: "is rate=8 safe?"})
    listed = _listed_until(cc, repo, first, second, want)
    assert listed == want, f"after the fresh-token comment the comparison lists {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
