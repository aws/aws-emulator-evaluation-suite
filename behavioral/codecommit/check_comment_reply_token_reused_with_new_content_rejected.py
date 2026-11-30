"""comment-reply-token-reused-with-new-content-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "comment-reply-token-reused-with-new-content-rejected"
GROUP = "comments"
SERVICES = ["codecommit"]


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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but succeeded: {answer!r}")


def _replies(cc, repo: str, before: str, after: str, root: str) -> dict:
    """commentId -> content of every reply to ``root`` on the compared commits."""
    found = {}
    pages = cc.get_paginator("get_comments_for_compared_commit").paginate(
        repositoryName=repo, beforeCommitId=before, afterCommitId=after
    )
    for page in pages:
        for block in page["commentsForComparedCommitData"]:
            for comment in block["comments"]:
                if comment.get("inReplyTo") == root:
                    found[comment["commentId"]] = comment["content"]
    return found


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A reply token sent again with different content is refused and changes nothing; the identical
    request with that token answers the first reply again, and a fresh token posts a second reply.
    """
    cc = ctx.client("codecommit")
    repo = ctx.unique_name("sim2real-behav-cc-")

    cc.create_repository(repositoryName=repo, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: cc.delete_repository(repositoryName=repo),
                             "RepositoryDoesNotExistException"))

    first = cc.put_file(repositoryName=repo, branchName="trunk", filePath="list.txt",
                        fileContent=b"alpha\n", commitMessage="alpha")["commitId"]
    second = cc.put_file(repositoryName=repo, branchName="trunk", filePath="list.txt",
                         fileContent=b"alpha\nbeta\n", parentCommitId=first,
                         commitMessage="beta")["commitId"]

    root = cc.post_comment_for_compared_commit(
        repositoryName=repo, beforeCommitId=first, afterCommitId=second, content="why beta?"
    )["comment"]["commentId"]

    token = ctx.unique_name("sim2real-reply-token-")
    original = "beta is needed downstream"
    reply = cc.post_comment_reply(inReplyTo=root, content=original,
                                  clientRequestToken=token)["comment"]
    assert reply["content"] == original, f"the reply was stored as {reply['content']!r}"
    reply_id = reply["commentId"]

    got = _refusal(lambda: cc.post_comment_reply(
        inReplyTo=root, content="beta is optional", clientRequestToken=token))
    assert got == ("IdempotencyParameterMismatchException", ""), (
        f"reusing the reply token with new content answered {got!r}"
    )

    again = cc.post_comment_reply(inReplyTo=root, content=original,
                                  clientRequestToken=token)["comment"]
    assert (again["commentId"], again["content"]) == (reply_id, original), (
        "repeating the identical tokened reply answered "
        f"{(again['commentId'] == reply_id, again['content'])!r} (same id?, content), "
        f"expected the first reply and {original!r}"
    )

    fresh = cc.post_comment_reply(inReplyTo=root, content="beta is optional",
                                  clientRequestToken=ctx.unique_name("sim2real-reply-token-"))
    fresh_id = fresh["comment"]["commentId"]
    assert fresh_id != reply_id, "a reply with a new token answered the first reply's id"

    want = {reply_id: original, fresh_id: "beta is optional"}
    seen = {}
    for _ in range(15):
        seen = _replies(cc, repo, first, second, root)
        if seen == want:
            break
        time.sleep(2)
    assert seen == want, (
        f"the thread holds replies {sorted(seen.values())!r}, "
        f"expected exactly {sorted(want.values())!r}"
    )

    kept = cc.get_comment(commentId=reply_id)["comment"]["content"]
    assert kept == original, f"the refused request changed the first reply to {kept!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
