"""content-deleted-comment-stays-in-its-thread-beside-its-reply."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "content-deleted-comment-stays-in-its-thread-beside-its-reply"
GROUP = "comments"
SERVICES = ["codecommit"]

_OPENER = "Should this loop bound be configurable?"
_ANSWER = "Yes, read it from the settings file."
_HEX_ID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_COMMENT_ID = rf"{_HEX_ID}(?::{_HEX_ID})*"


def _thread(cc, repo: str, before: str, after: str) -> dict:
    """commentId -> comment for every comment on the compared commits, all pages."""
    found: dict = {}
    kwargs = {"repositoryName": repo, "beforeCommitId": before, "afterCommitId": after}
    while True:
        page = cc.get_comments_for_compared_commit(**kwargs)
        for block in page["commentsForComparedCommitData"]:
            for comment in block["comments"]:
                found[comment["commentId"]] = comment
        token = page.get("nextToken")
        if not token:
            return found
        kwargs["nextToken"] = token


def _until(read, ready, what: str, budget_s: float = 60.0):
    """Poll ``read()`` until ``ready(value)``; raise naming ``what`` with the last value."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ready(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s}s; last read {value!r}")
        time.sleep(1.0)


def _cleanup_repo(cc, name: str):
    def undo() -> None:
        try:
            cc.delete_repository(repositoryName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "RepositoryDoesNotExistException":
                raise

    return undo


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """DeleteCommentContent returns the comment marked deleted with no content, and the thread read
    still lists it, so its reply keeps pointing at it and keeps its own content.

    Reference: https://docs.aws.amazon.com/codecommit/latest/userguide/how-to-commit-comment.html
    """
    cc = ctx.client("codecommit")
    repo = ctx.unique_name("sim2real-cc-thread-")
    cc.create_repository(repositoryName=repo, tags={"sim2real": CHECK})
    ctx.on_cleanup(_cleanup_repo(cc, repo))

    before = cc.create_commit(
        repositoryName=repo, branchName="main", commitMessage="first",
        putFiles=[{"filePath": "loop.py", "fileContent": b"for i in range(10):\n    pass\n"}],
    )["commitId"]
    assert re.fullmatch(r"[0-9a-f]{40}", before), f"the first commitId has an unexpected form: {before!r}"
    after = cc.create_commit(
        repositoryName=repo, branchName="main", parentCommitId=before, commitMessage="second",
        putFiles=[{"filePath": "loop.py", "fileContent": b"for i in range(20):\n    pass\n"}],
    )["commitId"]
    assert re.fullmatch(r"[0-9a-f]{40}", after) and after != before, (
        f"the second commitId has an unexpected form or repeats the first: {after!r}"
    )

    opener = cc.post_comment_for_compared_commit(
        repositoryName=repo, beforeCommitId=before, afterCommitId=after, content=_OPENER,
    )["comment"]
    opener_id = opener["commentId"]
    assert re.fullmatch(_COMMENT_ID, opener_id), f"the comment id has an unexpected form: {opener_id!r}"
    reply = cc.post_comment_reply(inReplyTo=opener_id, content=_ANSWER)["comment"]
    reply_id = reply["commentId"]
    assert re.fullmatch(_COMMENT_ID, reply_id) and reply_id != opener_id, (
        f"the reply id has an unexpected form or repeats the parent: {reply_id!r}"
    )
    _until(lambda: _thread(cc, repo, before, after), lambda t: {opener_id, reply_id} <= set(t),
           "both comments listed in the thread")

    gone = cc.delete_comment_content(commentId=opener_id)["comment"]
    assert (gone["commentId"], gone["deleted"]) == (opener_id, True), (
        f"DeleteCommentContent returned id match {gone['commentId'] == opener_id} and "
        f"deleted={gone.get('deleted')!r}, expected the same comment with deleted=True"
    )
    assert gone.get("content", "") == "", f"the deleted comment still carries {gone['content']!r}"

    thread = _until(lambda: _thread(cc, repo, before, after),
                    lambda t: opener_id in t and t[opener_id].get("deleted") is True,
                    "the thread listing the opener as deleted")
    listed_opener = thread[opener_id]
    assert listed_opener.get("content", "") == "", (
        f"the thread lists the deleted comment with content {listed_opener['content']!r}"
    )
    assert reply_id in thread, f"the reply left the thread: {sorted(thread)!r}"
    listed_reply = thread[reply_id]
    assert (listed_reply["deleted"], listed_reply["content"], listed_reply["inReplyTo"]) == (
        False, _ANSWER, opener_id
    ), (
        f"the reply is listed as deleted={listed_reply.get('deleted')!r}, content "
        f"{listed_reply.get('content')!r}, in reply to the opener: "
        f"{listed_reply.get('inReplyTo') == opener_id}"
    )

    direct = cc.get_comment(commentId=reply_id)["comment"]
    assert (direct["content"], direct["inReplyTo"]) == (_ANSWER, opener_id), (
        f"GetComment on the reply answered content {direct.get('content')!r}, in reply to the "
        f"opener: {direct.get('inReplyTo') == opener_id}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
