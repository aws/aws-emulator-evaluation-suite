"""update-comment-over-the-comment-size-limit-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'update-comment-over-the-comment-size-limit-rejected'
GROUP = 'comments'
SERVICES = ['codecommit']

LIMIT = 10240
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
COMMENT_ID = rf"{_UUID}:{_UUID}"


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message", "")
    raise AssertionError(f"the request was accepted instead of refused: {answer!r}")


def _teardown(undo, *gone_codes):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise
    return run_undo


def _body(size: int) -> str:
    """A comment of exactly ``size`` characters with a readable, position-dependent pattern."""
    unit = "0123456789abcdef"
    return (unit * (size // len(unit) + 1))[:size]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """Editing a comment to exactly 10,240 characters succeeds, one more is refused with
    CommentContentSizeLimitExceededException, and the stored comment keeps the accepted text.

    Reference: https://docs.aws.amazon.com/codecommit/latest/userguide/limits.html
    """
    cc = ctx.client("codecommit")
    repo = ctx.unique_name("sim2real-cmtsize-")

    cc.create_repository(repositoryName=repo, repositoryDescription="sim2real comment size",
                         tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: cc.delete_repository(repositoryName=repo),
                             "RepositoryDoesNotExistException"))

    commit = cc.put_file(repositoryName=repo, branchName="main", filePath="notes/plan.md",
                         fileContent=b"line one\nline two\n",
                         commitMessage="add plan")["commitId"]
    assert re.fullmatch(r"[0-9a-f]{40}", commit), f"PutFile returned commit id {commit!r}"

    posted = cc.post_comment_for_compared_commit(
        repositoryName=repo, afterCommitId=commit, content="first draft")["comment"]
    comment_id = posted["commentId"]
    assert isinstance(comment_id, str) and re.fullmatch(COMMENT_ID, comment_id), (
        f"PostCommentForComparedCommit returned comment id {comment_id!r}"
    )

    at_limit = _body(LIMIT)
    edited = cc.update_comment(commentId=comment_id, content=at_limit)["comment"]
    assert len(edited["content"]) == LIMIT, (
        f"an edit of {LIMIT} characters came back {len(edited['content'])} characters long"
    )

    over = _body(LIMIT + 1)
    got = _refusal(lambda: cc.update_comment(commentId=comment_id, content=over))
    want = ("CommentContentSizeLimitExceededException", f"The size limit for comments is {LIMIT}")
    assert got == want, f"an edit of {LIMIT + 1} characters answered {got!r}, want {want!r}"

    stored = cc.get_comment(commentId=comment_id)["comment"]
    assert stored["content"] == at_limit, (
        f"after the refused edit GetComment holds {len(stored['content'])} characters "
        f"starting {stored['content'][:40]!r}; want the {LIMIT}-character accepted edit"
    )

    pages = cc.get_paginator("get_comments_for_compared_commit").paginate(
        repositoryName=repo, afterCommitId=commit)
    listed = [(c["commentId"], len(c.get("content", "")))
              for page in pages for block in page["commentsForComparedCommitData"]
              for c in block["comments"]]
    assert listed == [(comment_id, LIMIT)], (
        f"the commit's comment listing shows {listed!r}; want only the edited comment at {LIMIT}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
