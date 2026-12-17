"""comment-token-spent-on-one-comparison-rejected-on-another."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "comment-token-spent-on-one-comparison-rejected-on-another"
GROUP = "comments"
SERVICES = ["codecommit"]

_REMARK = "please split this change"
_SHA1 = re.compile("[0-9a-f]{40}")
_UUID = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_COMMENT = re.compile(f"{_UUID}:{_UUID}")


def _undo(call, *not_found: str):
    """Cleanup wrapper: the named not-found codes mean done, every other error raises."""

    def _do() -> None:
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return _do


def _denial(call):
    """(code, message) of the error ``call`` raises; raises AssertionError if it succeeds."""
    try:
        got = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was accepted, answering {got!r}")


def _comment_ids(cc, repo: str, before: str, after: str) -> set:
    ids, token = set(), None
    while True:
        page = cc.get_comments_for_compared_commit(
            repositoryName=repo, beforeCommitId=before, afterCommitId=after,
            **({"nextToken": token} if token else {}),
        )
        for block in page.get("commentsForComparedCommitData", []):
            ids.update(c["commentId"] for c in block.get("comments", []))
        token = page.get("nextToken")
        if not token:
            return ids


def _converged(read, want: set, what: str, budget_s: float = 60.0) -> set:
    deadline = time.monotonic() + budget_s
    while True:
        seen = read()
        if seen == want:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: wanted {len(want)} id(s), last read {len(seen)}")
        time.sleep(1.0)


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A client request token is unique to the comment it created: reusing it, with the same content,
    for a comment on a different commit comparison is refused with IdempotencyParameterMismatchException,
    while a fresh token posts there and each comparison lists only its own comment.
    """
    cc = ctx.client("codecommit")
    repo = ctx.unique_name("sim2real-cc-tokscope-")
    cc.create_repository(repositoryName=repo, tags={"sim2real": CHECK})
    ctx.on_cleanup(_undo(lambda: cc.delete_repository(repositoryName=repo), "RepositoryDoesNotExistException"))

    c0 = cc.put_file(
        repositoryName=repo, branchName="main", filePath="app.py",
        fileContent=b"print('a')\n", commitMessage="one",
    )["commitId"]
    c1 = cc.put_file(
        repositoryName=repo, branchName="main", filePath="app.py",
        fileContent=b"print('b')\n", parentCommitId=c0, commitMessage="two",
    )["commitId"]
    c2 = cc.put_file(
        repositoryName=repo, branchName="main", filePath="app.py",
        fileContent=b"print('c')\n", parentCommitId=c1, commitMessage="three",
    )["commitId"]
    for label, cid in (("first", c0), ("second", c1), ("third", c2)):
        assert isinstance(cid, str) and _SHA1.fullmatch(cid), (
            f"the {label} commit id {cid!r} is not a 40-character lowercase hex object id"
        )
    assert len({c0, c1, c2}) == 3, "three successive commits did not get three distinct commit ids"

    spent = str(uuid.uuid4())
    first = cc.post_comment_for_compared_commit(
        repositoryName=repo, beforeCommitId=c0, afterCommitId=c1,
        content=_REMARK, clientRequestToken=spent,
    )["comment"]
    assert first.get("clientRequestToken") == spent and first.get("content") == _REMARK, (
        f"the first comment echoes token match {first.get('clientRequestToken') == spent!r} and "
        f"content {first.get('content')!r}"
    )
    assert isinstance(first.get("commentId"), str) and _COMMENT.fullmatch(first["commentId"]), (
        f"the first comment id {first.get('commentId')!r} is not two colon-joined UUIDs"
    )

    code, message = _denial(
        lambda: cc.post_comment_for_compared_commit(
            repositoryName=repo, beforeCommitId=c1, afterCommitId=c2,
            content=_REMARK, clientRequestToken=spent,
        )
    )
    assert (code, message) == ("IdempotencyParameterMismatchException", ""), (
        f"reusing the token on another comparison answered {(code, message)!r}"
    )

    fresh = cc.post_comment_for_compared_commit(
        repositoryName=repo, beforeCommitId=c1, afterCommitId=c2,
        content=_REMARK, clientRequestToken=str(uuid.uuid4()),
    )["comment"]
    assert isinstance(fresh.get("commentId"), str) and _COMMENT.fullmatch(fresh["commentId"]), (
        f"the fresh-token comment id {fresh.get('commentId')!r} is not two colon-joined UUIDs"
    )
    assert fresh["commentId"] != first["commentId"], "a fresh token returned the earlier comment"

    _converged(
        lambda: _comment_ids(cc, repo, c1, c2), {fresh["commentId"]},
        "the second comparison listing only the fresh-token comment",
    )
    _converged(
        lambda: _comment_ids(cc, repo, c0, c1), {first["commentId"]},
        "the first comparison listing only its own comment",
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
