"""compared-commit-comment-token-reused-with-new-content-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "compared-commit-comment-token-reused-with-new-content-rejected"
GROUP = "idempotency"
SERVICES = ["codecommit"]


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the reused token was expected to be refused but was accepted: {answer!r}")


def _gone_ok(undo, *absent_codes):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return run_undo


def _comments(cc, repo, before, after):
    pages = cc.get_paginator("get_comments_for_compared_commit").paginate(
        repositoryName=repo, beforeCommitId=before, afterCommitId=after
    )
    return {
        c["commentId"]: c["content"]
        for p in pages for d in p["commentsForComparedCommitData"] for c in d["comments"]
    }


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Resending a compared-commit comment with its client request token returns the first comment,
    and the same token with changed content is refused with IdempotencyParameterMismatchException.

    Reference: https://docs.aws.amazon.com/codecommit/latest/APIReference/API_PostCommentForComparedCommit.html
    """
    cc = ctx.client("codecommit")
    repo = ctx.unique_name("sim2real-behav-cctok-")
    cc.create_repository(repositoryName=repo, repositoryDescription="sim2real comment token reuse")
    ctx.on_cleanup(_gone_ok(lambda: cc.delete_repository(repositoryName=repo),
                            "RepositoryDoesNotExistException"))

    first = cc.put_file(repositoryName=repo, branchName="main", filePath="lib/calc.py",
                        fileContent=b"def add(a, b):\n    return a + b\n")["commitId"]
    second = cc.put_file(repositoryName=repo, branchName="main", filePath="lib/calc.py",
                         fileContent=b"def add(a, b):\n    return b + a\n",
                         parentCommitId=first)["commitId"]
    token = ctx.unique_name("sim2real-tok-")

    def post(text, request_token):
        return cc.post_comment_for_compared_commit(
            repositoryName=repo, beforeCommitId=first, afterCommitId=second,
            content=text, clientRequestToken=request_token,
        )["comment"]

    original = post("operands swapped on purpose?", token)
    replay = post("operands swapped on purpose?", token)
    assert replay["commentId"] == original["commentId"], (
        "an identical resend with the same token created a second comment instead of "
        "returning the first"
    )
    assert replay["clientRequestToken"] == token, (
        f"the replayed comment carries token {replay.get('clientRequestToken')!r}, not the one sent"
    )

    got = _refusal(lambda: post("never mind, looks fine", token))
    assert got == ("IdempotencyParameterMismatchException", ""), (
        f"reusing the token with different content answered {got!r}"
    )

    stored = _comments(cc, repo, first, second)
    assert stored == {original["commentId"]: "operands swapped on purpose?"}, (
        f"after the refused resend the comparison holds {stored!r}; expected only the original comment"
    )

    fresh = post("never mind, looks fine", ctx.unique_name("sim2real-tok-"))
    assert fresh["commentId"] != original["commentId"], "a new token returned the original comment"
    stored = _comments(cc, repo, first, second)
    assert sorted(stored.values()) == ["never mind, looks fine", "operands swapped on purpose?"], (
        f"with a fresh token the changed content should post as a second comment; found {stored!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
