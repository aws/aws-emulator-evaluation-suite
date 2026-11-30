"""compared-commit-comment-path-with-parent-or-empty-segment-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "compared-commit-comment-path-with-parent-or-empty-segment-rejected"
GROUP = "comments"
SERVICES = ["codecommit"]

_LIMITS = "For more information about limitations for file paths, see Limits in the AWS CodeCommit User Guide."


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


def _listed(cc, repo: str, before: str, after: str, want: int, budget_s: float = 60.0) -> list:
    """(filePath, content) per comment on the comparison, once ``want`` are listed."""
    deadline = time.monotonic() + budget_s
    while True:
        rows = []
        pages = cc.get_paginator("get_comments_for_compared_commit").paginate(
            repositoryName=repo, beforeCommitId=before, afterCommitId=after
        )
        for page in pages:
            for block in page["commentsForComparedCommitData"]:
                path = (block.get("location") or {}).get("filePath")
                rows.extend((path, c["content"]) for c in block["comments"])
        if len(rows) >= want:
            return rows
        if time.monotonic() > deadline:
            raise AssertionError(f"the comparison listed {rows!r} after {budget_s}s")
        time.sleep(1)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A comment on a commit comparison is refused when its file path climbs with '..' or holds
    an empty directory name, and the same file named plainly takes the comment.

    Reference: https://docs.aws.amazon.com/codecommit/latest/APIReference/API_PostCommentForComparedCommit.html
    """
    cc = ctx.client("codecommit")
    repo = ctx.unique_name("sim2real-behav-ccpath-")
    cc.create_repository(repositoryName=repo, repositoryDescription="sim2real compared path",
                         tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: cc.delete_repository(repositoryName=repo),
                             "RepositoryDoesNotExistException"))

    before = cc.create_commit(
        repositoryName=repo, branchName="main", commitMessage="docs",
        putFiles=[{"filePath": "docs/guide/intro.txt", "fileContent": b"hello\nworld\n"}],
    )["commitId"]
    after = cc.create_commit(
        repositoryName=repo, branchName="main", parentCommitId=before, commitMessage="reword",
        putFiles=[{"filePath": "docs/guide/intro.txt", "fileContent": b"hello\nreader\n"}],
    )["commitId"]

    def post(path: str, content: str):
        return lambda: cc.post_comment_for_compared_commit(
            repositoryName=repo, beforeCommitId=before, afterCommitId=after, content=content,
            location={"filePath": path, "filePosition": 2, "relativeFileVersion": "AFTER"},
        )

    got = _refusal(post("../docs/guide/intro.txt", "climbing path"))
    assert got == ("InvalidPathException",
                   f"The path is not valid. The path is a relative path. {_LIMITS}"), (
        f"a path starting with '..' answered {got!r}"
    )
    got = _refusal(post("docs//guide/intro.txt", "doubled slash"))
    assert got == ("InvalidPathException",
                   f"The path is not valid. The path contains an empty directory name. {_LIMITS}"), (
        f"a path with an empty directory name answered {got!r}"
    )

    placed = post("docs/guide/intro.txt", "Say who the reader is.")()
    assert placed["location"]["filePath"] == "docs/guide/intro.txt", (
        f"the plain path was stored as {placed['location']!r}"
    )
    assert placed["afterBlobId"] != placed["beforeBlobId"], (
        "the comment anchors to the same blob on both sides of a changed file"
    )

    rows = _listed(cc, repo, before, after, 1)
    assert rows == [("docs/guide/intro.txt", "Say who the reader is.")], (
        f"only the plain path should hold a comment; the comparison lists {rows!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
