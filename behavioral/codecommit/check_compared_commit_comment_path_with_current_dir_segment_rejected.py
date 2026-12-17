"""compared-commit-comment-path-with-current-dir-segment-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "compared-commit-comment-path-with-current-dir-segment-rejected"
GROUP = "comments"
SERVICES = ["codecommit"]

_PATH = "notes/2024/plan.md"
_DOTTED = "notes/./2024/plan.md"
_COMMIT_ID = re.compile(r"[0-9a-f]{40}")


def _refused(call) -> tuple[str, str]:
    """(code, message) ``call`` is refused with; raises with the answer when it is accepted."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the comment was stored: {answer!r}")


def _delete_quietly_if_gone(delete, *gone: str):
    def wrapped() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return wrapped


def _stored(cc, repo: str, before: str, after: str, budget_s: float = 60.0) -> list:
    """(filePath, filePosition, content) of the comparison's comments once any are listed."""
    deadline = time.monotonic() + budget_s
    while True:
        found = []
        for page in cc.get_paginator("get_comments_for_compared_commit").paginate(
            repositoryName=repo, beforeCommitId=before, afterCommitId=after
        ):
            for group in page["commentsForComparedCommitData"]:
                loc = group.get("location") or {}
                found += [(loc.get("filePath"), loc.get("filePosition"), c["content"])
                          for c in group["comments"]]
        if found or time.monotonic() > deadline:
            return found
        time.sleep(1)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A comparison comment whose file path holds a '/./' segment is refused as a relative path,
    and the same file named without the segment takes the comment on the requested line.

    Reference: https://docs.aws.amazon.com/codecommit/latest/userguide/limits.html
    """
    cc = ctx.client("codecommit")
    repo = ctx.unique_name("sim2real-behav-ccdot-")
    cc.create_repository(repositoryName=repo, repositoryDescription="sim2real dot segment",
                         tags={"sim2real": CHECK})
    ctx.on_cleanup(_delete_quietly_if_gone(lambda: cc.delete_repository(repositoryName=repo),
                                           "RepositoryDoesNotExistException"))

    first = cc.create_commit(
        repositoryName=repo, branchName="main", commitMessage="draft plan",
        putFiles=[{"filePath": _PATH, "fileContent": b"# Plan\n\n- ship\n"}],
    )["commitId"]
    assert _COMMIT_ID.fullmatch(first), f"the first commit returned id {first!r}"
    second = cc.create_commit(
        repositoryName=repo, branchName="main", parentCommitId=first, commitMessage="add step",
        putFiles=[{"filePath": _PATH, "fileContent": b"# Plan\n\n- test\n- ship\n"}],
    )["commitId"]
    assert _COMMIT_ID.fullmatch(second), f"the second commit returned id {second!r}"
    assert first != second, f"the second commit returned the first commit's id {second!r}"

    def remark(path: str, text: str):
        return lambda: cc.post_comment_for_compared_commit(
            repositoryName=repo, beforeCommitId=first, afterCommitId=second, content=text,
            location={"filePath": path, "filePosition": 3, "relativeFileVersion": "AFTER"},
        )

    got = _refused(remark(_DOTTED, "via a dot segment"))
    assert got == (
        "InvalidPathException",
        "The path is not valid. The path is a relative path. For more information about "
        "limitations for file paths, see Limits in the AWS CodeCommit User Guide.",
    ), f"a comment on {_DOTTED!r} answered {got!r}"

    kept = remark(_PATH, "Testing comes first.")()
    assert kept["location"]["filePath"] == _PATH and kept["location"]["filePosition"] == 3, (
        f"the comment on the plain path was anchored at {kept['location']!r}"
    )
    assert kept["comment"]["content"] == "Testing comes first.", (
        f"the stored comment reads {kept['comment'].get('content')!r}"
    )

    found = _stored(cc, repo, first, second)
    assert found == [(_PATH, 3, "Testing comes first.")], (
        f"only the plainly named comment should be stored; the comparison lists {found!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
