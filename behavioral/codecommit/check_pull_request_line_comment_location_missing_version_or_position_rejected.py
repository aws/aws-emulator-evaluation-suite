"""pull-request-line-comment-location-missing-version-or-position-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pull-request-line-comment-location-missing-version-or-position-rejected"
GROUP = "comments"
SERVICES = ["codecommit"]

_FILE = "config/limits.ini"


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


def _anchored(cc, pr_id: str, repo: str, pair: tuple[str, str], want: int,
              budget_s: float = 60.0) -> list[tuple]:
    """(filePath, filePosition, version, content) per comment, once ``want`` are listed."""
    deadline = time.monotonic() + budget_s
    while True:
        rows = []
        pages = cc.get_paginator("get_comments_for_pull_request").paginate(
            pullRequestId=pr_id, repositoryName=repo, beforeCommitId=pair[0],
            afterCommitId=pair[1],
        )
        for page in pages:
            for block in page["commentsForPullRequestData"]:
                loc = block.get("location") or {}
                for c in block["comments"]:
                    rows.append((loc.get("filePath"), loc.get("filePosition"),
                                 loc.get("relativeFileVersion"), c["content"]))
        if len(rows) >= want:
            return rows
        if time.monotonic() > deadline:
            raise AssertionError(f"the pull request listed {rows!r} after {budget_s}s")
        time.sleep(1)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A line comment on a pull request needs both the file version and the line position:
    leaving either out of the location is refused, and no comment is stored.

    Reference: https://docs.aws.amazon.com/codecommit/latest/APIReference/API_Location.html
    """
    cc = ctx.client("codecommit")
    repo = ctx.unique_name("sim2real-behav-ccloc-")
    cc.create_repository(repositoryName=repo, repositoryDescription="sim2real line comment",
                         tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: cc.delete_repository(repositoryName=repo),
                             "RepositoryDoesNotExistException"))

    base = cc.create_commit(
        repositoryName=repo, branchName="main", commitMessage="limits",
        putFiles=[{"filePath": _FILE, "fileContent": b"[pool]\nsize = 4\nidle = 30\n"}],
    )["commitId"]
    cc.create_branch(repositoryName=repo, branchName="raise-pool", commitId=base)
    cc.create_commit(
        repositoryName=repo, branchName="raise-pool", parentCommitId=base,
        commitMessage="raise pool", putFiles=[
            {"filePath": _FILE, "fileContent": b"[pool]\nsize = 16\nidle = 30\n"}],
    )
    pr = cc.create_pull_request(
        title="raise the pool size",
        targets=[{"repositoryName": repo, "sourceReference": "raise-pool",
                  "destinationReference": "main"}],
    )["pullRequest"]
    pr_id = pr["pullRequestId"]
    target = pr["pullRequestTargets"][0]

    def post(location: dict, content: str):
        return lambda: cc.post_comment_for_pull_request(
            pullRequestId=pr_id, repositoryName=repo,
            beforeCommitId=target["destinationCommit"], afterCommitId=target["sourceCommit"],
            content=content, location=location,
        )

    got = _refusal(post({"filePath": _FILE, "filePosition": 2}, "no version given"))
    assert got == ("InvalidFileLocationException", "RelativeFileVersion is not provided"), (
        f"a location without relativeFileVersion answered {got!r}"
    )
    got = _refusal(post({"filePath": _FILE, "relativeFileVersion": "AFTER"}, "no line given"))
    assert got == ("InvalidFileLocationException", "FilePosition is not provided"), (
        f"a location without filePosition answered {got!r}"
    )

    placed = post({"filePath": _FILE, "filePosition": 2, "relativeFileVersion": "AFTER"},
                  "Is 16 within the server limit?")()
    assert placed["location"] == {"filePath": _FILE, "filePosition": 2,
                                  "relativeFileVersion": "AFTER"}, (
        f"the complete location was stored as {placed['location']!r}"
    )

    rows = _anchored(cc, pr_id, repo,
                    (target["destinationCommit"], target["sourceCommit"]), 1)
    assert rows == [(_FILE, 2, "AFTER", "Is 16 within the server limit?")], (
        f"only the complete location should hold a comment; the pull request lists {rows!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
