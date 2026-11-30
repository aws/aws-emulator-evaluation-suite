"""compared-commit-line-comment-missing-half-of-location-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "compared-commit-line-comment-missing-half-of-location-rejected"
GROUP = "error-semantics"
SERVICES = ["codecommit"]

_FILE = "src/main.go"


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the partial location was expected to be refused but was accepted: {answer!r}")


def _gone_ok(undo, *absent_codes):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return run_undo


def _anchors(cc, repo, before, after):
    pages = cc.get_paginator("get_comments_for_compared_commit").paginate(
        repositoryName=repo, beforeCommitId=before, afterCommitId=after
    )
    return sorted(
        (
            (
                d.get("location", {}).get("filePath"),
                d.get("location", {}).get("filePosition"),
                d.get("location", {}).get("relativeFileVersion"),
                c["content"],
            )
            for p in pages for d in p["commentsForComparedCommitData"] for c in d["comments"]
        ),
        key=lambda row: row[3],
    )


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A compared-commit comment may anchor to a whole file or to a line with both its position and
    side; a line position without a side, or a side without a position, is InvalidFileLocationException.

    Reference: https://docs.aws.amazon.com/codecommit/latest/userguide/how-to-commit-comment.html
    """
    cc = ctx.client("codecommit")
    repo = ctx.unique_name("sim2real-behav-ccloc-")
    cc.create_repository(repositoryName=repo, repositoryDescription="sim2real comment location")
    ctx.on_cleanup(_gone_ok(lambda: cc.delete_repository(repositoryName=repo),
                            "RepositoryDoesNotExistException"))

    old = cc.put_file(repositoryName=repo, branchName="main", filePath=_FILE,
                      fileContent=b"package main\n\nfunc main() {}\n")["commitId"]
    new = cc.put_file(repositoryName=repo, branchName="main", filePath=_FILE,
                      fileContent=b"package main\n\nfunc main() { run() }\n",
                      parentCommitId=old)["commitId"]

    def post(location, text):
        return cc.post_comment_for_compared_commit(
            repositoryName=repo, beforeCommitId=old, afterCommitId=new,
            location=location, content=text,
        )

    post({"filePath": _FILE}, "whole-file remark")
    post({"filePath": _FILE, "filePosition": 3, "relativeFileVersion": "AFTER"}, "line remark")

    got = _refusal(lambda: post({"filePath": _FILE, "filePosition": 3}, "no side given"))
    assert got == ("InvalidFileLocationException", "RelativeFileVersion is not provided"), (
        f"a line position without relativeFileVersion answered {got!r}"
    )
    got = _refusal(lambda: post({"filePath": _FILE, "relativeFileVersion": "AFTER"}, "no line given"))
    assert got == ("InvalidFileLocationException", "FilePosition is not provided"), (
        f"relativeFileVersion without a filePosition answered {got!r}"
    )

    anchors = _anchors(cc, repo, old, new)
    assert anchors == [
        (_FILE, 3, "AFTER", "line remark"),
        (_FILE, None, None, "whole-file remark"),
    ], f"the comparison's comments are anchored as {anchors!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
