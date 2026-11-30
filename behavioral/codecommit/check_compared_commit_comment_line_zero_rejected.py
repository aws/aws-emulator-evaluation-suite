"""compared-commit-comment-line-zero-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "compared-commit-comment-line-zero-rejected"
GROUP = "error-semantics"
SERVICES = ["codecommit"]

_FILE = "notes/todo.md"
_LINES = b"- one\n- two\n- three\n"


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the line number was expected to be refused but was accepted: {answer!r}")


def _gone_ok(undo, *absent_codes):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return run_undo


def _positions(cc, repo, before, after):
    pages = cc.get_paginator("get_comments_for_compared_commit").paginate(
        repositoryName=repo, beforeCommitId=before, afterCommitId=after
    )
    return sorted(
        d["location"]["filePosition"]
        for p in pages for d in p["commentsForComparedCommitData"] for _ in d["comments"]
    )


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Line comments are numbered from 1: line 1 and the file's last line are accepted, while line 0
    and a negative line are refused with InvalidFilePositionException.

    Reference: https://docs.aws.amazon.com/codecommit/latest/APIReference/API_Location.html
    """
    cc = ctx.client("codecommit")
    repo = ctx.unique_name("sim2real-behav-ccline-")
    cc.create_repository(repositoryName=repo, repositoryDescription="sim2real comment line")
    ctx.on_cleanup(_gone_ok(lambda: cc.delete_repository(repositoryName=repo),
                            "RepositoryDoesNotExistException"))

    before = cc.put_file(repositoryName=repo, branchName="main", filePath=_FILE,
                         fileContent=b"- one\n")["commitId"]
    after = cc.put_file(repositoryName=repo, branchName="main", filePath=_FILE,
                        fileContent=_LINES, parentCommitId=before)["commitId"]
    last = _LINES.count(b"\n")

    def post(line):
        return cc.post_comment_for_compared_commit(
            repositoryName=repo, beforeCommitId=before, afterCommitId=after,
            location={"filePath": _FILE, "filePosition": line, "relativeFileVersion": "AFTER"},
            content=f"about line {line}",
        )

    for line in (1, last):
        anchored = post(line)["location"]
        assert anchored["filePosition"] == line, f"a comment on line {line} was anchored at {anchored!r}"

    message = (
        "The line number is not valid. Either the line number was 0 or a negative number. Check to "
        "make sure you've included the positive value of the line number in the file for the comment, "
        "and try again."
    )
    for line in (0, -1):
        got = _refusal(lambda line=line: post(line))
        assert got == ("InvalidFilePositionException", message), (
            f"a comment on line {line} answered {got!r}"
        )

    positions = _positions(cc, repo, before, after)
    assert positions == [1, last], f"the comparison's comments sit on lines {positions!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
