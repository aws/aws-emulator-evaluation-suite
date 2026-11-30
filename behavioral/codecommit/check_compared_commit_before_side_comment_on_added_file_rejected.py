"""compared-commit-before-side-comment-on-added-file-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "compared-commit-before-side-comment-on-added-file-rejected"
GROUP = "error-semantics"
SERVICES = ["codecommit"]


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the comment was expected to be refused but was accepted: {answer!r}")


def _gone_ok(undo, *absent_codes):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return run_undo


def _sides(cc, repo, before, after):
    pages = cc.get_paginator("get_comments_for_compared_commit").paginate(
        repositoryName=repo, beforeCommitId=before, afterCommitId=after
    )
    return sorted(
        (d["location"]["filePath"], d["location"]["relativeFileVersion"])
        for p in pages for d in p["commentsForComparedCommitData"] for _ in d["comments"]
    )


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A line comment on the BEFORE side of a comparison is refused for a file the before commit lacks,
    and accepted on its AFTER side and on the BEFORE side of a file both commits hold.

    Reference: https://docs.aws.amazon.com/codecommit/latest/APIReference/API_Location.html
    """
    cc = ctx.client("codecommit")
    repo = ctx.unique_name("sim2real-behav-ccside-")
    cc.create_repository(repositoryName=repo, repositoryDescription="sim2real comment side")
    ctx.on_cleanup(_gone_ok(lambda: cc.delete_repository(repositoryName=repo),
                            "RepositoryDoesNotExistException"))

    before = cc.put_file(repositoryName=repo, branchName="main", filePath="web/index.html",
                         fileContent=b"<p>hello</p>\n")["commitId"]
    after = cc.create_commit(
        repositoryName=repo, branchName="main", parentCommitId=before,
        putFiles=[
            {"filePath": "web/index.html", "fileContent": b"<p>hello there</p>\n"},
            {"filePath": "web/style.css", "fileContent": b"p { color: teal; }\n"},
        ],
    )["commitId"]

    def post(path, side):
        return cc.post_comment_for_compared_commit(
            repositoryName=repo, beforeCommitId=before, afterCommitId=after,
            location={"filePath": path, "filePosition": 1, "relativeFileVersion": side},
            content=f"{side} side of {path}",
        )

    added_after = post("web/style.css", "AFTER")
    assert added_after["afterBlobId"] and not added_after.get("beforeBlobId"), (
        f"a comment on the added file reported blob ids before={added_after.get('beforeBlobId')!r} "
        f"after={added_after.get('afterBlobId')!r}; only the after side holds the file"
    )
    kept_before = post("web/index.html", "BEFORE")
    assert kept_before["beforeBlobId"] != kept_before["afterBlobId"], (
        "the edited file reported the same blob on both sides of the comparison"
    )

    got = _refusal(lambda: post("web/style.css", "BEFORE"))
    assert got == (
        "InvalidRelativeFileVersionEnumException",
        "You can only comment on existing files. You attempted to comment on a file that does not "
        "exist in this portion of the comparison between commits: BEFORE. Either the file has been "
        "deleted, or has not been added to the repository at the time of this commit. Try commenting "
        "on the file in the other commit portion of the comparison.",
    ), f"a BEFORE-side comment on a file added by the after commit answered {got!r}"

    sides = _sides(cc, repo, before, after)
    assert sides == [("web/index.html", "BEFORE"), ("web/style.css", "AFTER")], (
        f"the comparison's comments sit on {sides!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
