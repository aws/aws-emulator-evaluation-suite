"""pull-request-comment-naming-another-repository-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pull-request-comment-naming-another-repository-rejected"
GROUP = "pull-requests"
SERVICES = ["codecommit"]

_REMARK = "Why does this value change?"


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _new_repository(ctx, cc, prefix: str) -> str:
    name = ctx.unique_name(prefix)
    cc.create_repository(repositoryName=name, repositoryDescription="pull request scope",
                         tags={"sim2real": CHECK})

    def undo() -> None:
        try:
            cc.delete_repository(repositoryName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "RepositoryDoesNotExistException":
                raise

    ctx.on_cleanup(undo)
    return name


def _listed_ids(cc, repo: str) -> list[str]:
    """Every pull request id ListPullRequests reports for ``repo``."""
    return [
        i for page in cc.get_paginator("list_pull_requests").paginate(repositoryName=repo)
        for i in page["pullRequestIds"]
    ]


def _poll_remarks(cc, pr_id: str, want: list[str]) -> list[str]:
    """Comment contents on ``pr_id`` once they equal ``want``; raises if they never do."""
    seen: list[str] = []
    for _ in range(15):
        threads = cc.get_comments_for_pull_request(pullRequestId=pr_id)
        seen = [c["content"] for t in threads["commentsForPullRequestData"] for c in t["comments"]]
        if seen == want:
            return seen
        time.sleep(1)
    raise AssertionError(f"the pull request listed comments {seen!r}, want {want!r}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A pull request comment is accepted only under the repository the pull request targets;
    naming another live repository is refused and stores no comment on the pull request.
    """
    cc = ctx.client("codecommit")
    home = _new_repository(ctx, cc, "sim2real-behav-cc-prhome-")
    other = _new_repository(ctx, cc, "sim2real-behav-cc-prother-")

    base = cc.create_commit(
        repositoryName=home, branchName="main", commitMessage="settings",
        putFiles=[{"filePath": "config.ini", "fileContent": b"[core]\nlevel = 1\n"}],
    )["commitId"]
    cc.create_branch(repositoryName=home, branchName="tune", commitId=base)
    head = cc.create_commit(
        repositoryName=home, branchName="tune", parentCommitId=base, commitMessage="raise level",
        putFiles=[{"filePath": "config.ini", "fileContent": b"[core]\nlevel = 2\n"}],
    )["commitId"]
    cc.create_commit(
        repositoryName=other, branchName="main", commitMessage="unrelated",
        putFiles=[{"filePath": "readme.txt", "fileContent": b"another project\n"}],
    )
    pr_id = cc.create_pull_request(
        title="Raise the level",
        targets=[{"repositoryName": home, "sourceReference": "tune",
                  "destinationReference": "main"}],
    )["pullRequest"]["pullRequestId"]

    def post(repo: str):
        return cc.post_comment_for_pull_request(
            pullRequestId=pr_id, repositoryName=repo, beforeCommitId=base, afterCommitId=head,
            content=_REMARK,
        )

    got = _refusal(lambda: post(other))
    assert got == ("RepositoryNotAssociatedWithPullRequestException", ""), (
        f"a comment naming a repository the pull request does not target answered {got!r}"
    )
    threads = cc.get_comments_for_pull_request(pullRequestId=pr_id)["commentsForPullRequestData"]
    assert threads == [], f"the refused comment was stored: {threads!r}"

    stored = post(home)
    assert (stored["repositoryName"], stored["comment"]["content"]) == (home, _REMARK), (
        f"the comment under the targeted repository came back with content "
        f"{stored['comment']['content']!r} on a {len(stored['repositoryName'])}-char repository"
    )
    _poll_remarks(cc, pr_id, [_REMARK])

    home_listed: list[str] = []
    for _ in range(15):
        home_listed = _listed_ids(cc, home)
        if pr_id in home_listed:
            break
        time.sleep(1)
    assert pr_id in home_listed, (
        f"the targeted repository never listed the pull request; it listed {len(home_listed)}"
    )
    listed = _listed_ids(cc, other)
    assert pr_id not in listed, f"the other repository lists the pull request among {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
