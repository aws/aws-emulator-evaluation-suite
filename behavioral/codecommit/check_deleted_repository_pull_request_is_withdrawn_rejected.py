"""deleted-repository-pull-request-is-withdrawn-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-repository-pull-request-is-withdrawn-rejected"
GROUP = "pull-requests"
SERVICES = ["codecommit"]

_REMARK = "Does the second line belong here?"
_GONE_HEAD = "The following pull request ID does not exist in the specified repository: "
_GONE_TAIL = ". To get a list of valid pull requests for this repository, use ListPullRequests."


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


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


def _listed_ids(cc, repo: str) -> list[str]:
    """Every pull request id ListPullRequests reports for ``repo``."""
    return [
        i for page in cc.get_paginator("list_pull_requests").paginate(repositoryName=repo)
        for i in page["pullRequestIds"]
    ]


def _poll_listed(cc, repo: str, pr_id: str) -> None:
    """Return once ``repo`` lists ``pr_id``; raises if it never does."""
    seen: list[str] = []
    for _ in range(15):
        seen = _listed_ids(cc, repo)
        if pr_id in seen:
            return
        time.sleep(1)
    raise AssertionError(f"the live repository never listed its pull request; it listed {len(seen)}")


def _drop_repository(cc, name: str):
    def undo() -> None:
        try:
            cc.delete_repository(repositoryName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "RepositoryDoesNotExistException":
                raise

    return undo


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """Deleting a repository withdraws its pull requests: the id is no longer found or closable,
    and a new repository under the same name does not bring the pull request back.

    Reference: https://docs.aws.amazon.com/codecommit/latest/userguide/how-to-delete-repository.html
    """
    cc = ctx.client("codecommit")
    repo = ctx.unique_name("sim2real-behav-cc-prgone-")

    cc.create_repository(repositoryName=repo, repositoryDescription="withdrawn pull request",
                         tags={"sim2real": CHECK})
    ctx.on_cleanup(_drop_repository(cc, repo))

    base = cc.create_commit(
        repositoryName=repo, branchName="main", commitMessage="start",
        putFiles=[{"filePath": "plan.md", "fileContent": b"step one\n"}],
    )["commitId"]
    cc.create_branch(repositoryName=repo, branchName="draft", commitId=base)
    head = cc.create_commit(
        repositoryName=repo, branchName="draft", parentCommitId=base, commitMessage="extend",
        putFiles=[{"filePath": "plan.md", "fileContent": b"step one\nstep two\n"}],
    )["commitId"]
    pr_id = cc.create_pull_request(
        title="Extend the plan",
        targets=[{"repositoryName": repo, "sourceReference": "draft",
                  "destinationReference": "main"}],
    )["pullRequest"]["pullRequestId"]
    cc.post_comment_for_pull_request(
        pullRequestId=pr_id, repositoryName=repo, beforeCommitId=base, afterCommitId=head,
        content=_REMARK,
    )

    live = cc.get_pull_request(pullRequestId=pr_id)["pullRequest"]
    live_target = live["pullRequestTargets"][0]
    assert (live["pullRequestStatus"], live_target["repositoryName"]) == ("OPEN", repo), (
        f"the live pull request read back as status {live['pullRequestStatus']!r} on a "
        f"repository of {len(live_target['repositoryName'])} chars, want OPEN on its own repository"
    )
    _poll_remarks(cc, pr_id, [_REMARK])
    _poll_listed(cc, repo, pr_id)

    deleted = cc.delete_repository(repositoryName=repo)
    assert deleted.get("repositoryId"), f"deleting a live repository returned {deleted!r}"

    code, message = _refusal(lambda: cc.get_pull_request(pullRequestId=pr_id))
    assert (code == "PullRequestDoesNotExistException" and message.startswith(_GONE_HEAD)
            and message.endswith(_GONE_TAIL)), (
        f"reading the pull request of a deleted repository answered {code!r}: {message!r}"
    )

    closed = _refusal(lambda: cc.update_pull_request_status(
        pullRequestId=pr_id, pullRequestStatus="CLOSED"))
    assert closed == ("PullRequestDoesNotExistException", ""), (
        f"closing the pull request of a deleted repository answered {closed!r}"
    )

    cc.create_repository(repositoryName=repo, repositoryDescription="same name, new repository",
                         tags={"sim2real": CHECK})
    ctx.on_cleanup(_drop_repository(cc, repo))

    code, message = _refusal(lambda: cc.get_pull_request(pullRequestId=pr_id))
    assert (code == "PullRequestDoesNotExistException" and message.startswith(_GONE_HEAD)
            and message.endswith(_GONE_TAIL)), (
        f"after a repository of the same name was created, the old pull request answered "
        f"{code!r}: {message!r}"
    )
    listed = _listed_ids(cc, repo)
    assert listed == [], f"the new repository lists pull requests {listed!r}, want none"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
