"""pull-request-comment-on-never-created-repository-rejected."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pull-request-comment-on-never-created-repository-rejected"
GROUP = "pull-requests"
SERVICES = ["codecommit"]

_NOTE = "Should the retry limit be configurable?"


def _refused(call) -> tuple[str, str]:
    """The (code, message) a refused ``call`` answers; an accepted one raises with its answer."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the request was accepted where a refusal was expected: {answer!r}")


def _drop_repository(cc, name: str):
    def undo() -> None:
        try:
            cc.delete_repository(repositoryName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "RepositoryDoesNotExistException":
                raise

    return undo


def _thread_contents(cc, pr_id: str) -> list[str]:
    """Every comment body stored on ``pr_id``, across all pages and threads."""
    bodies: list[str] = []
    pages = cc.get_paginator("get_comments_for_pull_request").paginate(pullRequestId=pr_id)
    for page in pages:
        for thread in page["commentsForPullRequestData"]:
            bodies.extend(c["content"] for c in thread["comments"])
    return bodies


def _until_contents(cc, pr_id: str, want: list[str]) -> list[str]:
    """Poll the pull request's comments until they equal ``want``; raise if they never do."""
    seen: list[str] = []
    for _ in range(20):
        seen = _thread_contents(cc, pr_id)
        if seen == want:
            return seen
        time.sleep(1)
    raise AssertionError(f"the pull request holds comments {seen!r}, want {want!r}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A pull request comment naming a well-formed repository that was never created is refused as
    not existing, stores nothing and creates no repository; the same request, token included, then
    succeeds under the repository the pull request targets.
    """
    cc = ctx.client("codecommit")
    repo = ctx.unique_name("sim2real-behav-cc-ghostpr-")
    ghost = ctx.unique_name("sim2real-behav-cc-nevermade-")
    cc.create_repository(repositoryName=repo, repositoryDescription="review target",
                         tags={"sim2real": CHECK})
    ctx.on_cleanup(_drop_repository(cc, repo))

    first = cc.create_commit(
        repositoryName=repo, branchName="main", commitMessage="initial retry policy",
        putFiles=[{"filePath": "retry.cfg", "fileContent": b"attempts=3\n"}],
    )["commitId"]
    assert re.fullmatch(r"[0-9a-f]{40}", first), f"the first commit id is {first!r}"
    cc.create_branch(repositoryName=repo, branchName="more-retries", commitId=first)
    second = cc.create_commit(
        repositoryName=repo, branchName="more-retries", parentCommitId=first,
        commitMessage="allow five attempts",
        putFiles=[{"filePath": "retry.cfg", "fileContent": b"attempts=5\n"}],
    )["commitId"]
    assert re.fullmatch(r"[0-9a-f]{40}", second), f"the second commit id is {second!r}"
    pr_id = cc.create_pull_request(
        title="Allow five attempts",
        targets=[{"repositoryName": repo, "sourceReference": "more-retries",
                  "destinationReference": "main"}],
    )["pullRequest"]["pullRequestId"]
    assert re.fullmatch(r"[0-9]+", pr_id), f"the pull request id is {pr_id!r}"
    token = str(uuid.uuid4())

    def comment(name: str):
        return cc.post_comment_for_pull_request(
            pullRequestId=pr_id, repositoryName=name, beforeCommitId=first,
            afterCommitId=second, content=_NOTE, clientRequestToken=token,
        )

    got = _refused(lambda: comment(ghost))
    want = ("RepositoryDoesNotExistException", f"{ghost} for {ctx.account}")
    assert got == want, (
        f"a comment naming a repository never created answered {got!r}, want the code "
        f"{want[0]!r} with the message naming the {len(ghost)}-char name and the account"
    )

    missing = _refused(lambda: cc.get_repository(repositoryName=ghost))
    assert missing == want, f"after the refusal the named repository reads {missing!r}, want {want!r}"

    after_refusal = _thread_contents(cc, pr_id)
    assert after_refusal == [], f"after the refusal the pull request holds {after_refusal!r}, want none"

    posted = comment(repo)
    stored = (posted["repositoryName"] == repo, posted["pullRequestId"] == pr_id,
              posted["comment"]["content"], posted["comment"]["clientRequestToken"] == token,
              posted["comment"]["deleted"])
    assert stored == (True, True, _NOTE, True, False), (
        f"the comment under the targeted repository came back as "
        f"(repository matches, pull request matches, content, token matches, deleted) {stored!r}"
    )

    held = _until_contents(cc, pr_id, [_NOTE])
    assert held == [_NOTE], f"the pull request holds {held!r}, want only the accepted comment"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
