"""fast-forward-merge-with-stale-source-tip-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fast-forward-merge-with-stale-source-tip-rejected"
GROUP = "pull-request-merge"
SERVICES = ["codecommit"]

_AUTHOR = {"authorName": "sim2real", "email": "sim2real@example.com"}


def _refusal(call):
    """(code, message) from the ClientError ``call()`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the merge was expected to be refused but returned {answer!r}")


def _drop_repository(cc, repo):
    def undo() -> None:
        try:
            cc.delete_repository(repositoryName=repo)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "RepositoryDoesNotExistException":
                raise

    return undo


def _commit(cc, repo, branch, parent, path, body):
    kwargs = {"parentCommitId": parent} if parent else {}
    return cc.create_commit(
        repositoryName=repo, branchName=branch, commitMessage=f"write {path}",
        putFiles=[{"filePath": path, "fileContent": body}], **kwargs, **_AUTHOR,
    )["commitId"]


def _target_once_source_is(cc, pr_id, want, budget_s=60.0):
    """The pull request's target once its sourceCommit reports ``want``."""
    deadline = time.monotonic() + budget_s
    while True:
        target = cc.get_pull_request(pullRequestId=pr_id)["pullRequest"]["pullRequestTargets"][0]
        if target["sourceCommit"] == want:
            return target
        if time.monotonic() > deadline:
            raise AssertionError(
                f"pull request source never moved to the new tip; it reports {target['sourceCommit']!r}"
            )
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A fast-forward merge naming a source commit that is no longer the source branch tip is refused
    with TipOfSourceReferenceIsDifferentException and leaves the destination and the pull request as
    they were; naming the current tip merges it."""
    cc = ctx.client("codecommit")
    repo = ctx.unique_name("sim2real-behav-cc-ffstale-")
    cc.create_repository(repositoryName=repo, tags={"sim2real": CHECK})
    ctx.on_cleanup(_drop_repository(cc, repo))

    base = _commit(cc, repo, "main", None, "base.txt", b"base\n")
    cc.create_branch(repositoryName=repo, branchName="topic", commitId=base)
    first = _commit(cc, repo, "topic", base, "topic.txt", b"one\n")
    pr = cc.create_pull_request(
        title="fast-forward topic", clientRequestToken=ctx.unique_name("tok-"),
        targets=[{"repositoryName": repo, "sourceReference": "topic", "destinationReference": "main"}],
    )["pullRequest"]
    pr_id = pr["pullRequestId"]
    second = _commit(cc, repo, "topic", first, "topic.txt", b"two\n")
    _target_once_source_is(cc, pr_id, second)

    code, message = _refusal(lambda: cc.merge_pull_request_by_fast_forward(
        pullRequestId=pr_id, repositoryName=repo, sourceCommitId=first,
    ))
    assert (code, message) == ("TipOfSourceReferenceIsDifferentException", ""), (
        f"merging at the superseded source commit answered {(code, message)!r}"
    )

    main_tip = cc.get_branch(repositoryName=repo, branchName="main")["branch"]["commitId"]
    assert main_tip == base, "the refused merge moved main off its base commit"
    held = cc.get_pull_request(pullRequestId=pr_id)["pullRequest"]
    merged_flag = held["pullRequestTargets"][0]["mergeMetadata"]["isMerged"]
    assert (held["pullRequestStatus"], merged_flag) == ("OPEN", False), (
        f"after the refusal the pull request reads {(held['pullRequestStatus'], merged_flag)!r}"
    )

    cc.merge_pull_request_by_fast_forward(
        pullRequestId=pr_id, repositoryName=repo, sourceCommitId=second,
    )
    main_tip = cc.get_branch(repositoryName=repo, branchName="main")["branch"]["commitId"]
    assert main_tip == second, "merging at the current source tip did not fast-forward main to it"
    content = cc.get_file(repositoryName=repo, commitSpecifier="main", filePath="topic.txt")
    assert content["fileContent"] == b"two\n", (
        f"main serves topic.txt as {content['fileContent']!r} after the merge"
    )
    done = cc.get_pull_request(pullRequestId=pr_id)["pullRequest"]
    merged_flag = done["pullRequestTargets"][0]["mergeMetadata"]["isMerged"]
    assert (done["pullRequestStatus"], merged_flag) == ("CLOSED", True), (
        f"after the merge the pull request reads {(done['pullRequestStatus'], merged_flag)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
