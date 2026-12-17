"""three-way-merge-marks-merged-while-source-branch-delete-closes-unmerged."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "three-way-merge-marks-merged-while-source-branch-delete-closes-unmerged"
GROUP = "pull-requests"
SERVICES = ["codecommit"]

_SHA1 = re.compile("[0-9a-f]{40}")


def _cleanup_call(undo, *absent_codes: str):
    """A cleanup for ``undo`` that tolerates only the resource's own not-found codes."""

    def _go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return _go


def _refused(call):
    """The (code, message) pair of the error ``call`` raises; an accepted call fails the check."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call answered {reply!r}")


def _pull_request_when(cc, pr_id: str, done, what: str, budget_s: float = 90.0) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        pr = cc.get_pull_request(pullRequestId=pr_id)["pullRequest"]
        if done(pr):
            return pr
        if time.monotonic() > deadline:
            raise AssertionError(
                f"{what} not reached in {budget_s}s; status {pr.get('pullRequestStatus')!r}, "
                f"merge metadata {pr['pullRequestTargets'][0].get('mergeMetadata')!r}"
            )
        time.sleep(1.5)


def _open_pr(cc, repo: str, source: str, title: str) -> dict:
    pr = cc.create_pull_request(
        title=title,
        targets=[{"repositoryName": repo, "sourceReference": source, "destinationReference": "trunk"}],
    )["pullRequest"]
    assert pr["pullRequestStatus"] == "OPEN", f"a new pull request is {pr['pullRequestStatus']!r}"
    assert pr["pullRequestId"].isdigit(), f"pull request id {pr['pullRequestId']!r} is not numeric"
    return pr


@tags(
    "axis:happy-path",
    "cap:c2",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A three-way merge closes its pull request with isMerged true, mergedBy the caller and a
    two-parent merge commit at the destination tip; deleting another pull request's source branch
    closes that one with isMerged false, so it cannot be merged and leaves the destination as it was.

    Reference: https://docs.aws.amazon.com/codecommit/latest/userguide/how-to-merge-pull-request.html
    Reference: https://docs.aws.amazon.com/codecommit/latest/userguide/how-to-close-pull-request.html
    """
    cc = ctx.client("codecommit")
    repo = ctx.unique_name("sim2real-cc-prclose-")
    cc.create_repository(repositoryName=repo, tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _cleanup_call(lambda: cc.delete_repository(repositoryName=repo), "RepositoryDoesNotExistException")
    )

    root = cc.put_file(
        repositoryName=repo, branchName="trunk", filePath="README.txt",
        fileContent=b"root\n", commitMessage="root",
    )["commitId"]
    cc.create_branch(repositoryName=repo, branchName="feature-merged", commitId=root)
    cc.create_branch(repositoryName=repo, branchName="feature-dropped", commitId=root)
    merged_src = cc.put_file(
        repositoryName=repo, branchName="feature-merged", filePath="merged/part.txt",
        fileContent=b"from the merged branch\n", parentCommitId=root, commitMessage="merged side",
    )["commitId"]
    dropped_src = cc.put_file(
        repositoryName=repo, branchName="feature-dropped", filePath="dropped/part.txt",
        fileContent=b"from the dropped branch\n", parentCommitId=root, commitMessage="dropped side",
    )["commitId"]
    moved = cc.put_file(
        repositoryName=repo, branchName="trunk", filePath="trunk/part.txt",
        fileContent=b"destination moved on\n", parentCommitId=root, commitMessage="trunk side",
    )["commitId"]
    for label, cid in (("root", root), ("merged", merged_src), ("dropped", dropped_src), ("trunk", moved)):
        assert isinstance(cid, str) and _SHA1.fullmatch(cid), (
            f"the {label} commit id {cid!r} is not a 40-character lowercase hex object id"
        )
    assert len({root, merged_src, dropped_src, moved}) == 4, (
        "four commits with different content and parents did not get four distinct commit ids"
    )

    keep = _open_pr(cc, repo, "feature-merged", "merge me")
    drop = _open_pr(cc, repo, "feature-dropped", "drop me")
    assert drop["pullRequestTargets"][0]["mergeMetadata"]["isMerged"] is False, (
        f"an open pull request reads merge metadata {drop['pullRequestTargets'][0]['mergeMetadata']!r}"
    )

    answer = cc.merge_pull_request_by_three_way(
        pullRequestId=keep["pullRequestId"], repositoryName=repo, sourceCommitId=merged_src,
        commitMessage="merge feature", authorName="Merger", email="merger@example.com",
    )["pullRequest"]
    assert answer["pullRequestStatus"] == "CLOSED", (
        f"the merge answered status {answer['pullRequestStatus']!r}"
    )

    head = cc.get_branch(repositoryName=repo, branchName="trunk")["branch"]["commitId"]
    after = _pull_request_when(
        cc, keep["pullRequestId"],
        lambda pr: pr["pullRequestStatus"] == "CLOSED"
        and pr["pullRequestTargets"][0]["mergeMetadata"].get("isMerged") is True,
        "the merged pull request reading merged",
    )
    meta = after["pullRequestTargets"][0]["mergeMetadata"]
    assert meta.get("mergedBy") == keep["authorArn"], (
        f"mergedBy {meta.get('mergedBy')!r} is not the caller who opened and merged it"
    )
    assert meta.get("mergeCommitId") == head, (
        f"mergeCommitId {meta.get('mergeCommitId')!r} is not the destination tip {head!r}"
    )
    assert meta.get("mergeOption") == "THREE_WAY_MERGE", f"mergeOption is {meta.get('mergeOption')!r}"
    merge_commit = cc.get_commit(repositoryName=repo, commitId=head)["commit"]
    assert sorted(merge_commit.get("parents", [])) == sorted([moved, merged_src]), (
        f"the merge commit's parents are {merge_commit.get('parents')!r}; expected the destination "
        f"tip {moved!r} and the source tip {merged_src!r}"
    )
    tree = cc.get_folder(repositoryName=repo, commitSpecifier="trunk", folderPath="/")
    dirs = sorted(f["relativePath"] for f in tree.get("subFolders", []))
    assert dirs == ["merged", "trunk"], f"after the merge the destination holds folders {dirs!r}"

    gone = cc.delete_branch(repositoryName=repo, branchName="feature-dropped")["deletedBranch"]
    assert gone.get("commitId") == dropped_src, f"DeleteBranch reported {gone!r}"
    closed = _pull_request_when(
        cc, drop["pullRequestId"], lambda pr: pr["pullRequestStatus"] == "CLOSED",
        "the pull request whose source branch was deleted closing",
    )
    dropped_meta = closed["pullRequestTargets"][0]["mergeMetadata"]
    assert dropped_meta.get("isMerged") is False and "mergedBy" not in dropped_meta, (
        f"a pull request closed by deleting its source reads merge metadata {dropped_meta!r}"
    )

    code, message = _refused(
        lambda: cc.merge_pull_request_by_three_way(
            pullRequestId=drop["pullRequestId"], repositoryName=repo, sourceCommitId=dropped_src,
        )
    )
    assert (code, message) == (
        "PullRequestAlreadyClosedException",
        "The specified pull request is marked as Closed. A closed pull request cannot be merged.",
    ), f"merging the auto-closed pull request answered {(code, message)!r}"
    still = cc.get_branch(repositoryName=repo, branchName="trunk")["branch"]["commitId"]
    assert still == head, f"the refused merge moved the destination from {head!r} to {still!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
