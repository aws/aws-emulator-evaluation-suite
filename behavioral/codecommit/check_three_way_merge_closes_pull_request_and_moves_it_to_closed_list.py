"""three-way-merge-closes-pull-request-and-moves-it-to-closed-list."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "three-way-merge-closes-pull-request-and-moves-it-to-closed-list"
GROUP = "pull-requests"
SERVICES = ["codecommit"]


def _drop_repo(cc, name):
    def undo() -> None:
        try:
            cc.delete_repository(repositoryName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "RepositoryDoesNotExistException":
                raise

    return undo


def _listed(cc, repo, status):
    ids = []
    for page in cc.get_paginator("list_pull_requests").paginate(
            repositoryName=repo, pullRequestStatus=status):
        ids.extend(page["pullRequestIds"])
    return ids


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A three-way merge of a pull request whose destination moved closes it: it reads CLOSED and
    merged, lists only under CLOSED, and the destination tip is a commit joining both tips.

    Reference: https://docs.aws.amazon.com/codecommit/latest/APIReference/API_MergePullRequestByThreeWay.html
    """
    cc = ctx.client("codecommit")
    repo = ctx.unique_name("sim2real-cc-3wm-")
    topic = "topic-index"

    cc.create_repository(repositoryName=repo, tags={"sim2real": CHECK})
    ctx.on_cleanup(_drop_repo(cc, repo))

    root = cc.put_file(repositoryName=repo, branchName="main", filePath="README",
                       fileContent=b"project\n", commitMessage="root")["commitId"]
    cc.create_branch(repositoryName=repo, branchName=topic, commitId=root)
    topic_tip = cc.put_file(repositoryName=repo, branchName=topic, filePath="index.txt",
                            fileContent=b"entries\n", parentCommitId=root,
                            commitMessage="add index")["commitId"]
    main_tip = cc.put_file(repositoryName=repo, branchName="main", filePath="CHANGES",
                           fileContent=b"0.1\n", parentCommitId=root,
                           commitMessage="start changelog")["commitId"]

    pr_id = cc.create_pull_request(
        title="index for the project",
        targets=[{"repositoryName": repo, "sourceReference": topic,
                  "destinationReference": "main"}],
    )["pullRequest"]["pullRequestId"]

    cc.merge_pull_request_by_three_way(
        pullRequestId=pr_id, repositoryName=repo, commitMessage="join index into main",
        authorName="Merge Bot", email="merge-bot@example.com",
    )

    pr = cc.get_pull_request(pullRequestId=pr_id)["pullRequest"]
    assert pr["pullRequestStatus"] == "CLOSED", (
        f"after the three-way merge the pull request reads {pr['pullRequestStatus']!r}"
    )
    meta = pr["pullRequestTargets"][0]["mergeMetadata"]
    assert meta["isMerged"] is True, f"mergeMetadata after the merge is {meta!r}"
    assert meta["mergeOption"] == "THREE_WAY_MERGE", f"mergeOption is {meta.get('mergeOption')!r}"

    head = cc.get_branch(repositoryName=repo, branchName="main")["branch"]["commitId"]
    assert head == meta["mergeCommitId"], "main's tip is not the merge commit the pull request names"
    commit = cc.get_commit(repositoryName=repo, commitId=head)["commit"]
    assert sorted(commit["parents"]) == sorted([main_tip, topic_tip]), (
        f"the merge commit has {len(commit['parents'])} parent(s), not main's and the topic's tips"
    )
    assert commit["author"]["email"] == "merge-bot@example.com", (
        f"merge commit author email is {commit['author']['email']!r}"
    )
    for path, body in (("index.txt", b"entries\n"), ("CHANGES", b"0.1\n")):
        got = cc.get_file(repositoryName=repo, commitSpecifier="main", filePath=path)["fileContent"]
        assert got == body, f"main's {path} holds {got!r} after the merge"

    closed = _listed(cc, repo, "CLOSED")
    opened = _listed(cc, repo, "OPEN")
    assert pr_id in closed, "the merged pull request is missing from the CLOSED listing"
    assert pr_id not in opened, "the merged pull request is still in the OPEN listing"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
