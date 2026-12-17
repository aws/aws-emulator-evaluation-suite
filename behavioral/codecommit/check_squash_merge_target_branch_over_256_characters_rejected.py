"""squash-merge-target-branch-over-256-characters-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "squash-merge-target-branch-over-256-characters-rejected"
GROUP = "merge"
SERVICES = ["codecommit"]

_COMMIT_ID = re.compile(r"[0-9a-f]{40}")


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; a success is itself a failure."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the squash merge was expected to be refused but returned {answer!r}")


def _tip(cc, repo, branch):
    return cc.get_branch(repositoryName=repo, branchName=branch)["branch"]["commitId"]


def _branch_names(cc, repo):
    pages = cc.get_paginator("list_branches").paginate(repositoryName=repo)
    return {name for page in pages for name in page["branches"]}


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A squash merge naming a 257-character target branch is refused and moves no branch; the
    same merge into an existing 256-character branch lands one commit there holding the change.
    """
    cc = ctx.client("codecommit")
    repo = ctx.unique_name("sim2real-behav-ccsqlen-")
    cc.create_repository(repositoryName=repo, tags={"sim2real": repo})
    ctx.on_cleanup(lambda: cc.delete_repository(repositoryName=repo))

    base = cc.create_commit(
        repositoryName=repo, branchName="main", commitMessage="base",
        putFiles=[{"filePath": "base.txt", "fileContent": b"base content\n"}],
    )["commitId"]
    assert _COMMIT_ID.fullmatch(base), f"base commit id {base!r} is not a 40-hex object id"

    cc.create_branch(repositoryName=repo, branchName="topic", commitId=base)
    step_one = cc.create_commit(
        repositoryName=repo, branchName="topic", parentCommitId=base, commitMessage="one",
        putFiles=[{"filePath": "topic.txt", "fileContent": b"topic line one\n"}],
    )["commitId"]
    topic_tip = cc.create_commit(
        repositoryName=repo, branchName="topic", parentCommitId=step_one, commitMessage="two",
        putFiles=[{"filePath": "topic.txt", "fileContent": b"topic line one\ntopic line two\n"}],
    )["commitId"]

    at_limit = "landing/" + "z" * (256 - len("landing/"))
    over_limit = at_limit + "z"
    assert (len(at_limit), len(over_limit)) == (256, 257), (
        f"names are {len(at_limit)} and {len(over_limit)} characters, expected 256 and 257"
    )
    cc.create_branch(repositoryName=repo, branchName=at_limit, commitId=base)

    got = _refusal(lambda: cc.merge_branches_by_squash(
        repositoryName=repo, sourceCommitSpecifier="topic",
        destinationCommitSpecifier=at_limit, targetBranch=over_limit,
        commitMessage="squash into an over-long target"))
    want = ("InvalidBranchNameException", "Branch name cannot exceed 100 characters.")
    assert got == want, f"a 257-character targetBranch answered {got!r}, expected {want!r}"

    tips = {b: _tip(cc, repo, b) for b in ("main", "topic", at_limit)}
    assert tips == {"main": base, "topic": topic_tip, at_limit: base}, (
        f"after the refused merge the branch tips moved: {tips!r}"
    )
    names = _branch_names(cc, repo)
    assert names == {"main", "topic", at_limit}, (
        f"after the refused merge ListBranches holds {sorted(len(n) for n in names)!r}-character "
        f"names, expected only main, topic and the 256-character branch"
    )

    merged = cc.merge_branches_by_squash(
        repositoryName=repo, sourceCommitSpecifier="topic",
        destinationCommitSpecifier=at_limit, targetBranch=at_limit,
        commitMessage="squash into the 256-character target")
    squash = merged["commitId"]
    assert _COMMIT_ID.fullmatch(squash), f"squash commit id {squash!r} is not a 40-hex object id"
    assert squash not in (base, step_one, topic_tip), (
        "the squash merge returned an existing commit instead of a new one"
    )

    tips = {b: _tip(cc, repo, b) for b in ("main", "topic", at_limit)}
    assert tips == {"main": base, "topic": topic_tip, at_limit: squash}, (
        f"after the 256-character merge the tips are {tips!r}; only that branch should move"
    )
    commit = cc.get_commit(repositoryName=repo, commitId=squash)["commit"]
    assert commit["parents"] == [base], (
        f"the squash commit's parents are {commit['parents']!r}, expected only the target's "
        f"previous tip"
    )
    assert commit["treeId"] == merged["treeId"], (
        f"GetCommit treeId {commit['treeId']!r} differs from the merge's {merged['treeId']!r}"
    )
    content = cc.get_file(repositoryName=repo, commitSpecifier=at_limit,
                          filePath="topic.txt")["fileContent"]
    assert content == b"topic line one\ntopic line two\n", (
        f"topic.txt on the 256-character branch reads {content!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
