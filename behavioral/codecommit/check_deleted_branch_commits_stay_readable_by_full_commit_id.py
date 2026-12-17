"""deleted-branch-commits-stay-readable-by-full-commit-id."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-branch-commits-stay-readable-by-full-commit-id"
GROUP = "branches"
SERVICES = ["codecommit"]

_SHA = re.compile(r"[0-9a-f]{40}")


def _refusal(fn):
    """(code, message) of the ClientError fn raises; a success is itself a failure."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected a refusal, but the call returned {answer!r}")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """Deleting a branch drops only its name: the unmerged commit it pointed at still serves its
    tree, file and diff by full commit id, and a new branch at that id brings the work back.

    Reference: https://docs.aws.amazon.com/codecommit/latest/userguide/how-to-delete-branch.html
    """
    cc = ctx.client("codecommit")
    repo = ctx.unique_name("sim2real-ccdelbr-")
    cc.create_repository(
        repositoryName=repo,
        repositoryDescription="sim2real deleted branch commits",
        tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(lambda: cc.delete_repository(repositoryName=repo))

    base = cc.put_file(
        repositoryName=repo, branchName="mainline", filePath="base.txt",
        fileContent=b"base\n", commitMessage="base",
    )["commitId"]
    assert _SHA.fullmatch(base), f"base commit id has an unexpected form: {base!r}"
    cc.create_branch(repositoryName=repo, branchName="spike", commitId=base)
    orphan = cc.put_file(
        repositoryName=repo, branchName="spike", filePath="spike/idea.txt",
        fileContent=b"unmerged idea\n", parentCommitId=base, commitMessage="unmerged work",
    )["commitId"]
    assert _SHA.fullmatch(orphan), f"spike commit id has an unexpected form: {orphan!r}"
    live = cc.get_file(
        repositoryName=repo, commitSpecifier="spike", filePath="spike/idea.txt")["fileContent"]
    assert live == b"unmerged idea\n", f"spike serves its file as {live!r} before the delete"

    deleted = cc.delete_branch(repositoryName=repo, branchName="spike")["deletedBranch"]
    assert deleted == {"branchName": "spike", "commitId": orphan}, (
        f"DeleteBranch reported {deleted!r}, expected spike at {orphan!r}"
    )

    branches = [b for page in cc.get_paginator("list_branches").paginate(repositoryName=repo)
                for b in page["branches"]]
    assert sorted(branches) == ["mainline"], f"branches after the delete: {branches!r}"

    by_name = _refusal(lambda: cc.get_file(
        repositoryName=repo, commitSpecifier="spike", filePath="spike/idea.txt"))
    assert by_name == ("CommitDoesNotExistException", "Could not find commit spike"), (
        f"reading by the deleted branch name gave {by_name!r}"
    )

    commit = cc.get_commit(repositoryName=repo, commitId=orphan)["commit"]
    assert commit["parents"] == [base], f"orphan commit parents are {commit['parents']!r}"
    assert commit["message"].strip() == "unmerged work", f"orphan message {commit['message']!r}"
    base_tree = cc.get_commit(repositoryName=repo, commitId=base)["commit"]["treeId"]
    assert _SHA.fullmatch(commit["treeId"]), (
        f"orphan tree id has an unexpected form: {commit['treeId']!r}"
    )
    assert commit["treeId"] != base_tree, "orphan commit serves the base commit's tree, not its own"

    content = cc.get_file(
        repositoryName=repo, commitSpecifier=orphan, filePath="spike/idea.txt")["fileContent"]
    assert content == b"unmerged idea\n", f"file at the orphan commit reads {content!r}"

    diffs = [d for page in cc.get_paginator("get_differences").paginate(
        repositoryName=repo, beforeCommitSpecifier=base, afterCommitSpecifier=orphan)
        for d in page["differences"]]
    changes = sorted((d["changeType"], d["afterBlob"]["path"]) for d in diffs)
    assert changes == [("A", "spike/idea.txt")], f"diff base..orphan is {changes!r}"

    cc.create_branch(repositoryName=repo, branchName="spike-restored", commitId=orphan)
    restored = cc.get_branch(repositoryName=repo, branchName="spike-restored")["branch"]
    assert restored["commitId"] == orphan, f"restored branch points at {restored['commitId']!r}"
    again = cc.get_file(
        repositoryName=repo, commitSpecifier="spike-restored", filePath="spike/idea.txt",
    )["fileContent"]
    assert again == b"unmerged idea\n", f"restored branch serves {again!r}"

    trunk = cc.get_branch(repositoryName=repo, branchName="mainline")["branch"]["commitId"]
    assert trunk == base, f"mainline moved to {trunk!r}; the deleted work was never merged"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
