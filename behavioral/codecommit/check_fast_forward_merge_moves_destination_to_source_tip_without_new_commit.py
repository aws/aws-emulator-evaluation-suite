"""fast-forward-merge-moves-destination-to-source-tip-without-new-commit."""
from __future__ import annotations

import re

from behavioral_harness import tags

CHECK = "fast-forward-merge-moves-destination-to-source-tip-without-new-commit"
GROUP = "merging"
SERVICES = ["codecommit"]

_SHA = re.compile(r"[0-9a-f]{40}")


def _tip(cc, repo: str, branch: str) -> str:
    return cc.get_branch(repositoryName=repo, branchName=branch)["branch"]["commitId"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A fast-forward merge answers with the source tip's own commit and tree, moves the destination
    branch onto that commit and keeps the source branch's history, creating no merge commit.

    Reference: https://docs.aws.amazon.com/codecommit/latest/userguide/how-to-compare-branches.html
    Reference: https://docs.aws.amazon.com/codecommit/latest/userguide/how-to-merge-pull-request.html
    """
    cc = ctx.client("codecommit")
    repo = ctx.unique_name("sim2real-ccff-")
    cc.create_repository(
        repositoryName=repo,
        repositoryDescription="sim2real fast-forward merge",
        tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(lambda: cc.delete_repository(repositoryName=repo))

    root = cc.put_file(
        repositoryName=repo, branchName="trunk", filePath="README.md",
        fileContent=b"trunk start\n", commitMessage="root",
    )["commitId"]
    assert _SHA.fullmatch(root), f"root commit id has an unexpected form: {root!r}"
    cc.create_branch(repositoryName=repo, branchName="ahead", commitId=root)

    step1 = cc.put_file(
        repositoryName=repo, branchName="ahead", filePath="notes/one.txt",
        fileContent=b"first change on ahead\n", parentCommitId=root, commitMessage="step one",
    )["commitId"]
    assert _SHA.fullmatch(step1), f"first source commit id has an unexpected form: {step1!r}"
    step2 = cc.put_file(
        repositoryName=repo, branchName="ahead", filePath="notes/two.txt",
        fileContent=b"second change on ahead\n", parentCommitId=step1, commitMessage="step two",
    )["commitId"]
    assert _SHA.fullmatch(step2), f"source tip id has an unexpected form: {step2!r}"
    assert _tip(cc, repo, "trunk") == root, "destination moved before the merge"

    source_tree = cc.get_commit(repositoryName=repo, commitId=step2)["commit"]["treeId"]

    merged = cc.merge_branches_by_fast_forward(
        repositoryName=repo, sourceCommitSpecifier="ahead", destinationCommitSpecifier="trunk",
    )
    assert merged["commitId"] == step2, (
        f"fast-forward answered commit {merged['commitId']!r}, not the source tip {step2!r}"
    )
    assert merged["treeId"] == source_tree, (
        f"fast-forward answered tree {merged['treeId']!r}, not the source tip's tree {source_tree!r}"
    )

    trunk_tip = _tip(cc, repo, "trunk")
    assert trunk_tip == step2, f"trunk points at {trunk_tip!r} after the merge, expected {step2!r}"
    ahead_tip = _tip(cc, repo, "ahead")
    assert ahead_tip == step2, f"source branch moved to {ahead_tip!r}, expected it to stay {step2!r}"

    tip_commit = cc.get_commit(repositoryName=repo, commitId=trunk_tip)["commit"]
    assert tip_commit["parents"] == [step1], (
        f"trunk tip has parents {tip_commit['parents']!r}; a fast-forward keeps [{step1!r}]"
    )
    assert tip_commit["message"].strip() == "step two", (
        f"trunk tip message is {tip_commit['message']!r}, expected the source commit's 'step two'"
    )
    middle = cc.get_commit(repositoryName=repo, commitId=step1)["commit"]
    assert middle["parents"] == [root], f"history broke: step one has parents {middle['parents']!r}"

    for path, body in (("notes/one.txt", b"first change on ahead\n"),
                       ("notes/two.txt", b"second change on ahead\n"),
                       ("README.md", b"trunk start\n")):
        got = cc.get_file(repositoryName=repo, commitSpecifier="trunk", filePath=path)["fileContent"]
        assert got == body, f"trunk serves {path} as {got!r}, expected {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
