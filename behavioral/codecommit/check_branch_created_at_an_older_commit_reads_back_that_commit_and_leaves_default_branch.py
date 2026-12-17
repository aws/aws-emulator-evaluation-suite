"""branch-created-at-an-older-commit-reads-back-that-commit-and-leaves-default-branch."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "branch-created-at-an-older-commit-reads-back-that-commit-and-leaves-default-branch"
GROUP = "references"
SERVICES = ["codecommit"]


def _drop_repository(cc, name):
    def undo() -> None:
        try:
            cc.delete_repository(repositoryName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "RepositoryDoesNotExistException":
                raise

    return undo


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """A branch created at a commit behind the head reads back with that name and that commit,
    serves that commit's tree, and does not move the default branch or the branch it forked from.
    """
    cc = ctx.client("codecommit")
    repo = ctx.unique_name("sim2real-cc-oldfork-")
    cc.create_repository(repositoryName=repo, tags={"sim2real": "branch-at-older-commit"})
    ctx.on_cleanup(_drop_repository(cc, repo))

    first = cc.put_file(
        repositoryName=repo, branchName="trunk", filePath="notes/one.txt",
        fileContent=b"first revision\n", commitMessage="first",
    )["commitId"]
    second = cc.put_file(
        repositoryName=repo, branchName="trunk", filePath="notes/two.txt",
        fileContent=b"second revision\n", parentCommitId=first, commitMessage="second",
    )["commitId"]
    assert first != second, f"two different commits share the id {first!r}"

    before = cc.get_repository(repositoryName=repo)["repositoryMetadata"]
    assert before.get("defaultBranch") == "trunk", (
        f"the branch of the first commit should be the default; got {before.get('defaultBranch')!r}"
    )

    fork = "release/" + ctx.unique_name("fork-")
    created = cc.create_branch(repositoryName=repo, branchName=fork, commitId=first)
    assert set(created) <= {"ResponseMetadata"}, f"CreateBranch returned members {sorted(created)!r}"

    got = cc.get_branch(repositoryName=repo, branchName=fork)["branch"]
    assert got.get("branchName") == fork, f"GetBranch branchName {got.get('branchName')!r} != {fork!r}"
    assert got.get("commitId") == first, (
        f"GetBranch commitId {got.get('commitId')!r}; the branch was created at the older commit "
        f"{first!r}, not the head {second!r}"
    )

    tip = cc.get_branch(repositoryName=repo, branchName="trunk")["branch"]["commitId"]
    assert tip == second, f"the source branch moved to {tip!r}; expected it to stay at {second!r}"

    after = cc.get_repository(repositoryName=repo)["repositoryMetadata"]
    assert after.get("defaultBranch") == "trunk", (
        f"CreateBranch changed the default branch to {after.get('defaultBranch')!r}"
    )

    folder = cc.get_folder(repositoryName=repo, commitSpecifier=fork, folderPath="notes")
    served = sorted(f["relativePath"] for f in folder.get("files", []))
    assert served == ["one.txt"], (
        f"the new branch serves {served!r}; at the older commit only one.txt exists"
    )

    names = set()
    token = None
    while True:
        page = cc.list_branches(repositoryName=repo, **({"nextToken": token} if token else {}))
        names.update(page["branches"])
        token = page.get("nextToken")
        if not token:
            break
    assert names == {"trunk", fork}, f"ListBranches returned {sorted(names)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
