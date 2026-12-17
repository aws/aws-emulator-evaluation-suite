"""put-file-naming-a-new-branch-after-the-first-commit-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-file-naming-a-new-branch-after-the-first-commit-rejected"
GROUP = "commits"
SERVICES = ["codecommit"]


def _guarded(undo, *missing: str):
    """Run ``undo`` at cleanup; any error but the named not-found codes propagates."""

    def _call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return _call


def _rejection(call):
    """(code, message) of what refuses ``call``; an accepted call is a failure of the check."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request should have been refused; it answered {out!r}")


def _all_branches(cc, repo: str) -> list:
    found, token = [], None
    while True:
        page = cc.list_branches(repositoryName=repo, **({"nextToken": token} if token else {}))
        found.extend(page.get("branches", []))
        token = page.get("nextToken")
        if not token:
            return sorted(found)


def _settled(read, want, what: str, budget_s: float = 60.0):
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: expected {want!r}, last read {got!r}")
        time.sleep(1.0)


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """The first PutFile into an empty repository creates its branch and makes it the default;
    once the repository has a commit, PutFile naming a branch that does not exist is refused
    with BranchDoesNotExistException, and adds no branch, commit or default change.

    Reference: https://docs.aws.amazon.com/codecommit/latest/userguide/how-to-create-commit.html
    """
    cc = ctx.client("codecommit")
    repo = ctx.unique_name("sim2real-cc-firstput-")
    cc.create_repository(repositoryName=repo, tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _guarded(lambda: cc.delete_repository(repositoryName=repo), "RepositoryDoesNotExistException")
    )
    empty = cc.get_repository(repositoryName=repo)["repositoryMetadata"]
    assert "defaultBranch" not in empty, (
        f"an empty repository already names default branch {empty.get('defaultBranch')!r}"
    )

    first_branch = "line-" + ctx.unique_name("a-").lower()
    first = cc.put_file(
        repositoryName=repo, branchName=first_branch, filePath="docs/start.md",
        fileContent=b"# start\n", commitMessage="first file",
    )["commitId"]
    assert len(first) == 40, f"PutFile returned commit id {first!r}"

    meta = cc.get_repository(repositoryName=repo)["repositoryMetadata"]
    assert meta.get("defaultBranch") == first_branch, (
        f"after the first PutFile the default branch is {meta.get('defaultBranch')!r}, "
        f"expected {first_branch!r}"
    )
    _settled(lambda: _all_branches(cc, repo), [first_branch], "ListBranches after the first PutFile")

    other = "line-" + ctx.unique_name("b-").lower()
    code, message = _rejection(
        lambda: cc.put_file(
            repositoryName=repo, branchName=other, filePath="docs/second.md",
            fileContent=b"# second\n", parentCommitId=first, commitMessage="second file",
        )
    )
    assert (code, message) == ("BranchDoesNotExistException", "The specified branch does not exist"), (
        f"PutFile naming a new branch on a non-empty repository answered {(code, message)!r}"
    )
    assert _all_branches(cc, repo) == [first_branch], "the refused PutFile created a branch"
    tip = cc.get_branch(repositoryName=repo, branchName=first_branch)["branch"]["commitId"]
    assert tip == first, f"the refused PutFile moved the default branch to {tip!r}"
    code, message = _rejection(
        lambda: cc.get_file(repositoryName=repo, commitSpecifier=first_branch, filePath="docs/second.md")
    )
    assert (code, message) == ("FileDoesNotExistException", "Could not find path docs/second.md"), (
        f"the refused file is readable; GetFile answered {(code, message)!r}"
    )

    cc.create_branch(repositoryName=repo, branchName=other, commitId=first)
    second = cc.put_file(
        repositoryName=repo, branchName=other, filePath="docs/second.md",
        fileContent=b"# second\n", parentCommitId=first, commitMessage="second file",
    )["commitId"]
    served = cc.get_file(repositoryName=repo, commitSpecifier=other, filePath="docs/second.md")
    assert served["commitId"] == second and served["fileContent"] == b"# second\n", (
        f"the existing branch serves {served['fileContent']!r} at {served['commitId']!r}"
    )
    final = cc.get_repository(repositoryName=repo)["repositoryMetadata"]
    assert final.get("defaultBranch") == first_branch, (
        f"a commit on a second branch moved the default to {final.get('defaultBranch')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
