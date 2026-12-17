"""create-commit-delete-and-move-of-one-path-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-commit-delete-and-move-of-one-path-rejected"
GROUP = "commits"
SERVICES = ["codecommit"]

_DRAFT = b"draft paragraph one\n"
_SAME_PATH = (
    "Cannot delete the file at the specified path because there are one or more conflicting "
    "file change requests for that file. Either resolve the conflicts locally, or remove the "
    "duplicate requests for the path, and then try again.. Path: {path}"
)


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _head(cc, repo: str) -> str:
    return cc.get_branch(repositoryName=repo, branchName="main")["branch"]["commitId"]


def _remove_repo(cc, name: str):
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
    """CreateCommit refuses a commit that both deletes a file and moves it elsewhere with
    SamePathRequestException, and the branch keeps its head; the move on its own commits.

    Reference: https://docs.aws.amazon.com/codecommit/latest/APIReference/API_CreateCommit.html
    """
    cc = ctx.client("codecommit")
    repo = ctx.unique_name("sim2real-cc-samepath-")
    cc.create_repository(repositoryName=repo, tags={"sim2real": CHECK})
    ctx.on_cleanup(_remove_repo(cc, repo))

    seed = cc.create_commit(
        repositoryName=repo, branchName="main", commitMessage="seed",
        putFiles=[{"filePath": "draft.md", "fileContent": _DRAFT}],
    )["commitId"]
    assert re.fullmatch(r"[0-9a-f]{40}", seed), f"commitId has an unexpected form: {seed!r}"
    assert _head(cc, repo) == seed, "the branch head is not the seed commit"

    move = {"filePath": "final.md", "sourceFile": {"filePath": "draft.md", "isMove": True}}
    refused = _refusal(lambda: cc.create_commit(
        repositoryName=repo, branchName="main", parentCommitId=seed, commitMessage="both",
        deleteFiles=[{"filePath": "draft.md"}], putFiles=[move],
    ))
    assert refused == ("SamePathRequestException", _SAME_PATH.format(path="draft.md")), (
        f"deleting and moving draft.md in one commit answered {refused!r}"
    )

    assert _head(cc, repo) == seed, "the refused commit moved the branch head"
    absent = _refusal(lambda: cc.get_file(repositoryName=repo, commitSpecifier="main",
                                          filePath="final.md"))
    assert absent == ("FileDoesNotExistException", "Could not find path final.md"), (
        f"the refused move's target answered {absent!r}"
    )

    landed = cc.create_commit(
        repositoryName=repo, branchName="main", parentCommitId=seed, commitMessage="move only",
        putFiles=[move],
    )
    assert _head(cc, repo) == landed["commitId"], "the accepted move did not advance the branch"
    final = cc.get_file(repositoryName=repo, commitSpecifier="main", filePath="final.md")
    assert final["fileContent"] == _DRAFT, (
        f"final.md reads {final['fileContent']!r} after the move, expected {_DRAFT!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
