"""kept-empty-folder-placeholder-cannot-be-moved-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kept-empty-folder-placeholder-cannot-be-moved-rejected"
GROUP = "commits"
SERVICES = ["codecommit"]

_LONE = b"the only file in the folder\n"
_TOP = b"top-level readme\n"
_RESTRICTED = (
    "The source file is a .gitkeep file, which cannot be copied or moved. Either specify empty "
    "content for the destination file, or move the .gitkeep file locally and push the change "
    "using a Git client."
)


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _tip(cc, repo: str) -> str:
    return cc.get_branch(repositoryName=repo, branchName="main")["branch"]["commitId"]


def _folder_files(cc, repo: str, folder: str) -> list:
    got = cc.get_folder(repositoryName=repo, commitSpecifier="main", folderPath=folder)
    return sorted(f["absolutePath"] for f in got["files"])


def _delete_repo(cc, name: str):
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
    """With keepEmptyFolders a deletion that empties a folder leaves a placeholder file there, and
    CreateCommit refuses to move it with RestrictedSourceFileException while an ordinary move commits.

    Reference: https://docs.aws.amazon.com/codecommit/latest/APIReference/API_CreateCommit.html
    """
    cc = ctx.client("codecommit")
    repo = ctx.unique_name("sim2real-cc-gitkeep-")
    cc.create_repository(repositoryName=repo, tags={"sim2real": CHECK})
    ctx.on_cleanup(_delete_repo(cc, repo))

    seed = cc.create_commit(
        repositoryName=repo, branchName="main", commitMessage="seed",
        putFiles=[{"filePath": "assets/lone.txt", "fileContent": _LONE},
                  {"filePath": "readme.txt", "fileContent": _TOP}],
    )["commitId"]
    assert re.fullmatch(r"[0-9a-f]{40}", seed), f"the seed commitId has an unexpected form: {seed!r}"

    emptied = cc.create_commit(
        repositoryName=repo, branchName="main", parentCommitId=seed, commitMessage="empty it",
        deleteFiles=[{"filePath": "assets/lone.txt"}], keepEmptyFolders=True,
    )
    kept = emptied["commitId"]
    assert re.fullmatch(r"[0-9a-f]{40}", kept) and kept != seed, (
        f"the emptying commit has an unexpected id: {kept!r}"
    )
    deleted = [f["absolutePath"] for f in emptied["filesDeleted"]]
    assert deleted == ["assets/lone.txt"], f"filesDeleted was {emptied['filesDeleted']!r}"
    placeholder = "assets/.gitkeep"
    files = _folder_files(cc, repo, "assets")
    assert files == [placeholder], (
        f"the kept folder holds {files!r}, expected only the placeholder {placeholder!r}"
    )

    refused = _refusal(lambda: cc.create_commit(
        repositoryName=repo, branchName="main", parentCommitId=kept, commitMessage="move it",
        putFiles=[{"filePath": "moved-placeholder",
                   "sourceFile": {"filePath": placeholder, "isMove": True}}],
    ))
    assert refused == ("RestrictedSourceFileException", _RESTRICTED), (
        f"moving the folder placeholder answered {refused!r}"
    )
    assert _tip(cc, repo) == kept, "the refused move advanced the branch"
    assert _folder_files(cc, repo, "assets") == [placeholder], "the refused move changed the folder"

    ordinary = cc.create_commit(
        repositoryName=repo, branchName="main", parentCommitId=kept, commitMessage="move readme",
        putFiles=[{"filePath": "assets/readme.txt",
                   "sourceFile": {"filePath": "readme.txt", "isMove": True}}],
    )
    moved_id = ordinary["commitId"]
    assert re.fullmatch(r"[0-9a-f]{40}", moved_id) and moved_id != kept, (
        f"the ordinary move has an unexpected commitId: {moved_id!r}"
    )
    assert _tip(cc, repo) == moved_id, "the ordinary move did not advance the branch"
    moved = cc.get_file(repositoryName=repo, commitSpecifier="main", filePath="assets/readme.txt")
    assert moved["fileContent"] == _TOP, f"the moved readme reads {moved['fileContent']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
