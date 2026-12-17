"""put-file-path-beneath-an-existing-file-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-file-path-beneath-an-existing-file-rejected"
GROUP = "data-plane"
SERVICES = ["codecommit"]

_HEX40 = re.compile(r"[0-9a-f]{40}")


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, quoting what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {got!r}")


def _teardown_repo(cc, name: str):
    def undo() -> None:
        try:
            cc.delete_repository(repositoryName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "RepositoryDoesNotExistException":
                raise

    return undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """PutFile at a path that runs through an existing file is refused and commits nothing, a
    sibling folder path commits; once that file is deleted, the same PutFile commits a folder.
    """
    cc = ctx.client("codecommit")
    repo = ctx.unique_name("sim2real-behav-ccpath-")
    cc.create_repository(repositoryName=repo, tags={"sim2real": "put-file-path-conflict"})
    ctx.on_cleanup(_teardown_repo(cc, repo))

    plain = "notes"
    file_bytes = b"plain file contents\n"
    base = cc.put_file(repositoryName=repo, branchName="main", filePath=plain,
                       fileContent=file_bytes, commitMessage="add a plain file")
    nested = b"nested file contents\n"

    # Positive control: a nested path whose folder does not collide with a file.
    sibling = cc.put_file(repositoryName=repo, branchName="main", filePath="docs/inner.md",
                          fileContent=nested, parentCommitId=base["commitId"],
                          commitMessage="add a nested file beside it")
    tip = sibling["commitId"]
    for label, commit_id in (("first", base["commitId"]), ("sibling", tip)):
        assert _HEX40.fullmatch(commit_id), f"the {label} commit id {commit_id!r} is not 40 hex"
    assert tip != base["commitId"], "the sibling commit repeats the first commit id"

    code, message = _refusal(lambda: cc.put_file(
        repositoryName=repo, branchName="main", filePath=f"{plain}/inner.md", fileContent=nested,
        parentCommitId=tip, commitMessage="nest a file under the plain file"))
    assert code == "DirectoryNameConflictsWithFileNameException", (
        f"a path through the file 'notes' was refused with {code!r}: {message!r}"
    )
    expected = (
        "Cannot add the file. The provided path name has the same name as a file in this "
        "repository. Either provide a different name for the path, or provide the name of an "
        f"existing path. Conflicting folder name: {plain}"
    )
    assert message == expected, f"refusal message {message!r}, expected {expected!r}"

    after = cc.get_branch(repositoryName=repo, branchName="main")["branch"]["commitId"]
    assert _HEX40.fullmatch(after), f"the branch tip {after!r} is not 40 hex"
    assert after == tip, "the refused PutFile moved the branch tip"
    kept = cc.get_file(repositoryName=repo, commitSpecifier="main", filePath=plain)
    assert kept["fileContent"] == file_bytes, f"'notes' now holds {kept['fileContent']!r}"
    code, _ = _refusal(lambda: cc.get_file(repositoryName=repo, commitSpecifier="main",
                                           filePath=f"{plain}/inner.md"))
    assert code == "FileDoesNotExistException", f"reading the refused path gave {code!r}"

    # Restore: with the file gone, the identical PutFile is accepted.
    removed = cc.delete_file(repositoryName=repo, branchName="main", filePath=plain,
                             parentCommitId=tip, commitMessage="remove the plain file")
    assert _HEX40.fullmatch(removed["commitId"]), "the removal commit id is not 40 hex"
    assert removed["commitId"] not in (base["commitId"], tip), (
        "the removal commit repeats an earlier commit id"
    )
    put = cc.put_file(repositoryName=repo, branchName="main", filePath=f"{plain}/inner.md",
                      fileContent=nested, parentCommitId=removed["commitId"],
                      commitMessage="nest a file under the plain file")
    folder = cc.get_folder(repositoryName=repo, commitSpecifier=put["commitId"],
                           folderPath=plain)
    names = sorted(f["relativePath"] for f in folder["files"])
    assert names == ["inner.md"], f"folder 'notes' holds files {names!r}, expected ['inner.md']"
    read = cc.get_file(repositoryName=repo, commitSpecifier="main", filePath=f"{plain}/inner.md")
    assert read["fileContent"] == nested, f"'notes/inner.md' holds {read['fileContent']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
