"""create-commit-source-file-move-and-copy-report-their-paths-and-blob-ids."""
from __future__ import annotations

import hashlib
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-commit-source-file-move-and-copy-report-their-paths-and-blob-ids"
GROUP = "commits"
SERVICES = ["codecommit"]

_NOTES = b"meeting notes: ship the parser on friday\n"
_KEEP = b"keep this file where it is\n"


def _git_blob_id(content: bytes) -> str:
    """The git object id of a blob: SHA-1 over b'blob <size>\\0' and the bytes."""
    return hashlib.sha1(b"blob %d\x00" % len(content) + content).hexdigest()  # noqa: S324


def _entries(listed: list) -> dict:
    """absolutePath -> (blobId, fileMode) for one filesAdded/Updated/Deleted array."""
    out = {f["absolutePath"]: (f["blobId"], f["fileMode"]) for f in listed}
    assert len(out) == len(listed), f"a path repeats in {listed!r}"
    return out


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _drop(cc, name: str):
    def undo() -> None:
        try:
            cc.delete_repository(repositoryName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "RepositoryDoesNotExistException":
                raise

    return undo


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A CreateCommit put whose sourceFile has isMove reports the new path added and the source
    deleted under one blob id, while a copy keeps its source; the moved source stays in the parent.

    Reference: https://docs.aws.amazon.com/codecommit/latest/APIReference/API_SourceFileSpecifier.html
    """
    cc = ctx.client("codecommit")
    repo = ctx.unique_name("sim2real-cc-move-")
    cc.create_repository(repositoryName=repo, tags={"sim2real": CHECK})
    ctx.on_cleanup(_drop(cc, repo))

    first = cc.create_commit(
        repositoryName=repo, branchName="main", commitMessage="seed",
        putFiles=[{"filePath": "docs/notes.txt", "fileContent": _NOTES},
                  {"filePath": "keep.txt", "fileContent": _KEEP}],
    )
    base = first["commitId"]
    assert re.fullmatch(r"[0-9a-f]{40}", base), f"commitId has an unexpected form: {base!r}"
    assert _entries(first["filesAdded"]) == {
        "docs/notes.txt": (_git_blob_id(_NOTES), "NORMAL"),
        "keep.txt": (_git_blob_id(_KEEP), "NORMAL"),
    }, f"the seed commit reported filesAdded {first['filesAdded']!r}"

    moved = cc.create_commit(
        repositoryName=repo, branchName="main", parentCommitId=base, commitMessage="reshuffle",
        putFiles=[
            {"filePath": "archive/notes.txt",
             "sourceFile": {"filePath": "docs/notes.txt", "isMove": True}},
            {"filePath": "copy-of-keep.txt", "sourceFile": {"filePath": "keep.txt"}},
        ],
    )
    head = moved["commitId"]
    assert re.fullmatch(r"[0-9a-f]{40}", head) and head != base, (
        f"the new commitId has an unexpected form or repeats its parent: {head!r}"
    )
    added = _entries(moved["filesAdded"])
    assert added == {
        "archive/notes.txt": (_git_blob_id(_NOTES), "NORMAL"),
        "copy-of-keep.txt": (_git_blob_id(_KEEP), "NORMAL"),
    }, f"the move-and-copy commit reported filesAdded {moved['filesAdded']!r}"
    deleted = _entries(moved["filesDeleted"])
    assert deleted == {"docs/notes.txt": (_git_blob_id(_NOTES), "NORMAL")}, (
        f"the move-and-copy commit reported filesDeleted {moved['filesDeleted']!r}, "
        "expected only the moved source"
    )
    assert moved["filesUpdated"] == [], f"filesUpdated was {moved['filesUpdated']!r}, expected []"

    commit = cc.get_commit(repositoryName=repo, commitId=head)["commit"]
    assert commit["treeId"] == moved["treeId"], (
        f"GetCommit treeId {commit['treeId']!r} differs from CreateCommit's {moved['treeId']!r}"
    )
    assert commit["parents"] == [base], f"the new commit's parents are {commit['parents']!r}"

    for path, content in (("archive/notes.txt", _NOTES), ("copy-of-keep.txt", _KEEP),
                          ("keep.txt", _KEEP)):
        got = cc.get_file(repositoryName=repo, commitSpecifier="main", filePath=path)
        assert got["fileContent"] == content, (
            f"{path} at the head reads {got['fileContent']!r}, expected {content!r}"
        )
        assert got["commitId"] == head, f"{path} was served from {got['commitId']!r}, not the head"

    gone = _refusal(lambda: cc.get_file(repositoryName=repo, commitSpecifier="main",
                                        filePath="docs/notes.txt"))
    assert gone == ("FileDoesNotExistException", "Could not find path docs/notes.txt"), (
        f"reading the moved source at the head answered {gone!r}"
    )
    older = cc.get_file(repositoryName=repo, commitSpecifier=base, filePath="docs/notes.txt")
    assert older["fileContent"] == _NOTES, (
        f"the moved source at the parent commit reads {older['fileContent']!r}, expected {_NOTES!r}"
    )

    folder = _refusal(lambda: cc.get_folder(repositoryName=repo, commitSpecifier="main",
                                            folderPath="docs"))
    assert folder == ("FolderDoesNotExistException", "Could not find path docs"), (
        f"the folder the move emptied answered {folder!r}; without keepEmptyFolders it is dropped"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
