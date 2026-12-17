"""get-file-of-a-deleted-path-rejected-at-head-but-served-at-the-prior-commit."""
from __future__ import annotations

import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-file-of-a-deleted-path-rejected-at-head-but-served-at-the-prior-commit"
GROUP = "data-plane"
SERVICES = ["codecommit"]


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _drop_repository(cc, name):
    def undo() -> None:
        try:
            cc.delete_repository(repositoryName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "RepositoryDoesNotExistException":
                raise

    return undo


def _git_blob_id(data: bytes) -> str:
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """After DeleteFile, GetFile of that path at the branch head is refused as missing, while the
    commit before the deletion still serves its bytes and the untouched neighbour stays readable.
    """
    cc = ctx.client("codecommit")
    repo = ctx.unique_name("sim2real-cc-gfdel-")
    cc.create_repository(repositoryName=repo, tags={"sim2real": "get-file-after-delete"})
    ctx.on_cleanup(_drop_repository(cc, repo))

    doomed, kept = b"to be removed\n", b"stays in the tree\n"
    c1 = cc.put_file(
        repositoryName=repo, branchName="main", filePath="docs/doomed.txt",
        fileContent=doomed, commitMessage="add doomed",
    )["commitId"]
    c2 = cc.put_file(
        repositoryName=repo, branchName="main", filePath="docs/kept.txt",
        fileContent=kept, parentCommitId=c1, commitMessage="add kept",
    )["commitId"]

    before = cc.get_file(repositoryName=repo, filePath="docs/doomed.txt")
    assert before["fileContent"] == doomed, f"before the delete GetFile served {before['fileContent']!r}"

    removal = cc.delete_file(
        repositoryName=repo, branchName="main", filePath="docs/doomed.txt",
        parentCommitId=c2, commitMessage="remove doomed",
    )
    c3 = removal["commitId"]
    assert removal["blobId"] == _git_blob_id(doomed), (
        f"DeleteFile reported removing blob {removal['blobId']!r}, not the git id of the bytes"
    )
    head = cc.get_branch(repositoryName=repo, branchName="main")["branch"]["commitId"]
    assert head == c3, f"the branch head is {head!r}, not the deleting commit {c3!r}"

    refused = _refusal(lambda: cc.get_file(repositoryName=repo, filePath="docs/doomed.txt"))
    assert refused == (
        "FileDoesNotExistException",
        "Could not find path docs/doomed.txt",
    ), f"GetFile of the deleted path at the head gave {refused!r}"

    pinned = _refusal(lambda: cc.get_file(
        repositoryName=repo, filePath="docs/doomed.txt", commitSpecifier=c3,
    ))
    assert pinned == refused, f"GetFile at the deleting commit id gave {pinned!r}, not {refused!r}"

    prior = cc.get_file(repositoryName=repo, filePath="docs/doomed.txt", commitSpecifier=c2)
    assert prior["fileContent"] == doomed, (
        f"the commit before the delete serves {prior['fileContent']!r} for the deleted path"
    )
    assert prior["commitId"] == c2, f"GetFile at the prior commit reported commit {prior['commitId']!r}"

    neighbour = cc.get_file(repositoryName=repo, filePath="docs/kept.txt")
    assert neighbour["fileContent"] == kept, (
        f"the untouched file reads {neighbour['fileContent']!r} after its sibling's delete"
    )
    assert neighbour["commitId"] == c3, (
        f"GetFile of the untouched file resolved the head to {neighbour['commitId']!r}, not {c3!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
