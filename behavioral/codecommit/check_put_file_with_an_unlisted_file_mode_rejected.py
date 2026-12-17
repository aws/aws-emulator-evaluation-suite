"""put-file-with-an-unlisted-file-mode-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-file-with-an-unlisted-file-mode-rejected"
GROUP = "file-modes"
SERVICES = ["codecommit"]

_SCRIPT = b"#!/bin/sh\necho ready\n"


def _code_and_message(call):
    """(code, message) of the ClientError ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected a refusal, but the call answered {answer!r}")


def _delete_repository(cc, name):
    def undo() -> None:
        try:
            cc.delete_repository(repositoryName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "RepositoryDoesNotExistException":
                raise

    return undo


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """PutFile refuses a fileMode outside EXECUTABLE, NORMAL and SYMLINK with InvalidFileModeException
    and commits nothing, while the same file with fileMode EXECUTABLE commits and reads back executable."""
    cc = ctx.client("codecommit")
    repo = ctx.unique_name("sim2real-ccmode-")
    cc.create_repository(repositoryName=repo, tags={"sim2real": CHECK})
    ctx.on_cleanup(_delete_repository(cc, repo))

    head = cc.put_file(
        repositoryName=repo, branchName="trunk", filePath="README.txt",
        fileContent=b"scripts live in bin/\n", commitMessage="start",
    )["commitId"]
    assert re.fullmatch(r"[0-9a-f]{40}", head), (
        f"the first commit id is not 40 hex characters: {len(head)} characters"
    )

    got = _code_and_message(lambda: cc.put_file(
        repositoryName=repo, branchName="trunk", filePath="bin/run.sh", fileContent=_SCRIPT,
        fileMode="READONLY", parentCommitId=head, commitMessage="add runner",
    ))
    assert got == (
        "InvalidFileModeException",
        "The file mode permission is not valid. For a list of valid file mode permissions, "
        "see the AWS CodeCommit API Reference.",
    ), f"fileMode READONLY answered {got!r}"

    still = cc.get_branch(repositoryName=repo, branchName="trunk")["branch"]["commitId"]
    assert still == head, "the refused PutFile moved the branch to a new commit"
    absent = _code_and_message(lambda: cc.get_file(repositoryName=repo, filePath="bin/run.sh"))
    assert absent == ("FileDoesNotExistException", "Could not find path bin/run.sh"), (
        f"reading the refused file answered {absent!r}"
    )

    added = cc.put_file(
        repositoryName=repo, branchName="trunk", filePath="bin/run.sh", fileContent=_SCRIPT,
        fileMode="EXECUTABLE", parentCommitId=head, commitMessage="add runner",
    )
    hex40 = re.compile(r"[0-9a-f]{40}")
    assert hex40.fullmatch(added["commitId"]) and hex40.fullmatch(added["blobId"]), (
        f"the accepted PutFile answered a commit id of {len(added['commitId'])} and a blob id of "
        f"{len(added['blobId'])} characters, expected 40 hex characters each"
    )
    moved = cc.get_branch(repositoryName=repo, branchName="trunk")["branch"]["commitId"]
    assert moved == added["commitId"], "the branch does not point at the accepted PutFile's commit"

    stored = cc.get_file(repositoryName=repo, filePath="bin/run.sh", commitSpecifier="trunk")
    assert (stored["fileMode"], stored["fileContent"], stored["blobId"]) == (
        "EXECUTABLE", _SCRIPT, added["blobId"]
    ), f"the file reads back as mode {stored['fileMode']!r}, content {stored['fileContent']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
