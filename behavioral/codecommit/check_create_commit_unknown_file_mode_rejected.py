"""create-commit-unknown-file-mode-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-commit-unknown-file-mode-rejected"
GROUP = "commit"
SERVICES = ["codecommit"]

_COMMIT_ID = re.compile(r"[0-9a-f]{40}")
_SCRIPT = b"#!/bin/sh\nprintf 'ready\\n'\n"


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; a success is itself a failure."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the commit was expected to be refused but returned {answer!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """CreateCommit refuses an unknown putFiles fileMode such as READ_ONLY and writes nothing;
    the same entry at EXECUTABLE commits the file with that mode.
    """
    cc = ctx.client("codecommit")
    repo = ctx.unique_name("sim2real-behav-ccfmode-")
    cc.create_repository(repositoryName=repo, tags={"sim2real": repo})
    ctx.on_cleanup(lambda: cc.delete_repository(repositoryName=repo))

    base = cc.create_commit(
        repositoryName=repo, branchName="main", commitMessage="base",
        putFiles=[{"filePath": "README.md", "fileContent": b"tools\n"}],
    )["commitId"]
    assert _COMMIT_ID.fullmatch(base), f"base commit id {base!r} is not a 40-hex object id"

    def commit_script(mode):
        return cc.create_commit(
            repositoryName=repo, branchName="main", parentCommitId=base,
            commitMessage=f"add the script at {mode}",
            putFiles=[{"filePath": "bin/ready.sh", "fileMode": mode, "fileContent": _SCRIPT}],
        )

    got = _refusal(lambda: commit_script("READ_ONLY"))
    want = ("InvalidFileModeException",
            "The file mode permission is not valid. For a list of valid file mode permissions, "
            "see the AWS CodeCommit API Reference.")
    assert got == want, f"fileMode READ_ONLY answered {got!r}, expected {want!r}"

    tip = cc.get_branch(repositoryName=repo, branchName="main")["branch"]["commitId"]
    assert tip == base, "the refused commit moved main off the base commit"
    missing = _refusal(lambda: cc.get_file(repositoryName=repo, commitSpecifier="main",
                                           filePath="bin/ready.sh"))
    assert missing == ("FileDoesNotExistException", "Could not find path bin/ready.sh"), (
        f"reading the refused file answered {missing!r}"
    )

    accepted = commit_script("EXECUTABLE")
    assert _COMMIT_ID.fullmatch(accepted["commitId"]), (
        f"the EXECUTABLE commit id {accepted['commitId']!r} is not a 40-hex object id"
    )
    added = [(f["absolutePath"], f["fileMode"]) for f in accepted["filesAdded"]]
    assert added == [("bin/ready.sh", "EXECUTABLE")], f"filesAdded reported {added!r}"
    tip = cc.get_branch(repositoryName=repo, branchName="main")["branch"]["commitId"]
    assert tip == accepted["commitId"], "main does not point at the accepted commit"
    stored = cc.get_file(repositoryName=repo, commitSpecifier="main", filePath="bin/ready.sh")
    assert (stored["fileMode"], stored["fileContent"]) == ("EXECUTABLE", _SCRIPT), (
        f"GetFile reads mode {stored['fileMode']!r} and content {stored['fileContent']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
