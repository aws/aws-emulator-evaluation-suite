"""put-file-one-byte-over-six-mib-rejected."""

from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-file-one-byte-over-six-mib-rejected"
GROUP = "data-plane"
SERVICES = ["codecommit"]

LIMIT = 6 * 1024 * 1024


def _content(size: int, seed: bytes) -> bytes:
    """``size`` bytes of a repeated, seed-specific line."""
    line = b"put-file size probe " + seed + b"\n"
    return (line * (size // len(line) + 1))[:size]


def _refused(fn):
    """The (code, message) ``fn`` is refused with; it raises if the call succeeds instead."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"PutFile was expected to be refused but committed {out.get('commitId')!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """PutFile commits content of exactly 6 MiB but refuses one byte more with
    FileContentSizeLimitExceededException, leaving the branch head and the tree unchanged.

    Reference: https://docs.aws.amazon.com/codecommit/latest/userguide/limits.html
    Reference: https://docs.aws.amazon.com/codecommit/latest/APIReference/API_PutFile.html
    """
    cc = ctx.client("codecommit")
    repo = ctx.unique_name("sim2real-behav-ccputmax-")
    cc.create_repository(
        repositoryName=repo,
        repositoryDescription="sim2real put file size limit",
        tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(
        _teardown(lambda: cc.delete_repository(repositoryName=repo), "RepositoryDoesNotExistException")
    )

    at_limit = _content(LIMIT, b"at")
    first = cc.put_file(
        repositoryName=repo,
        branchName="main",
        filePath="data/at-limit.bin",
        fileContent=at_limit,
        commitMessage="content at the size limit",
    )
    for field in ("commitId", "blobId", "treeId"):
        assert re.fullmatch(r"[0-9a-f]{40}", first.get(field) or ""), (
            f"PutFile {field} is not a 40-hex git object id: {first.get(field)!r}"
        )
    read = cc.get_file(repositoryName=repo, commitSpecifier="main", filePath="data/at-limit.bin")
    assert read["fileSize"] == LIMIT, f"GetFile reports fileSize {read['fileSize']!r}, want {LIMIT}"
    assert read["fileContent"] == at_limit, "GetFile bytes differ from the 6 MiB content committed"
    assert read["commitId"] == first["commitId"], (
        f"GetFile(main) resolved {read['commitId']!r}; PutFile committed {first['commitId']!r}"
    )

    over = _content(LIMIT + 1, b"over")
    got = _refused(
        lambda: cc.put_file(
            repositoryName=repo,
            branchName="main",
            parentCommitId=first["commitId"],
            filePath="data/over-limit.bin",
            fileContent=over,
            commitMessage="content one byte over the size limit",
        )
    )
    want = (
        "FileContentSizeLimitExceededException",
        "The maximum file size for adding a file from the AWS CodeCommit console or using the "
        "PutFile API is 6 MB. For files larger than 6 MB but smaller than 2 GB, use a Git client.",
    )
    assert got == want, f"PutFile of {LIMIT + 1} bytes answered {got!r}, want {want!r}"

    head = cc.get_branch(repositoryName=repo, branchName="main")["branch"]["commitId"]
    assert head == first["commitId"], f"main moved to {head!r} after the refused PutFile"
    listed = cc.get_folder(repositoryName=repo, commitSpecifier="main", folderPath="data")["files"]
    paths = sorted(f["absolutePath"] for f in listed)
    assert paths == ["data/at-limit.bin"], f"GetFolder(data) lists {paths!r} after the refusal"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
