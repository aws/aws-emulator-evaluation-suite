"""blob-from-another-repository-rejected-until-committed-there."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "blob-from-another-repository-rejected-until-committed-there"
GROUP = "blobs"
SERVICES = ["codecommit"]

_PAYLOAD = b"shared configuration v1\nmode=strict\n"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but succeeded: {answer!r}")


def _new_repo(ctx, cc) -> str:
    name = ctx.unique_name("sim2real-behav-cc-")
    cc.create_repository(repositoryName=name, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda n=name: cc.delete_repository(repositoryName=n),
                             "RepositoryDoesNotExistException"))
    return name


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A blob id is scoped to the repository holding the object: another repository refuses it as
    absent until the same bytes are committed there, after which it serves the identical blob.
    """
    cc = ctx.client("codecommit")
    source = _new_repo(ctx, cc)
    other = _new_repo(ctx, cc)

    blob_id = cc.put_file(repositoryName=source, branchName="trunk", filePath="app.conf",
                          fileContent=_PAYLOAD, commitMessage="config")["blobId"]
    base = cc.put_file(repositoryName=other, branchName="trunk", filePath="README",
                       fileContent=b"unrelated\n", commitMessage="readme")["commitId"]

    served = cc.get_blob(repositoryName=source, blobId=blob_id)["content"]
    assert served == _PAYLOAD, f"the owning repository served {served!r}"

    got = _refusal(lambda: cc.get_blob(repositoryName=other, blobId=blob_id))
    want = ("BlobIdDoesNotExistException",
            f"AWS CodeCommit could not find the blob {blob_id} in the repository.")
    assert got == want, f"reading the blob from a repository that never held it answered {got!r}"

    tree = cc.get_folder(repositoryName=other, commitSpecifier="trunk", folderPath="/")
    paths = sorted(f["absolutePath"] for f in tree["files"])
    assert paths == ["README"], f"the refused read left the other repository with files {paths!r}"

    landed = cc.put_file(repositoryName=other, branchName="trunk", filePath="copied.conf",
                         fileContent=_PAYLOAD, parentCommitId=base,
                         commitMessage="copy config")["blobId"]
    assert landed == blob_id, (
        f"the same bytes committed elsewhere got a different blob id ({landed!r} != {blob_id!r})"
    )
    copied = cc.get_blob(repositoryName=other, blobId=blob_id)["content"]
    assert copied == _PAYLOAD, f"after the commit the other repository served {copied!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
