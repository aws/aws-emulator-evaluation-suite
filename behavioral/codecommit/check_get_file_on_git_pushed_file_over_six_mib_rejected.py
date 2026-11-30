"""get-file-on-git-pushed-file-over-six-mib-rejected."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile

from botocore.exceptions import ClientError
from fidelity_tests_runner import require_tools

from behavioral_harness import tags

CHECK = "get-file-on-git-pushed-file-over-six-mib-rejected"
GROUP = "data-plane"
SERVICES = ["codecommit"]

MAX_BYTES = 6 * 1024 * 1024


def _bytes_of(size: int, label: bytes) -> bytes:
    """A compressible body of exactly ``size`` bytes."""
    row = b"get-file size limit row " + label + b"\n"
    return (row * (size // len(row) + 1))[:size]


def _code_and_message(fn):
    """What ``fn`` is refused with, as (code, message); a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        e = exc.response["Error"]
        return e.get("Code"), e.get("Message")
    raise AssertionError(f"GetFile should have been refused; it served {answer.get('fileSize')!r} bytes")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _run_git(repo_dir, args, env=None, timeout=60):
    proc = subprocess.run(
        ["git", "-C", repo_dir, *args], capture_output=True, text=True, env=env, timeout=timeout
    )
    assert proc.returncode == 0, f"git {args[0]!r} failed ({proc.returncode}): {proc.stderr[-300:]!r}"
    return proc.stdout.strip()


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:native", "plane:data")
def run(ctx) -> None:
    """GetFile reads a git-pushed 6 MiB file by path but refuses a 6 MiB + 1 byte file in the same
    commit with FileTooLargeException; the larger file's metadata stays readable through GetFolder.

    Reference: https://docs.aws.amazon.com/codecommit/latest/userguide/limits.html
    Reference: https://docs.aws.amazon.com/codecommit/latest/APIReference/API_GetFile.html
    """
    require_tools("git", "aws")
    cc = ctx.client("codecommit")
    repo = ctx.unique_name("sim2real-behav-ccgetfilemax-")
    created = cc.create_repository(
        repositoryName=repo,
        repositoryDescription="sim2real get file size limit",
        tags={"sim2real": CHECK},
    )["repositoryMetadata"]
    ctx.on_cleanup(
        _teardown(lambda: cc.delete_repository(repositoryName=repo), "RepositoryDoesNotExistException")
    )

    tree = tempfile.mkdtemp(prefix="sim2real-ccgetfile-")
    ctx.on_cleanup(lambda: shutil.rmtree(tree, ignore_errors=True))
    os.makedirs(os.path.join(tree, "assets"))
    content = {
        "assets/fits.bin": _bytes_of(MAX_BYTES, b"fits"),
        "assets/too-big.bin": _bytes_of(MAX_BYTES + 1, b"too-big"),
    }
    _run_git(tree, ["init", "-q", "-b", "trunk"])
    _run_git(tree, ["config", "user.email", "sim2real@example.com"])
    _run_git(tree, ["config", "user.name", "sim2real"])
    for rel, data in content.items():
        with open(os.path.join(tree, rel), "wb") as out:
            out.write(data)
    _run_git(tree, ["add", "-A"])
    _run_git(tree, ["commit", "-q", "-m", "two files either side of the API read limit"])
    commit = _run_git(tree, ["rev-parse", "HEAD"])
    pushed_blobs = {rel: _run_git(tree, ["rev-parse", f"HEAD:{rel}"]) for rel in content}

    url, extra = ctx.endpoint_route(created["cloneUrlHttp"])
    git_env = dict(ctx.subprocess_env())
    git_env.update(GIT_TERMINAL_PROMPT="0", GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
    cfg = ["-c", "credential.helper=!aws codecommit credential-helper $@", "-c", "credential.UseHttpPath=true"]
    if extra:
        cfg += ["-c", f"http.extraHeader=Host: {extra['Host']}"]
    _run_git(tree, [*cfg, "push", "--quiet", url, "trunk:trunk"], env=git_env, timeout=240)

    fits = cc.get_file(repositoryName=repo, commitSpecifier="trunk", filePath="assets/fits.bin")
    assert fits["commitId"] == commit, f"GetFile(trunk) resolved {fits['commitId']!r}, pushed {commit!r}"
    assert fits["fileSize"] == MAX_BYTES, f"fits.bin fileSize {fits['fileSize']!r}, want {MAX_BYTES}"
    assert fits["fileContent"] == content["assets/fits.bin"], "fits.bin bytes differ from the push"

    got = _code_and_message(
        lambda: cc.get_file(repositoryName=repo, commitSpecifier="trunk", filePath="assets/too-big.bin")
    )
    want = (
        "FileTooLargeException",
        "The file cannot be delivered because the size exceeds the file size limit. The maximum "
        "file size for retrieving from the AWS CodeCommit console or using the GetFile API is "
        "6 MB. For files larger than 6 MB, use a Git client.",
    )
    assert got == want, f"GetFile of a {MAX_BYTES + 1}-byte file answered {got!r}, want {want!r}"

    folder = cc.get_folder(repositoryName=repo, commitSpecifier=commit, folderPath="assets")
    served_blobs = {f["absolutePath"]: f["blobId"] for f in folder["files"]}
    assert sorted(served_blobs) == sorted(content), (
        f"GetFolder(assets) lists {sorted(served_blobs)!r}, want {sorted(content)!r}"
    )
    for rel, blob in pushed_blobs.items():
        assert served_blobs[rel] == blob, (
            f"GetFolder reports blobId {served_blobs[rel]!r} for {rel}; git computed {blob!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
