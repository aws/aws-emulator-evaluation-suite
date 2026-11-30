"""get-blob-over-six-mib-pushed-by-git-rejected."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile

from botocore.exceptions import ClientError
from fidelity_tests_runner import require_tools

from behavioral_harness import tags

CHECK = "get-blob-over-six-mib-pushed-by-git-rejected"
GROUP = "data-plane"
SERVICES = ["codecommit"]

SIX_MIB = 6 * 1024 * 1024
PATTERN = b"codecommit blob size boundary\n"


def _payload(size: int) -> bytes:
    """Deterministic bytes of exactly ``size`` length that git packs compactly."""
    reps = size // len(PATTERN) + 1
    return (PATTERN * reps)[:size]


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected GetBlob to be refused, it answered {sorted(result)!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _git(cwd, *args, env=None, timeout=60):
    r = subprocess.run(
        ["git", "-C", cwd, *args], capture_output=True, text=True, env=env, timeout=timeout
    )
    assert r.returncode == 0, f"git {args[0]} exited {r.returncode}: {r.stderr[-300:]!r}"
    return r.stdout.strip()


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:native", "plane:data")
def run(ctx) -> None:
    """GetBlob serves a git-pushed blob of exactly 6 MiB but refuses one byte more with
    FileTooLargeException, while the over-limit blob stays listed in its folder under its git id.

    Reference: https://docs.aws.amazon.com/codecommit/latest/userguide/limits.html
    Reference: https://docs.aws.amazon.com/codecommit/latest/APIReference/API_GetBlob.html
    """
    require_tools("git", "aws")
    cc = ctx.client("codecommit")

    repo = ctx.unique_name("sim2real-behav-ccbigblob-")
    meta = cc.create_repository(
        repositoryName=repo,
        repositoryDescription="sim2real blob size boundary",
        tags={"sim2real": CHECK},
    )["repositoryMetadata"]
    ctx.on_cleanup(
        _teardown(lambda: cc.delete_repository(repositoryName=repo), "RepositoryDoesNotExistException")
    )

    work = tempfile.mkdtemp(prefix="sim2real-ccbigblob-")
    ctx.on_cleanup(lambda: shutil.rmtree(work, ignore_errors=True))

    files = {
        "small.txt": b"a blob well under the size limit\n",
        "at-limit.bin": _payload(SIX_MIB),
        "over-limit.bin": _payload(SIX_MIB + 1),
    }
    _git(work, "init", "-q", "-b", "main")
    _git(work, "config", "user.email", "sim2real@example.com")
    _git(work, "config", "user.name", "sim2real")
    for name, data in files.items():
        with open(os.path.join(work, name), "wb") as fh:
            fh.write(data)
    _git(work, "add", "-A")
    _git(work, "commit", "-q", "-m", "blobs either side of the size limit")
    head = _git(work, "rev-parse", "HEAD")
    blob_ids = {name: _git(work, "rev-parse", f"HEAD:{name}") for name in files}

    target_url, headers = ctx.endpoint_route(meta["cloneUrlHttp"])
    env = dict(ctx.subprocess_env())
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_CONFIG_GLOBAL"] = os.devnull
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    auth = ["-c", "credential.helper=!aws codecommit credential-helper $@", "-c", "credential.UseHttpPath=true"]
    if headers:
        auth += ["-c", f"http.extraHeader=Host: {headers['Host']}"]
    push = subprocess.run(
        ["git", "-C", work, *auth, "push", "--quiet", target_url, "main:main"],
        capture_output=True,
        text=True,
        env=env,
        timeout=240,
    )
    assert push.returncode == 0, f"git push exited {push.returncode}; stderr={push.stderr[-300:]!r}"

    served = cc.get_branch(repositoryName=repo, branchName="main")["branch"]["commitId"]
    assert served == head, f"GetBranch(main) reports {served!r}; git pushed {head!r}"

    small = cc.get_blob(repositoryName=repo, blobId=blob_ids["small.txt"])["content"]
    assert small == files["small.txt"], f"GetBlob(small.txt) returned {small[:80]!r}"

    at_limit = cc.get_blob(repositoryName=repo, blobId=blob_ids["at-limit.bin"])["content"]
    assert len(at_limit) == SIX_MIB, f"GetBlob(at-limit.bin) returned {len(at_limit)} bytes, want {SIX_MIB}"
    assert at_limit == files["at-limit.bin"], "GetBlob(at-limit.bin) bytes differ from what git pushed"

    got = _refusal(lambda: cc.get_blob(repositoryName=repo, blobId=blob_ids["over-limit.bin"]))
    want = (
        "FileTooLargeException",
        "This object exceeds the max size for retrieval via the API. "
        "Use the git client to retrieve this file.",
    )
    assert got == want, f"GetBlob of a {SIX_MIB + 1}-byte blob answered {got!r}, want {want!r}"

    listed = cc.get_folder(repositoryName=repo, commitSpecifier=head, folderPath="/")["files"]
    by_path = {f["absolutePath"]: f["blobId"] for f in listed}
    assert by_path == blob_ids, f"GetFolder(/) lists {by_path!r}; git committed {blob_ids!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
