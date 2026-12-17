"""compared-commit-comment-on-unchanged-file-anchors-one-blob."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "compared-commit-comment-on-unchanged-file-anchors-one-blob"
GROUP = "comments"
SERVICES = ["codecommit"]

_STEADY = "LICENSE.txt"
_EDITED = "config/app.ini"
_SHA1 = re.compile(r"[0-9a-f]{40}")


def _remove(delete, *gone: str):
    """Cleanup for ``delete``; only the ``gone`` codes count as already removed."""

    def go() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return go


def _blob(cc, repo: str, commit: str, path: str) -> str:
    blob = cc.get_file(repositoryName=repo, commitSpecifier=commit, filePath=path)["blobId"]
    assert _SHA1.fullmatch(blob), f"GetFile returned blob id {blob!r} for {path!r}"
    return blob


def _thread_blobs(cc, repo: str, before: str, after: str, want: int, budget_s: float = 60.0) -> dict:
    """filePath -> (beforeBlobId, afterBlobId) per comment group, once ``want`` groups are listed."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = {}
        for page in cc.get_paginator("get_comments_for_compared_commit").paginate(
            repositoryName=repo, beforeCommitId=before, afterCommitId=after
        ):
            for group in page["commentsForComparedCommitData"]:
                path = (group.get("location") or {}).get("filePath")
                seen[path] = (group.get("beforeBlobId"), group.get("afterBlobId"))
        if len(seen) >= want or time.monotonic() > deadline:
            return seen
        time.sleep(1)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A comparison comment on a file the two commits share unchanged is accepted and anchors to
    that one blob on both sides, while a comment on an edited file anchors to each side's blob.
    """
    cc = ctx.client("codecommit")
    repo = ctx.unique_name("sim2real-behav-ccsame-")
    cc.create_repository(repositoryName=repo, repositoryDescription="sim2real unchanged file",
                         tags={"sim2real": CHECK})
    ctx.on_cleanup(_remove(lambda: cc.delete_repository(repositoryName=repo),
                           "RepositoryDoesNotExistException"))

    base = cc.create_commit(
        repositoryName=repo, branchName="main", commitMessage="initial layout",
        putFiles=[
            {"filePath": _STEADY, "fileContent": b"Permission is granted.\n"},
            {"filePath": _EDITED, "fileContent": b"[app]\nmode=dev\n"},
        ],
    )["commitId"]
    assert _SHA1.fullmatch(base), f"the first commit returned id {base!r}"
    head = cc.create_commit(
        repositoryName=repo, branchName="main", parentCommitId=base, commitMessage="prod mode",
        putFiles=[{"filePath": _EDITED, "fileContent": b"[app]\nmode=prod\n"}],
    )["commitId"]
    assert _SHA1.fullmatch(head), f"the second commit returned id {head!r}"
    assert base != head, f"the second commit returned the first commit's id {head!r}"

    steady_blob = _blob(cc, repo, head, _STEADY)
    assert _blob(cc, repo, base, _STEADY) == steady_blob, (
        f"{_STEADY} was not written in the second commit, yet its blob differs between commits"
    )
    edited_before, edited_after = _blob(cc, repo, base, _EDITED), _blob(cc, repo, head, _EDITED)
    assert edited_before != edited_after, f"{_EDITED} kept blob {edited_after!r} across its edit"

    def remark(path: str, text: str):
        return cc.post_comment_for_compared_commit(
            repositoryName=repo, beforeCommitId=base, afterCommitId=head, content=text,
            location={"filePath": path, "filePosition": 1, "relativeFileVersion": "AFTER"},
        )

    steady = remark(_STEADY, "Name the licence.")
    assert (steady["beforeBlobId"], steady["afterBlobId"]) == (steady_blob, steady_blob), (
        f"the comment on the unchanged {_STEADY} anchored to "
        f"{(steady.get('beforeBlobId'), steady.get('afterBlobId'))!r}, not its blob {steady_blob!r}"
    )
    edited = remark(_EDITED, "Is prod intended?")
    assert (edited["beforeBlobId"], edited["afterBlobId"]) == (edited_before, edited_after), (
        f"the comment on the edited {_EDITED} anchored to "
        f"{(edited.get('beforeBlobId'), edited.get('afterBlobId'))!r}, "
        f"not {(edited_before, edited_after)!r}"
    )

    threads = _thread_blobs(cc, repo, base, head, 2)
    assert threads == {
        _STEADY: (steady_blob, steady_blob),
        _EDITED: (edited_before, edited_after),
    }, f"the comparison lists comment groups {threads!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
