"""deleted-comment-content-keeps-comment-in-compared-commit-thread."""
from __future__ import annotations

import re
import uuid

from behavioral_harness import tags

CHECK = "deleted-comment-content-keeps-comment-in-compared-commit-thread"
GROUP = "comments"
SERVICES = ["codecommit"]

_SHA = re.compile(r"[0-9a-f]{40}")


def _thread(cc, repo: str, before: str, after: str) -> dict:
    """Every comment on the before..after comparison, by comment id."""
    found = {}
    for page in cc.get_paginator("get_comments_for_compared_commit").paginate(
        repositoryName=repo, beforeCommitId=before, afterCommitId=after
    ):
        for block in page["commentsForComparedCommitData"]:
            for comment in block["comments"]:
                found[comment["commentId"]] = comment
    return found


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """Deleting a comment's content keeps the comment itself: it stays in the comparison's thread
    under its id, marked deleted with no content, while its sibling keeps its text.

    Reference: https://docs.aws.amazon.com/codecommit/latest/userguide/how-to-commit-comment.html
    """
    cc = ctx.client("codecommit")
    repo = ctx.unique_name("sim2real-cccmt-")
    cc.create_repository(
        repositoryName=repo,
        repositoryDescription="sim2real comment content deletion",
        tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(lambda: cc.delete_repository(repositoryName=repo))

    first = cc.put_file(
        repositoryName=repo, branchName="mainline", filePath="doc.md",
        fileContent=b"draft\n", commitMessage="draft",
    )["commitId"]
    assert _SHA.fullmatch(first), f"first commit id has an unexpected form: {first!r}"
    second = cc.put_file(
        repositoryName=repo, branchName="mainline", filePath="doc.md",
        fileContent=b"revised\n", parentCommitId=first, commitMessage="revise",
    )["commitId"]
    assert _SHA.fullmatch(second), f"second commit id has an unexpected form: {second!r}"

    doomed = cc.post_comment_for_compared_commit(
        repositoryName=repo, beforeCommitId=first, afterCommitId=second,
        content="please split this change", clientRequestToken=str(uuid.uuid4()),
    )["comment"]
    kept = cc.post_comment_for_compared_commit(
        repositoryName=repo, beforeCommitId=first, afterCommitId=second,
        content="looks fine to me", clientRequestToken=str(uuid.uuid4()),
    )["comment"]
    doomed_id, kept_id = doomed["commentId"], kept["commentId"]
    ids = (doomed_id, kept_id)
    assert all(isinstance(c, str) and c for c in ids) and doomed_id != kept_id, (
        f"comment ids are not two distinct non-empty strings: {doomed_id!r}, {kept_id!r}"
    )
    for cid, text in ((doomed_id, "please split this change"), (kept_id, "looks fine to me")):
        read = cc.get_comment(commentId=cid)["comment"]
        assert (read["commentId"], read["content"]) == (cid, text), (
            f"GetComment answered id {read.get('commentId')!r}, content {read.get('content')!r}"
        )

    before = _thread(cc, repo, first, second)
    assert set(before) == {doomed_id, kept_id}, f"thread before the delete holds {sorted(before)!r}"

    gone = cc.delete_comment_content(commentId=doomed_id)["comment"]
    assert gone["commentId"] == doomed_id, f"delete answered comment {gone['commentId']!r}"
    assert gone["deleted"] is True, f"delete answered deleted={gone.get('deleted')!r}"

    after = _thread(cc, repo, first, second)
    assert set(after) == {doomed_id, kept_id}, (
        f"thread after the delete holds {sorted(after)!r}; the comment itself must remain"
    )
    stub = after[doomed_id]
    assert stub["deleted"] is True, f"listed comment has deleted={stub.get('deleted')!r}"
    assert not stub.get("content"), f"listed deleted comment still carries {stub.get('content')!r}"
    assert stub["creationDate"] == doomed["creationDate"], (
        f"creationDate changed from {doomed['creationDate']!r} to {stub['creationDate']!r}"
    )
    sibling = after[kept_id]
    assert sibling["deleted"] is False, f"sibling comment has deleted={sibling.get('deleted')!r}"
    assert sibling["content"] == "looks fine to me", f"sibling content is {sibling.get('content')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
