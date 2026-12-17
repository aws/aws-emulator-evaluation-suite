"""update-comment-returns-comment-and-keeps-reactions."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-comment-returns-comment-and-keeps-reactions"
GROUP = "comments"
SERVICES = ["codecommit"]

_FIELDS = {
    "authorArn",
    "clientRequestToken",
    "commentId",
    "content",
    "creationDate",
    "deleted",
    "lastModifiedDate",
}


def _drop_repo(cc, name):
    def undo() -> None:
        try:
            cc.delete_repository(repositoryName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "RepositoryDoesNotExistException":
                raise

    return undo


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """UpdateComment answers with the comment's author, token, kept creation date, new content and
    a later modification date, and the update leaves the caller's reaction on the comment.

    Reference: https://docs.aws.amazon.com/codecommit/latest/APIReference/API_UpdateComment.html
    """
    cc = ctx.client("codecommit")
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    repo = ctx.unique_name("sim2real-cc-upd-")

    cc.create_repository(repositoryName=repo, tags={"sim2real": CHECK})
    ctx.on_cleanup(_drop_repo(cc, repo))

    first = cc.put_file(repositoryName=repo, branchName="main", filePath="notes.md",
                        fileContent=b"draft one\n", commitMessage="first draft")["commitId"]
    second = cc.put_file(repositoryName=repo, branchName="main", filePath="notes.md",
                         fileContent=b"draft two\n", parentCommitId=first,
                         commitMessage="second draft")["commitId"]

    token = str(uuid.uuid4())
    posted = cc.post_comment_for_compared_commit(
        repositoryName=repo, beforeCommitId=first, afterCommitId=second,
        content="the wording in line one reads oddly", clientRequestToken=token,
    )["comment"]
    comment_id = posted["commentId"]

    cc.put_comment_reaction(commentId=comment_id, reactionValue=":heart:")

    new_text = "line one is fine after the second draft"
    updated = cc.update_comment(commentId=comment_id, content=new_text)["comment"]

    missing = sorted(_FIELDS - set(updated))
    assert not missing, f"UpdateComment's comment lacks {missing!r}; it carried {sorted(updated)!r}"
    assert updated["commentId"] == comment_id, (
        f"updated comment id {updated['commentId']!r} differs from the posted one {comment_id!r}"
    )
    assert updated["content"] == new_text, f"content after update is {updated['content']!r}"
    assert updated["deleted"] is False, f"an updated comment reads deleted={updated['deleted']!r}"
    assert updated["authorArn"] == caller, (
        f"authorArn {updated['authorArn']!r} is not the caller {caller!r}"
    )
    assert updated["clientRequestToken"] == token, (
        f"clientRequestToken {updated['clientRequestToken']!r}, expected the token the post sent"
    )
    assert updated["creationDate"] == posted["creationDate"], (
        f"creationDate moved from {posted['creationDate']!r} to {updated['creationDate']!r}"
    )
    assert updated["lastModifiedDate"] > posted["lastModifiedDate"], (
        f"lastModifiedDate {updated['lastModifiedDate']!r} is not later than the post's "
        f"{posted['lastModifiedDate']!r}"
    )
    # An independent read sees the same stored comment.
    read = cc.get_comment(commentId=comment_id)["comment"]
    assert read["content"] == new_text, f"GetComment content is {read['content']!r}"
    assert read["lastModifiedDate"] == updated["lastModifiedDate"], (
        f"GetComment lastModifiedDate {read['lastModifiedDate']!r} differs from the update's "
        f"{updated['lastModifiedDate']!r}"
    )
    assert read["creationDate"] == posted["creationDate"], (
        f"GetComment creationDate {read['creationDate']!r} differs from the post's"
    )
    # The update replaces the content only; the caller's reaction stays on the comment.
    rows = cc.get_comment_reactions(commentId=comment_id)["reactionsForComment"]
    held = sorted(r["reaction"]["shortCode"] for r in rows if caller in r["reactionUsers"])
    assert held == [":heart:"], f"after the update the caller's reactions are {held!r}"
    assert read["reactionCounts"] == {"HEART": 1}, (
        f"GetComment reactionCounts is {read['reactionCounts']!r} after the update"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
