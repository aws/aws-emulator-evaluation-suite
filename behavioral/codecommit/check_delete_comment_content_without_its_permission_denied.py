"""delete-comment-content-without-its-permission-denied."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-comment-content-without-its-permission-denied"
GROUP = "comments"
SERVICES = ["codecommit"]

_TEXT = "this line needs a guard"
_OBJECT_ID = re.compile("[0-9a-f]{40}")
_UUID = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_COMMENT_FORM = re.compile(f"{_UUID}:{_UUID}")
# A fresh key or policy becomes effective after an unannounced delay; these codes mean "not yet".
_NOT_YET = ("UnrecognizedClientException", "InvalidSignatureException", "AccessDeniedException")


def _drop(undo, *absent: str):
    """Cleanup for ``undo``; returns quietly only on the resource's own not-found codes."""

    def _now() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return _now


def _refusal_of(call):
    """(code, message) of the error ``call`` raises; a call that succeeds fails the check."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call should have been refused, it answered {reply!r}")


def _once_effective(call, what: str, attempts: int = 10):
    """Retry ``call`` through credential and policy propagation, at most ``attempts`` times."""
    pause = 1.0
    for attempt in range(attempts):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _NOT_YET or attempt == attempts - 1:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError(f"{what} never took effect")


def _inline_policy(ctx, iam, user: str, name: str, action: str, resource: str) -> None:
    document = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": action, "Resource": resource}],
    }
    iam.put_user_policy(UserName=user, PolicyName=name, PolicyDocument=json.dumps(document))
    ctx.on_cleanup(
        _drop(lambda: iam.delete_user_policy(UserName=user, PolicyName=name), "NoSuchEntity")
    )


@tags(
    "axis:rejection",
    "cap:c7",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A principal allowed to read a comment but not codecommit:DeleteCommentContent is refused with
    AccessDeniedException and the content stays; once an identity policy allows the action, the same
    call deletes the content and GetComment then answers CommentDeletedException.

    Reference: https://docs.aws.amazon.com/codecommit/latest/userguide/how-to-commit-comment.html
    """
    cc = ctx.client("codecommit")
    iam = ctx.client("iam")

    repo = ctx.unique_name("sim2real-cc-delperm-")
    repo_arn = cc.create_repository(repositoryName=repo, tags={"sim2real": CHECK})[
        "repositoryMetadata"
    ]["Arn"]
    ctx.on_cleanup(
        _drop(lambda: cc.delete_repository(repositoryName=repo), "RepositoryDoesNotExistException")
    )
    assert repo_arn == f"arn:aws:codecommit:{ctx.region}:{ctx.account}:{repo}", (
        f"the repository ARN {repo_arn!r} does not name this region, account and repository"
    )
    before = cc.put_file(
        repositoryName=repo, branchName="main", filePath="lib.py",
        fileContent=b"x = 1\n", commitMessage="one",
    )["commitId"]
    after = cc.put_file(
        repositoryName=repo, branchName="main", filePath="lib.py",
        fileContent=b"x = 2\n", parentCommitId=before, commitMessage="two",
    )["commitId"]
    for label, cid in (("before", before), ("after", after)):
        assert isinstance(cid, str) and _OBJECT_ID.fullmatch(cid), (
            f"the {label} commit id {cid!r} is not a 40-character lowercase hex object id"
        )
    assert before != after, "two commits with different content share one commit id"
    comment_id = cc.post_comment_for_compared_commit(
        repositoryName=repo, beforeCommitId=before, afterCommitId=after,
        content=_TEXT, clientRequestToken=str(uuid.uuid4()),
    )["comment"]["commentId"]
    assert isinstance(comment_id, str) and _COMMENT_FORM.fullmatch(comment_id), (
        f"the posted comment id {comment_id!r} is not two colon-joined UUIDs"
    )

    user = ctx.unique_name("sim2real-cc-delperm-u-")
    user_arn = iam.create_user(UserName=user, Tags=[{"Key": "sim2real", "Value": CHECK}])["User"]["Arn"]
    ctx.on_cleanup(_drop(lambda: iam.delete_user(UserName=user), "NoSuchEntity"))
    assert user_arn == f"arn:aws:iam::{ctx.account}:user/{user}", f"user ARN {user_arn!r}"
    _inline_policy(ctx, iam, user, "read-comments", "codecommit:GetComment", repo_arn)
    key = iam.create_access_key(UserName=user)["AccessKey"]
    ctx.on_cleanup(
        _drop(
            lambda kid=key["AccessKeyId"]: iam.delete_access_key(UserName=user, AccessKeyId=kid),
            "NoSuchEntity",
        )
    )
    reviewer = ctx.client(
        "codecommit",
        creds={"aws_access_key_id": key["AccessKeyId"], "aws_secret_access_key": key["SecretAccessKey"]},
    )

    seen = _once_effective(lambda: reviewer.get_comment(commentId=comment_id), "the read grant")
    assert seen["comment"].get("content") == _TEXT, (
        f"the reviewer reads content {seen['comment'].get('content')!r}"
    )

    code, message = _refusal_of(lambda: reviewer.delete_comment_content(commentId=comment_id))
    assert (code, message) == (
        "AccessDeniedException",
        f"User: {user_arn} is not authorized to perform: codecommit:DeleteCommentContent on "
        f"resource: {repo_arn} because no identity-based policy allows the "
        "codecommit:DeleteCommentContent action",
    ), f"DeleteCommentContent without the permission answered {(code, message)!r}"
    kept = cc.get_comment(commentId=comment_id)["comment"]
    assert kept.get("deleted") is False and kept.get("content") == _TEXT, (
        f"the refused delete changed the comment to deleted={kept.get('deleted')!r} "
        f"content={kept.get('content')!r}"
    )

    _inline_policy(ctx, iam, user, "delete-comments", "codecommit:DeleteCommentContent", repo_arn)
    removed = _once_effective(
        lambda: reviewer.delete_comment_content(commentId=comment_id), "the delete grant"
    )["comment"]
    assert removed.get("deleted") is True and removed.get("commentId") == comment_id, (
        f"the granted delete answered deleted={removed.get('deleted')!r}"
    )
    code, message = _refusal_of(lambda: cc.get_comment(commentId=comment_id))
    assert (code, message) == (
        "CommentDeletedException",
        "The specified comment has already been marked as deleted.  Verify that you specified a "
        "valid comment ID, and then try again.",
    ), f"reading the comment after its content was deleted answered {(code, message)!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
