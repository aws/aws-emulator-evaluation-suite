"""unsupported-reaction-rejected-and-glyph-forms-replace."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "unsupported-reaction-rejected-and-glyph-forms-replace"
GROUP = "comments"
SERVICES = ["codecommit"]


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a call that succeeds raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _drop_repo(cc, name):
    def undo() -> None:
        try:
            cc.delete_repository(repositoryName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "RepositoryDoesNotExistException":
                raise

    return undo


def _mine(cc, comment_id, caller):
    """Short codes of the reactions the caller holds on the comment."""
    rows = cc.get_comment_reactions(commentId=comment_id)["reactionsForComment"]
    return sorted(r["reaction"]["shortCode"] for r in rows if caller in r["reactionUsers"])


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A reaction outside the supported set is refused and leaves the caller's reaction as it
    was; a supported one given as its glyph replaces it, since each user holds one per comment.

    Reference: https://docs.aws.amazon.com/codecommit/latest/userguide/how-to-commit-comment.html
    """
    cc = ctx.client("codecommit")
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    repo = ctx.unique_name("sim2real-cc-react-")

    cc.create_repository(repositoryName=repo, tags={"sim2real": CHECK})
    ctx.on_cleanup(_drop_repo(cc, repo))

    base = cc.put_file(repositoryName=repo, branchName="main", filePath="app.cfg",
                       fileContent=b"retries=1\n", commitMessage="add config")["commitId"]
    tip = cc.put_file(repositoryName=repo, branchName="main", filePath="app.cfg",
                      fileContent=b"retries=3\n", parentCommitId=base,
                      commitMessage="raise retries")["commitId"]
    comment_id = cc.post_comment_for_compared_commit(
        repositoryName=repo, beforeCommitId=base, afterCommitId=tip,
        content="three retries may hide a real outage",
    )["comment"]["commentId"]

    # The glyph form of a supported emoji resolves to its short code.
    cc.put_comment_reaction(commentId=comment_id, reactionValue="\U0001F604")
    held = _mine(cc, comment_id, caller)
    assert held == [":smile:"], f"after reacting with the smile glyph the caller holds {held!r}"

    unsupported = ":rocket:"
    code, message = _refusal(
        lambda: cc.put_comment_reaction(commentId=comment_id, reactionValue=unsupported)
    )
    assert (code, message) == (
        "InvalidReactionValueException", f"Unrecognized Reaction Value: {unsupported}"
    ), f"an unsupported short code was refused with {(code, message)!r}"
    held = _mine(cc, comment_id, caller)
    assert held == [":smile:"], f"the refused reaction changed the caller's reactions to {held!r}"

    # Its supported neighbour is accepted and replaces the earlier reaction.
    cc.put_comment_reaction(commentId=comment_id, reactionValue="\U0001F6A2")
    held = _mine(cc, comment_id, caller)
    assert held == [":ship:"], f"after reacting with the ship glyph the caller holds {held!r}"

    counts = cc.get_comment(commentId=comment_id)["comment"]["reactionCounts"]
    assert counts == {"SHIP": 1}, f"GetComment reactionCounts is {counts!r}, expected one SHIP"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
