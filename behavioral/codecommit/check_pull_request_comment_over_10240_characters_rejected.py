"""pull-request-comment-over-10240-characters-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pull-request-comment-over-10240-characters-rejected"
GROUP = "error-semantics"
SERVICES = ["codecommit"]

_LIMIT = 10240


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the comment was expected to be refused but was accepted: {answer!r}")


def _gone_ok(undo, *absent_codes):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return run_undo


def _thread_contents(cc, repo, pr_id, before, after):
    pages = cc.get_paginator("get_comments_for_pull_request").paginate(
        repositoryName=repo, pullRequestId=pr_id, beforeCommitId=before, afterCommitId=after
    )
    return [c["content"] for p in pages for d in p["commentsForPullRequestData"] for c in d["comments"]]


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A pull request comment of 10,240 characters, counted as characters and not bytes, is stored,
    while one character more is refused with CommentContentSizeLimitExceededException.

    Reference: https://docs.aws.amazon.com/codecommit/latest/userguide/limits.html
    """
    cc = ctx.client("codecommit")
    repo = ctx.unique_name("sim2real-behav-prsize-")
    cc.create_repository(repositoryName=repo, repositoryDescription="sim2real comment size limit")
    ctx.on_cleanup(_gone_ok(lambda: cc.delete_repository(repositoryName=repo),
                            "RepositoryDoesNotExistException"))

    base = cc.put_file(repositoryName=repo, branchName="main", filePath="app/config.ini",
                       fileContent=b"[core]\nmode=a\n", commitMessage="base")["commitId"]
    cc.create_branch(repositoryName=repo, branchName="topic", commitId=base)
    tip = cc.put_file(repositoryName=repo, branchName="topic", filePath="app/config.ini",
                      fileContent=b"[core]\nmode=b\n", parentCommitId=base,
                      commitMessage="switch mode")["commitId"]
    pr = cc.create_pull_request(
        title="switch mode",
        targets=[{"repositoryName": repo, "sourceReference": "topic", "destinationReference": "main"}],
    )["pullRequest"]
    pr_id = pr["pullRequestId"]
    target = pr["pullRequestTargets"][0]
    assert target["sourceCommit"] == tip, f"pull request source commit {target['sourceCommit']!r}"

    def post(text):
        return cc.post_comment_for_pull_request(
            pullRequestId=pr_id, repositoryName=repo,
            beforeCommitId=target["destinationCommit"], afterCommitId=tip, content=text,
        )

    # Two-byte characters: a limit counted in bytes would refuse this comment.
    at_limit = "é" * _LIMIT
    stored = post(at_limit)["comment"]
    assert stored["content"] == at_limit, (
        f"the stored comment has {len(stored['content'])} characters, expected {_LIMIT}"
    )

    over = "w" * (_LIMIT + 1)
    got = _refusal(lambda: post(over))
    assert got == ("CommentContentSizeLimitExceededException", f"The size limit for comments is {_LIMIT}"), (
        f"a {_LIMIT + 1}-character comment answered {got!r}"
    )

    dest = target["destinationCommit"]
    contents = _thread_contents(cc, repo, pr_id, dest, tip)
    assert contents == [at_limit], (
        f"the pull request holds {len(contents)} comment(s) of lengths "
        f"{[len(c) for c in contents]!r}; expected only the {_LIMIT}-character one"
    )

    trimmed = over[:_LIMIT]
    post(trimmed)
    lengths = sorted(len(c) for c in _thread_contents(cc, repo, pr_id, dest, tip))
    assert lengths == [_LIMIT, _LIMIT], (
        f"after posting the refused text trimmed to {_LIMIT} characters the thread holds lengths {lengths!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
