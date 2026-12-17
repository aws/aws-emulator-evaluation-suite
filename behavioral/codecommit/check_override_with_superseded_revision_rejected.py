"""override-with-superseded-revision-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "override-with-superseded-revision-rejected"
GROUP = "approval-rules"
SERVICES = ["codecommit"]


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn()`` raises; an accepted call fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but succeeded: {answer!r}")


def _revision_after(ctx, cc, pr_id: str, old: str) -> str:
    """The pull request's revision once it is no longer ``old``; a new source commit moves it."""
    left = ctx.time_left()
    cap = 60.0 if left is None else max(5.0, min(60.0, left - 30.0))
    deadline = time.monotonic() + cap
    while True:
        current = cc.get_pull_request(pullRequestId=pr_id)["pullRequest"]["revisionId"]
        if current != old:
            return current
        if time.monotonic() > deadline:
            raise AssertionError(f"the pull request revision did not move off the first one within {cap}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """Once a new commit on the source branch gives a pull request a new revision, overriding its
    approval rules with the earlier revision is RevisionNotCurrentException and sets no override;
    the same override with the current revision is accepted and reads back as overridden.

    Reference: https://docs.aws.amazon.com/codecommit/latest/APIReference/API_OverridePullRequestApprovalRules.html
    """
    cc = ctx.client("codecommit")
    repo = ctx.unique_name("sim2real-ovrrev-")
    cc.create_repository(repositoryName=repo, tags={"sim2real": "override-revision"})
    ctx.on_cleanup(lambda: cc.delete_repository(repositoryName=repo))

    root = cc.create_commit(
        repositoryName=repo, branchName="main",
        putFiles=[{"filePath": "README.md", "fileContent": b"# service\n"}],
    )["commitId"]
    cc.create_branch(repositoryName=repo, branchName="change", commitId=root)
    first_tip = cc.create_commit(
        repositoryName=repo, branchName="change", parentCommitId=root,
        putFiles=[{"filePath": "README.md", "fileContent": b"# service\n\nfirst draft\n"}],
    )["commitId"]

    pr = cc.create_pull_request(
        title="change into main",
        targets=[{"repositoryName": repo, "sourceReference": "change", "destinationReference": "main"}],
        clientRequestToken=ctx.unique_name("sim2real-ovrrev-"),
    )["pullRequest"]
    pr_id = pr["pullRequestId"]
    assert re.fullmatch(r"[1-9][0-9]*", pr_id), f"the pull request id has an unexpected form: {pr_id!r}"
    first_revision = pr["revisionId"]
    assert re.fullmatch(r"[0-9a-f]{64}", first_revision), (
        f"the first revision id has an unexpected form: {len(first_revision)} chars"
    )
    cc.create_pull_request_approval_rule(
        pullRequestId=pr_id, approvalRuleName="one approval",
        approvalRuleContent='{"Version": "2018-11-08", "Statements": [{"Type": "Approvers", "NumberOfApprovalsNeeded": 1}]}',
    )

    cc.create_commit(
        repositoryName=repo, branchName="change", parentCommitId=first_tip,
        putFiles=[{"filePath": "README.md", "fileContent": b"# service\n\nsecond draft\n"}],
    )
    current = _revision_after(ctx, cc, pr_id, first_revision)
    assert re.fullmatch(r"[0-9a-f]{64}", current), f"the new revision id has an unexpected form: {len(current)} chars"

    refused = _refusal(lambda: cc.override_pull_request_approval_rules(
        pullRequestId=pr_id, revisionId=first_revision, overrideStatus="OVERRIDE"
    ))
    expected = (
        "RevisionNotCurrentException",
        "The revisionId provided in the request does not match the current revisionId for the pull "
        f"request. Current revisionId: {current}. The pull request might have been updated. Make sure "
        "you have the latest changes, and then try your request again.",
    )
    assert refused == expected, f"overriding with the superseded revision gave {refused!r}, expected {expected!r}"

    state = cc.get_pull_request_override_state(pullRequestId=pr_id, revisionId=current)
    assert state.get("overridden") is False, (
        f"the refused override left the current revision overridden: {state.get('overridden')!r}"
    )
    before = cc.evaluate_pull_request_approval_rules(pullRequestId=pr_id, revisionId=current)["evaluation"]
    assert before.get("overridden") is False and before.get("approved") is False, (
        f"after the refused override the evaluation reads {before!r}, expected neither overridden nor approved"
    )

    cc.override_pull_request_approval_rules(pullRequestId=pr_id, revisionId=current, overrideStatus="OVERRIDE")
    state = cc.get_pull_request_override_state(pullRequestId=pr_id, revisionId=current)
    assert state.get("overridden") is True, (
        f"the override with the current revision reads back as overridden={state.get('overridden')!r}"
    )
    overrider = state.get("overrider") or ""
    assert re.fullmatch(rf"arn:aws[a-z-]*:(iam|sts)::{ctx.account}:\S+", overrider), (
        f"the overrider is not a principal of the caller's account: shape {re.sub(r'[0-9]', '9', overrider)!r}"
    )
    after = cc.evaluate_pull_request_approval_rules(pullRequestId=pr_id, revisionId=current)["evaluation"]
    assert after.get("overridden") is True, f"the evaluation after the override reads {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
