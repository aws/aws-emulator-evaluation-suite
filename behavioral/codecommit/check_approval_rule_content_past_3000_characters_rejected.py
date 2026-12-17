"""approval-rule-content-past-3000-characters-rejected."""
from __future__ import annotations

import json
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "approval-rule-content-past-3000-characters-rejected"
GROUP = "approval-rules"
SERVICES = ["codecommit"]

_CONTENT_CEILING = 3000


def _refusal_of(call):
    """(code, message) of the ClientError ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected a refusal, but the call answered {answer!r}")


def _repo_teardown(cc, name):
    def undo() -> None:
        try:
            cc.delete_repository(repositoryName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "RepositoryDoesNotExistException":
                raise

    return undo


def _compact(members: list[str]) -> str:
    return json.dumps({
        "Version": "2018-11-08",
        "Statements": [{
            "Type": "Approvers",
            "NumberOfApprovalsNeeded": 2,
            "ApprovalPoolMembers": members,
        }],
    }, separators=(",", ":"))


def _rule_text(account: str, length: int) -> str:
    """A compact rule of 30 reviewer roles whose names grow to make ``length`` characters."""
    sizes = [40] * 30

    def members() -> list[str]:
        return [
            f"arn:aws:sts::{account}:assumed-role/{f'reviewer{i:02d}'.ljust(n, 'q')}/*"
            for i, n in enumerate(sizes)
        ]

    short = length - len(_compact(members()))
    assert 0 <= short <= 30 * 24, f"30 reviewer roles cannot make {length} characters"
    for i in range(short):
        sizes[i % 30] += 1
    return _compact(members())


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreatePullRequestApprovalRule refuses compact rule content of 3001 characters and attaches no
    rule, then attaches a 3000-character rule that GetPullRequest lists with that content."""
    cc = ctx.client("codecommit")
    repo = ctx.unique_name("sim2real-ccrule-")
    cc.create_repository(repositoryName=repo, tags={"sim2real": CHECK})
    ctx.on_cleanup(_repo_teardown(cc, repo))

    seed = cc.put_file(
        repositoryName=repo, branchName="trunk", filePath="VERSION",
        fileContent=b"1.0\n", commitMessage="first release",
    )["commitId"]
    assert re.fullmatch(r"[0-9a-f]{40}", seed), (
        f"the first commit id is not 40 hex characters: {len(seed)} characters"
    )
    cc.create_branch(repositoryName=repo, branchName="bump", commitId=seed)
    cc.put_file(
        repositoryName=repo, branchName="bump", filePath="VERSION",
        fileContent=b"1.1\n", parentCommitId=seed, commitMessage="bump version",
    )
    pr_id = cc.create_pull_request(
        title="release 1.1",
        targets=[{"repositoryName": repo, "sourceReference": "bump", "destinationReference": "trunk"}],
    )["pullRequest"]["pullRequestId"]
    assert re.fullmatch(r"\d+", pr_id), (
        f"the pull request id is not digits: {len(pr_id)} characters"
    )

    at_ceiling = _rule_text(ctx.account, _CONTENT_CEILING)
    past_ceiling = _rule_text(ctx.account, _CONTENT_CEILING + 1)
    assert (len(at_ceiling), len(past_ceiling)) == (_CONTENT_CEILING, _CONTENT_CEILING + 1), (
        f"built rule texts of {len(at_ceiling)} and {len(past_ceiling)} characters"
    )

    got = _refusal_of(lambda: cc.create_pull_request_approval_rule(
        pullRequestId=pr_id, approvalRuleName="two-reviewers-long", approvalRuleContent=past_ceiling,
    ))
    assert got == (
        "InvalidApprovalRuleContentException",
        "The content for the approval rule exceeds the maximum allowed. Maximum allowed characters: 3000.",
    ), f"3001 characters of rule content answered {got!r}"

    before = cc.get_pull_request(pullRequestId=pr_id)["pullRequest"].get("approvalRules", [])
    assert before == [], f"the refused rule left {len(before)} rule(s) on the pull request"

    made = cc.create_pull_request_approval_rule(
        pullRequestId=pr_id, approvalRuleName="two-reviewers", approvalRuleContent=at_ceiling,
    )["approvalRule"]
    assert re.fullmatch(
        r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", made["approvalRuleId"]
    ), f"the approval rule id is not a UUID: {len(made['approvalRuleId'])} characters"

    listed = cc.get_pull_request(pullRequestId=pr_id)["pullRequest"].get("approvalRules", [])
    assert [r["approvalRuleName"] for r in listed] == ["two-reviewers"], (
        f"the pull request lists rules {[r['approvalRuleName'] for r in listed]!r}"
    )
    stored = listed[0]["approvalRuleContent"]
    assert stored == at_ceiling, (
        f"the listed rule holds {len(stored)} characters of content, expected {_CONTENT_CEILING}"
    )
    assert listed[0]["approvalRuleId"] == made["approvalRuleId"], "the listed rule has another id"

    revision = cc.get_pull_request(pullRequestId=pr_id)["pullRequest"]["revisionId"]
    assert re.fullmatch(r"[0-9a-f]{64}", revision), (
        f"the pull request revision id is not 64 hex characters: {len(revision)} characters"
    )
    verdict = cc.evaluate_pull_request_approval_rules(
        pullRequestId=pr_id, revisionId=revision,
    )["evaluation"]
    assert (verdict["approved"], verdict["approvalRulesNotSatisfied"]) == (False, ["two-reviewers"]), (
        f"with no approvals the evaluation reads {verdict!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
