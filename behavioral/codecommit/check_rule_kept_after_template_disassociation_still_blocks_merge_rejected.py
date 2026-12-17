"""rule-kept-after-template-disassociation-still-blocks-merge-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rule-kept-after-template-disassociation-still-blocks-merge-rejected"
GROUP = "approval-rules"
SERVICES = ["codecommit"]

_RULE = {
    "Version": "2018-11-08",
    "DestinationReferences": ["refs/heads/main"],
    "Statements": [{"Type": "Approvers", "NumberOfApprovalsNeeded": 1}],
}


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a call that succeeds raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _guarded(undo, *gone: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_undo


def _associated(cc, repo):
    names, token = [], None
    while True:
        page = (cc.list_associated_approval_rule_templates_for_repository(
            repositoryName=repo, nextToken=token) if token else
            cc.list_associated_approval_rule_templates_for_repository(repositoryName=repo))
        names.extend(page["approvalRuleTemplateNames"])
        token = page.get("nextToken")
        if not token:
            return names


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A rule a template put on a pull request stays and is still enforced after the template is
    disassociated: the merge is refused until the rules are overridden, then it goes through.

    Reference: https://docs.aws.amazon.com/codecommit/latest/APIReference/API_DisassociateApprovalRuleTemplateFromRepository.html
    """
    cc = ctx.client("codecommit")
    template = ctx.unique_name("sim2real-cc-tpl-")
    repo = ctx.unique_name("sim2real-cc-keep-")
    branch = "fix-timeout"

    cc.create_approval_rule_template(
        approvalRuleTemplateName=template, approvalRuleTemplateContent=json.dumps(_RULE),
        approvalRuleTemplateDescription="sim2real one approver for main",
    )
    ctx.on_cleanup(_guarded(
        lambda: cc.delete_approval_rule_template(approvalRuleTemplateName=template),
        "ApprovalRuleTemplateDoesNotExistException"))
    cc.create_repository(repositoryName=repo, tags={"sim2real": CHECK})
    ctx.on_cleanup(_guarded(lambda: cc.delete_repository(repositoryName=repo),
                            "RepositoryDoesNotExistException"))

    base = cc.put_file(repositoryName=repo, branchName="main", filePath="svc.conf",
                       fileContent=b"timeout=5\n", commitMessage="service config")["commitId"]
    cc.associate_approval_rule_template_with_repository(
        approvalRuleTemplateName=template, repositoryName=repo)
    ctx.on_cleanup(_guarded(
        lambda: cc.disassociate_approval_rule_template_from_repository(
            approvalRuleTemplateName=template, repositoryName=repo),
        "RepositoryDoesNotExistException", "ApprovalRuleTemplateDoesNotExistException"))

    cc.create_branch(repositoryName=repo, branchName=branch, commitId=base)
    fix = cc.put_file(repositoryName=repo, branchName=branch, filePath="svc.conf",
                      fileContent=b"timeout=30\n", parentCommitId=base,
                      commitMessage="longer timeout")["commitId"]
    pr = cc.create_pull_request(
        title="longer service timeout",
        targets=[{"repositoryName": repo, "sourceReference": branch,
                  "destinationReference": "main"}],
    )["pullRequest"]
    pr_id = pr["pullRequestId"]
    rules = pr["approvalRules"]
    assert len(rules) == 1 and rules[0]["originApprovalRuleTemplate"][
        "approvalRuleTemplateName"] == template, (
        f"the new pull request carries {rules!r}, expected one rule from the template"
    )
    rule_id = rules[0]["approvalRuleId"]

    cc.disassociate_approval_rule_template_from_repository(
        approvalRuleTemplateName=template, repositoryName=repo)
    deadline = time.monotonic() + 60
    while template in _associated(cc, repo):
        assert time.monotonic() < deadline, "the template is still associated 60 s after removal"
        time.sleep(2)

    kept = cc.get_pull_request(pullRequestId=pr_id)["pullRequest"]
    assert [r["approvalRuleId"] for r in kept["approvalRules"]] == [rule_id], (
        f"after disassociation the pull request carries {kept['approvalRules']!r}"
    )
    verdict = cc.evaluate_pull_request_approval_rules(
        pullRequestId=pr_id, revisionId=kept["revisionId"])["evaluation"]
    assert verdict["approved"] is False, f"the kept rule evaluates as {verdict!r}"

    code, message = _refusal(lambda: cc.merge_pull_request_by_fast_forward(
        pullRequestId=pr_id, repositoryName=repo))
    assert (code, message) == (
        "PullRequestApprovalRulesNotSatisfiedException",
        "You cannot merge the pull request because the requirements for one or more approval "
        "rules have not been met. For details about the approval rules that still have "
        "requirements, use EvaluatePullRequestApprovalRules.",
    ), f"merging against the kept rule was refused with {(code, message)!r}"

    head = cc.get_branch(repositoryName=repo, branchName="main")["branch"]["commitId"]
    assert head == base, "the refused merge moved main"
    still = cc.get_pull_request(pullRequestId=pr_id)["pullRequest"]["pullRequestStatus"]
    assert still == "OPEN", f"the refused merge left the pull request {still!r}"

    cc.override_pull_request_approval_rules(
        pullRequestId=pr_id, revisionId=kept["revisionId"], overrideStatus="OVERRIDE")
    cc.merge_pull_request_by_fast_forward(pullRequestId=pr_id, repositoryName=repo)
    head = cc.get_branch(repositoryName=repo, branchName="main")["branch"]["commitId"]
    assert head == fix, "after the override the fast-forward merge did not move main to the fix"
    final = cc.get_pull_request(pullRequestId=pr_id)["pullRequest"]["pullRequestStatus"]
    assert final == "CLOSED", f"the merged pull request reads {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
