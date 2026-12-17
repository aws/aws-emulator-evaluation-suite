"""template-derived-approval-rule-content-update-rejected."""
from __future__ import annotations

import json
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "template-derived-approval-rule-content-update-rejected"
GROUP = "approval-rules"
SERVICES = ["codecommit"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn()`` raises; an accepted call fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but succeeded: {answer!r}")


def _rule_content(approvals: int, branch: str | None = None) -> str:
    doc: dict = {"Version": "2018-11-08"}
    if branch:
        doc["DestinationReferences"] = [f"refs/heads/{branch}"]
    doc["Statements"] = [{"Type": "Approvers", "NumberOfApprovalsNeeded": approvals}]
    return json.dumps(doc)


def _rules_by_name(cc, pr_id: str) -> dict:
    pr = cc.get_pull_request(pullRequestId=pr_id)["pullRequest"]
    return {r["approvalRuleName"]: r for r in pr.get("approvalRules", [])}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """A pull request approval rule that an associated template created cannot have its content
    updated (CannotModifyApprovalRuleFromTemplateException) and stays as the template wrote it,
    while a rule created on the same pull request updates and reads back with its new hash.

    Reference: https://docs.aws.amazon.com/codecommit/latest/APIReference/API_UpdatePullRequestApprovalRuleContent.html
    """
    cc = ctx.client("codecommit")
    repo = ctx.unique_name("sim2real-tplrule-")
    cc.create_repository(repositoryName=repo, tags={"sim2real": "tpl-rule-update"})
    ctx.on_cleanup(lambda: cc.delete_repository(repositoryName=repo))

    base = cc.create_commit(
        repositoryName=repo, branchName="main",
        putFiles=[{"filePath": "notes.txt", "fileContent": b"base line\n"}],
    )["commitId"]
    cc.create_branch(repositoryName=repo, branchName="topic", commitId=base)
    cc.create_commit(
        repositoryName=repo, branchName="topic", parentCommitId=base,
        putFiles=[{"filePath": "notes.txt", "fileContent": b"base line\ntopic line\n"}],
    )

    template = ctx.unique_name("sim2real-tplrule-")
    template_content = _rule_content(1, "main")
    cc.create_approval_rule_template(
        approvalRuleTemplateName=template,
        approvalRuleTemplateContent=template_content,
        approvalRuleTemplateDescription="one approval for changes into main",
    )
    ctx.on_cleanup(lambda: cc.delete_approval_rule_template(approvalRuleTemplateName=template))
    cc.associate_approval_rule_template_with_repository(
        approvalRuleTemplateName=template, repositoryName=repo
    )
    ctx.on_cleanup(_teardown(
        lambda: cc.disassociate_approval_rule_template_from_repository(
            approvalRuleTemplateName=template, repositoryName=repo),
        "ApprovalRuleTemplateDoesNotExistException", "RepositoryDoesNotExistException",
    ))

    pr = cc.create_pull_request(
        title="topic into main",
        targets=[{"repositoryName": repo, "sourceReference": "topic", "destinationReference": "main"}],
        clientRequestToken=ctx.unique_name("sim2real-tplrule-"),
    )["pullRequest"]
    pr_id = pr["pullRequestId"]
    assert re.fullmatch(r"[1-9][0-9]*", pr_id), f"the pull request id has an unexpected form: {pr_id!r}"

    rules = _rules_by_name(cc, pr_id)
    derived = [r for r in rules.values()
               if (r.get("originApprovalRuleTemplate") or {}).get("approvalRuleTemplateName") == template]
    assert len(derived) == 1, (
        f"expected one rule from the associated template, the pull request carries {sorted(rules)!r}"
    )
    derived_name = derived[0]["approvalRuleName"]
    derived_sha = derived[0]["ruleContentSha256"]
    assert re.fullmatch(r"[0-9a-f]{64}", derived_sha), f"the derived rule's hash has an unexpected form: {derived_sha!r}"
    derived_content = derived[0]["approvalRuleContent"]

    own_name = "added reviewer rule"
    own = cc.create_pull_request_approval_rule(
        pullRequestId=pr_id, approvalRuleName=own_name, approvalRuleContent=_rule_content(1)
    )["approvalRule"]
    assert re.fullmatch(r"[0-9a-f]{64}", own["ruleContentSha256"]), (
        f"the added rule's hash has an unexpected form: {own['ruleContentSha256']!r}"
    )
    assert own.get("originApprovalRuleTemplate") in (None, {}), (
        f"a rule created on the pull request names an origin template: {own.get('originApprovalRuleTemplate')!r}"
    )

    new_content = _rule_content(2)
    refused = _refusal(lambda: cc.update_pull_request_approval_rule_content(
        pullRequestId=pr_id, approvalRuleName=derived_name,
        existingRuleContentSha256=derived_sha, newRuleContent=new_content,
    ))
    expected = (
        "CannotModifyApprovalRuleFromTemplateException",
        "The approval rule cannot be modified for the pull request because it was created by an "
        "approval rule template and automatically applied to the pull request.",
    )
    assert refused == expected, f"updating the template-derived rule gave {refused!r}, expected {expected!r}"

    after = _rules_by_name(cc, pr_id)
    kept = after.get(derived_name) or {}
    assert kept.get("ruleContentSha256") == derived_sha, (
        f"the refused update changed the template-derived rule's hash to {kept.get('ruleContentSha256')!r}"
    )
    assert kept.get("approvalRuleContent") == derived_content, (
        f"the refused update changed the template-derived rule's content to {kept.get('approvalRuleContent')!r}"
    )

    updated = cc.update_pull_request_approval_rule_content(
        pullRequestId=pr_id, approvalRuleName=own_name,
        existingRuleContentSha256=own["ruleContentSha256"], newRuleContent=new_content,
    )["approvalRule"]
    assert re.fullmatch(r"[0-9a-f]{64}", updated.get("ruleContentSha256") or ""), (
        f"the updated rule's hash has an unexpected form: {updated.get('ruleContentSha256')!r}"
    )
    assert updated.get("ruleContentSha256") != own["ruleContentSha256"], (
        "updating the rule created on the pull request left its content hash unchanged"
    )
    read = _rules_by_name(cc, pr_id).get(own_name) or {}
    assert json.loads(read.get("approvalRuleContent") or "{}") == json.loads(new_content), (
        f"the rule created on the pull request reads back as {read.get('approvalRuleContent')!r}"
    )
    assert read.get("ruleContentSha256") == updated.get("ruleContentSha256"), (
        "GetPullRequest reports another hash than the update returned for the rule created on the pull request"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
