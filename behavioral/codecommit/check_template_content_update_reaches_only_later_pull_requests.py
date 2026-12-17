"""template-content-update-reaches-only-later-pull-requests."""
from __future__ import annotations

import json
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "template-content-update-reaches-only-later-pull-requests"
GROUP = "approval-rules"
SERVICES = ["codecommit"]

_SHA256 = r"[0-9a-f]{64}"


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


def _approvers(needed: int) -> str:
    return json.dumps({
        "Version": "2018-11-08",
        "Statements": [{"Type": "Approvers", "NumberOfApprovalsNeeded": needed}],
    })


def _derived_rule(cc, pr_id: str, template: str) -> dict:
    """The single rule ``template`` placed on the pull request."""
    rules = cc.get_pull_request(pullRequestId=pr_id)["pullRequest"].get("approvalRules", [])
    mine = [r for r in rules
            if (r.get("originApprovalRuleTemplate") or {}).get("approvalRuleTemplateName") == template]
    assert len(mine) == 1, f"pull request carries {len(mine)} rule(s) from the template, expected one"
    sha = mine[0].get("ruleContentSha256") or ""
    assert re.fullmatch(_SHA256, sha), f"the placed rule's hash has an unexpected form: {sha!r}"
    return mine[0]


def _needed(rule: dict) -> list:
    return [s.get("NumberOfApprovalsNeeded") for s in json.loads(rule["approvalRuleContent"])["Statements"]]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:data", "dp:api")
def run(ctx) -> None:
    """Changing an associated template's content leaves the rule it already placed on an open pull
    request as it was, and a pull request opened afterwards gets a rule with the new content.
    """
    cc = ctx.client("codecommit")
    repo = ctx.unique_name("sim2real-tplupd-")
    cc.create_repository(repositoryName=repo, tags={"sim2real": "tpl-content-update"})
    ctx.on_cleanup(lambda: cc.delete_repository(repositoryName=repo))

    root = cc.create_commit(
        repositoryName=repo, branchName="main",
        putFiles=[{"filePath": "data.csv", "fileContent": b"id,value\n"}],
    )["commitId"]
    for branch, row in (("early", b"1,a\n"), ("late", b"2,b\n")):
        cc.create_branch(repositoryName=repo, branchName=branch, commitId=root)
        cc.create_commit(
            repositoryName=repo, branchName=branch, parentCommitId=root,
            putFiles=[{"filePath": "data.csv", "fileContent": b"id,value\n" + row}],
        )

    template = ctx.unique_name("sim2real-tplupd-")
    created = cc.create_approval_rule_template(
        approvalRuleTemplateName=template, approvalRuleTemplateContent=_approvers(1)
    )["approvalRuleTemplate"]
    ctx.on_cleanup(lambda: cc.delete_approval_rule_template(approvalRuleTemplateName=template))
    assert re.fullmatch(_SHA256, created["ruleContentSha256"]), (
        f"the created template's hash has an unexpected form: {created['ruleContentSha256']!r}"
    )
    cc.associate_approval_rule_template_with_repository(
        approvalRuleTemplateName=template, repositoryName=repo
    )
    ctx.on_cleanup(_teardown(
        lambda: cc.disassociate_approval_rule_template_from_repository(
            approvalRuleTemplateName=template, repositoryName=repo),
        "ApprovalRuleTemplateDoesNotExistException", "RepositoryDoesNotExistException",
    ))

    def open_from(branch: str) -> str:
        pr_id = cc.create_pull_request(
            title=f"{branch} rows",
            targets=[{"repositoryName": repo, "sourceReference": branch, "destinationReference": "main"}],
            clientRequestToken=ctx.unique_name("sim2real-tplupd-"),
        )["pullRequest"]["pullRequestId"]
        assert re.fullmatch(r"[1-9][0-9]*", pr_id), f"the pull request id has an unexpected form: {pr_id!r}"
        return pr_id

    early_pr = open_from("early")
    early_rule = _derived_rule(cc, early_pr, template)
    assert _needed(early_rule) == [1], f"the first pull request's rule needs {_needed(early_rule)!r} approvals"

    updated = cc.update_approval_rule_template_content(
        approvalRuleTemplateName=template, newRuleContent=_approvers(3),
        existingRuleContentSha256=created["ruleContentSha256"],
    )["approvalRuleTemplate"]
    assert re.fullmatch(_SHA256, updated["ruleContentSha256"]), (
        f"the updated template's hash has an unexpected form: {updated['ruleContentSha256']!r}"
    )
    assert updated["ruleContentSha256"] != created["ruleContentSha256"], "the template update kept its content hash"
    stored = cc.get_approval_rule_template(approvalRuleTemplateName=template)["approvalRuleTemplate"]
    assert json.loads(stored["approvalRuleTemplateContent"]) == json.loads(_approvers(3)), (
        f"the template reads back as {stored['approvalRuleTemplateContent']!r} after the update"
    )

    kept = _derived_rule(cc, early_pr, template)
    assert _needed(kept) == [1] and kept["ruleContentSha256"] == early_rule["ruleContentSha256"], (
        f"the open pull request's rule changed with the template: it needs {_needed(kept)!r} approvals"
    )

    late_pr = open_from("late")
    late_rule = _derived_rule(cc, late_pr, template)
    assert _needed(late_rule) == [3], (
        f"the pull request opened after the update needs {_needed(late_rule)!r} approvals, expected [3]"
    )
    assert late_rule["ruleContentSha256"] != early_rule["ruleContentSha256"], (
        "the rules placed before and after the template update carry the same content hash"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
