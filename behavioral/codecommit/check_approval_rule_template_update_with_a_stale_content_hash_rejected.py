"""approval-rule-template-update-with-a-stale-content-hash-rejected."""
from __future__ import annotations

import hashlib
import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'approval-rule-template-update-with-a-stale-content-hash-rejected'
GROUP = 'approval-rules'
SERVICES = ['codecommit']


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message", "")
    raise AssertionError(f"the request was accepted instead of refused: {answer!r}")


def _teardown(undo, *gone_codes):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise
    return run_undo


def _rule(approvals: int) -> dict:
    return {
        "Version": "2018-11-08",
        "DestinationReferences": ["refs/heads/main"],
        "Statements": [{"Type": "Approvers", "NumberOfApprovalsNeeded": approvals}],
    }


def _spaced(doc: dict) -> str:
    return json.dumps(doc, indent=2)


def _compact(doc: dict) -> str:
    return json.dumps(doc, separators=(",", ":"))


def _digest(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Template content is stored compacted with ruleContentSha256 its SHA-256; an edit naming the
    replaced content's hash is refused with InvalidRuleContentSha256Exception and changes nothing.

    Reference: https://docs.aws.amazon.com/codecommit/latest/APIReference/API_UpdateApprovalRuleTemplateContent.html
    """
    cc = ctx.client("codecommit")
    name = ctx.unique_name("sim2real-tmplsha-")

    first = cc.create_approval_rule_template(
        approvalRuleTemplateName=name, approvalRuleTemplateContent=_spaced(_rule(1)),
        approvalRuleTemplateDescription="sim2real stale hash")["approvalRuleTemplate"]
    ctx.on_cleanup(_teardown(
        lambda: cc.delete_approval_rule_template(approvalRuleTemplateName=name),
        "ApprovalRuleTemplateDoesNotExistException"))
    first_sha = first["ruleContentSha256"]
    stored = (first["approvalRuleTemplateContent"], first_sha)
    want_first = (_compact(_rule(1)), _digest(_compact(_rule(1))))
    assert stored == want_first, f"the created template holds {stored!r}, want {want_first!r}"

    second_text = _compact(_rule(2))
    second = cc.update_approval_rule_template_content(
        approvalRuleTemplateName=name, newRuleContent=_spaced(_rule(2)),
        existingRuleContentSha256=first_sha)["approvalRuleTemplate"]
    second_sha = second["ruleContentSha256"]
    assert second_sha == _digest(second_text), (
        f"the edited template's hash is {second_sha!r}, not the SHA-256 of {second_text!r}"
    )

    got = _refusal(lambda: cc.update_approval_rule_template_content(
        approvalRuleTemplateName=name, newRuleContent=_spaced(_rule(3)),
        existingRuleContentSha256=first_sha))
    want = ("InvalidRuleContentSha256Exception",
            "The SHA-256 hash for the current rule content does not match the hash you provided: "
            f"{first_sha}. Use GetApprovalRuleTemplate to get the SHA-256 of the current "
            "approval rule.")
    assert got == want, f"an edit with the replaced content's hash answered {got!r}, want {want!r}"

    held = cc.get_approval_rule_template(approvalRuleTemplateName=name)["approvalRuleTemplate"]
    assert (held["approvalRuleTemplateContent"], held["ruleContentSha256"]) == (
        second_text, second_sha), (
        f"after the refused edit the template holds "
        f"{held['approvalRuleTemplateContent']!r} / {held['ruleContentSha256']!r}"
    )

    third_text = _compact(_rule(3))
    third = cc.update_approval_rule_template_content(
        approvalRuleTemplateName=name, newRuleContent=_spaced(_rule(3)),
        existingRuleContentSha256=second_sha)["approvalRuleTemplate"]
    assert third["approvalRuleTemplateContent"] == third_text, (
        f"the same edit with the current hash stored {third['approvalRuleTemplateContent']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
