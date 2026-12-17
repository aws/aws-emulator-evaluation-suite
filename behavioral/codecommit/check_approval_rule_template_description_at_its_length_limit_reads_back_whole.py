"""approval-rule-template-description-at-its-length-limit-reads-back-whole."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "approval-rule-template-description-at-its-length-limit-reads-back-whole"
GROUP = "limits"
SERVICES = ["codecommit"]

_DESCRIPTION_MAX = 1000


def _rule(approvals: int) -> str:
    return json.dumps({
        "Version": "2018-11-08",
        "DestinationReferences": ["refs/heads/release"],
        "Statements": [{"Type": "Approvers", "NumberOfApprovalsNeeded": approvals}],
    })


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _drop_template(cc, name):
    def undo() -> None:
        try:
            cc.delete_approval_rule_template(approvalRuleTemplateName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ApprovalRuleTemplateDoesNotExistException":
                raise

    return undo


def _listed(cc, name) -> bool:
    token = None
    while True:
        page = cc.list_approval_rule_templates(**({"nextToken": token} if token else {}))
        if name in page.get("approvalRuleTemplateNames", []):
            return True
        token = page.get("nextToken")
        if not token:
            return False


@tags("axis:happy-path", "cap:c2", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A template whose description is exactly the 1000-character limit reads back with that
    description, its name and its content unchanged; one character more is refused and creates nothing.
    """
    cc = ctx.client("codecommit")

    # A description that is not one repeated character, so a truncation or a reorder shows.
    stem = "Two approvals before release; owner rotates weekly. "
    at_limit = (stem * (_DESCRIPTION_MAX // len(stem) + 1))[:_DESCRIPTION_MAX]
    assert len(at_limit) == _DESCRIPTION_MAX

    name = ctx.unique_name("sim2real-cc-artdesc-")
    content = _rule(2)
    made = cc.create_approval_rule_template(
        approvalRuleTemplateName=name,
        approvalRuleTemplateContent=content,
        approvalRuleTemplateDescription=at_limit,
    )["approvalRuleTemplate"]
    ctx.on_cleanup(_drop_template(cc, name))

    got = cc.get_approval_rule_template(approvalRuleTemplateName=name)["approvalRuleTemplate"]
    assert got.get("approvalRuleTemplateName") == name, (
        f"GetApprovalRuleTemplate name {got.get('approvalRuleTemplateName')!r} != {name!r}"
    )
    desc = got.get("approvalRuleTemplateDescription")
    assert desc == at_limit, (
        f"description read back with length {len(desc or '')}, expected the "
        f"{_DESCRIPTION_MAX}-character description verbatim"
    )
    assert json.loads(got.get("approvalRuleTemplateContent", "null")) == json.loads(content), (
        f"content read back as {got.get('approvalRuleTemplateContent')!r}, expected {content!r}"
    )
    assert got.get("approvalRuleTemplateId") == made["approvalRuleTemplateId"], (
        "GetApprovalRuleTemplate returned a different template id than the create"
    )
    assert _listed(cc, name), "ListApprovalRuleTemplates does not list the created template"

    over = ctx.unique_name("sim2real-cc-artover-")
    # Registered before the create, so a target that accepts it still deletes the template.
    ctx.on_cleanup(_drop_template(cc, over))
    refused = _refusal(lambda: cc.create_approval_rule_template(
        approvalRuleTemplateName=over,
        approvalRuleTemplateContent=content,
        approvalRuleTemplateDescription=at_limit + "x",
    ))
    assert refused == (
        "InvalidApprovalRuleTemplateDescriptionException",
        "The description of the approval rule template is not valid. Approval rule descriptions "
        f"cannot exceed following number of characters: {_DESCRIPTION_MAX}",
    ), f"a {_DESCRIPTION_MAX + 1}-character description gave {refused!r}"

    missing = _refusal(lambda: cc.get_approval_rule_template(approvalRuleTemplateName=over))
    assert missing == (
        "ApprovalRuleTemplateDoesNotExistException",
        f"No approval rule template exists in this AWS Region with the following name: {over}. "
        "Make sure that you are signed in to the AWS Region where you created the rule, "
        "and then try again.",
    ), (
        f"the refused create left a readable template: GetApprovalRuleTemplate gave {missing!r}"
    )
    assert not _listed(cc, over), "the refused create is listed by ListApprovalRuleTemplates"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
