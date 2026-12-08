"""collaboration-privacy-budget-template-reflects-partial-update."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "collaboration-privacy-budget-template-reflects-partial-update"
GROUP = "privacy-budget"
SERVICES = ["cleanrooms"]

_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _uuid(value, what):
    assert isinstance(value, str) and _UUID.match(value), f"{what} is not a lowercase UUID: {value!r}"
    return value


def _assert_masked_refusal(refusal, masks, expected):
    """Compare a (code, message) refusal to ``expected`` with each run-minted id replaced by its mask."""
    code, message = refusal
    for value, mask in masks.items():
        message = message.replace(value, mask)
    assert (code, message) == expected, f"the refusal, ids masked, reads {(code, message)!r}"


def _end_collaboration(ctx, cr, collab_id, membership_id):
    """Delete the collaboration, wait for its membership to report it, then delete the membership."""
    cr.delete_collaboration(collaborationIdentifier=collab_id)
    deadline = time.monotonic() + max(30.0, min(120.0, ctx.time_left() - 10))
    status = None
    while True:
        status = cr.get_membership(membershipIdentifier=membership_id)["membership"]["status"]
        if status == "COLLABORATION_DELETED":
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"membership status stayed {status!r} after the collaboration was deleted")
        time.sleep(2)
    cr.delete_membership(membershipIdentifier=membership_id)


def _collab_summaries(cr, collab_id):
    out, token = [], None
    while True:
        kw = {"collaborationIdentifier": collab_id}
        if token:
            kw["nextToken"] = token
        page = cr.list_collaboration_privacy_budget_templates(**kw)
        out.extend(page["collaborationPrivacyBudgetTemplateSummaries"])
        token = page.get("nextToken")
        if not token:
            return out


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An epsilon-only update made through the membership is what the collaboration view returns:
    the new epsilon, the untouched noise and refresh settings, under the same template id.

    Reference: https://docs.aws.amazon.com/clean-rooms/latest/apireference/API_UpdatePrivacyBudgetTemplate.html
    """
    cr = ctx.client("cleanrooms")
    sts = ctx.client("sts")
    caller_account = sts.get_caller_identity()["Account"]

    collab = cr.create_collaboration(
        name=ctx.unique_name("sim2real-behav-cr-pbu-"),
        description="privacy budget template partial update",
        members=[],
        creatorMemberAbilities=["CAN_QUERY", "CAN_RECEIVE_RESULTS"],
        creatorDisplayName="owner",
        queryLogStatus="DISABLED",
        tags={"sim2real": "cr-pbu"},
    )["collaboration"]
    collab_id = _uuid(collab["id"], "the new collaboration id")
    assert collab["arn"] == f"arn:aws:cleanrooms:{ctx.region}:{caller_account}:collaboration/{collab_id}", (
        "the new collaboration's arn is not the collaboration ARN of its id in this account and Region")
    membership_holder: list[str] = []
    ctx.on_cleanup(_teardown(
        lambda: _end_collaboration(ctx, cr, collab_id, membership_holder[0]) if membership_holder
        else cr.delete_collaboration(collaborationIdentifier=collab_id),
        "ResourceNotFoundException"))

    membership = cr.create_membership(
        collaborationIdentifier=collab_id, queryLogStatus="DISABLED", tags={"sim2real": "cr-pbu"}
    )["membership"]
    membership_id = _uuid(membership["id"], "the new membership id")
    membership_holder.append(membership_id)

    created = cr.create_privacy_budget_template(
        membershipIdentifier=membership_id,
        autoRefresh="CALENDAR_MONTH",
        privacyBudgetType="DIFFERENTIAL_PRIVACY",
        parameters={"differentialPrivacy": {"epsilon": 4, "usersNoisePerQuery": 25}},
    )["privacyBudgetTemplate"]
    template_id = _uuid(created["id"], "the new privacy budget template id")
    ctx.on_cleanup(_teardown(
        lambda: cr.delete_privacy_budget_template(
            membershipIdentifier=membership_id, privacyBudgetTemplateIdentifier=template_id),
        "ResourceNotFoundException"))

    updated = cr.update_privacy_budget_template(
        membershipIdentifier=membership_id,
        privacyBudgetTemplateIdentifier=template_id,
        privacyBudgetType="DIFFERENTIAL_PRIVACY",
        parameters={"differentialPrivacy": {"epsilon": 9}},
    )["privacyBudgetTemplate"]
    assert updated["id"] == template_id, f"the update answered for template {updated['id']!r}"

    view = cr.get_collaboration_privacy_budget_template(
        collaborationIdentifier=collab_id, privacyBudgetTemplateIdentifier=template_id
    )["collaborationPrivacyBudgetTemplate"]
    assert view["parameters"] == {"differentialPrivacy": {"epsilon": 9, "usersNoisePerQuery": 25}}, (
        f"the collaboration view after an epsilon-only update holds {view['parameters']!r}, "
        "expected epsilon 9 with the noise of 25 kept"
    )
    assert view["autoRefresh"] == "CALENDAR_MONTH", f"autoRefresh became {view['autoRefresh']!r}"
    assert view["privacyBudgetType"] == "DIFFERENTIAL_PRIVACY", view["privacyBudgetType"]
    assert view["collaborationId"] == collab_id, "the view names another collaboration"
    assert view["collaborationArn"] == collab["arn"], "the view's collaborationArn differs from the collaboration's"
    assert view["creatorAccountId"] == caller_account, "creatorAccountId is not the calling account"

    summaries = _collab_summaries(cr, collab_id)
    assert [s["id"] for s in summaries] == [template_id], (
        f"the collaboration lists templates {[s['id'] for s in summaries]!r}, expected only the updated one"
    )

    cr.delete_privacy_budget_template(
        membershipIdentifier=membership_id, privacyBudgetTemplateIdentifier=template_id)
    gone = _refusal(lambda: cr.get_collaboration_privacy_budget_template(
        collaborationIdentifier=collab_id, privacyBudgetTemplateIdentifier=template_id))
    _assert_masked_refusal(gone, {template_id: "<template-id>", collab_id: "<collaboration-id>"}, (
        "ResourceNotFoundException",
        "No privacy budget template found with id <template-id> for collaboration <collaboration-id>.",
    ))
    remaining = _collab_summaries(cr, collab_id)
    assert remaining == [], f"the collaboration still lists {remaining!r} after the delete"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
