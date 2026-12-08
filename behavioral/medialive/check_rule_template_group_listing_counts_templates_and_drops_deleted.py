"""rule-template-group-listing-counts-templates-and-drops-deleted."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'rule-template-group-listing-counts-templates-and-drops-deleted'
GROUP = 'workflow-monitor'
SERVICES = ['medialive']

_USER_ID = re.compile(r"[0-9]{7}")


def _gone_ok(undo):
    """Cleanup that treats only NotFoundException as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return run_undo


def _rule_groups(ml) -> dict:
    """Every EventBridge rule template group the account lists, keyed by id."""
    found = {}
    for page in ml.get_paginator("list_event_bridge_rule_template_groups").paginate():
        for item in page["EventBridgeRuleTemplateGroups"]:
            found[item["Id"]] = item
    return found


def _wait_listing(ml, want, budget_s: float, what: str) -> dict:
    """Re-list until ``want(listing)`` holds; raise naming ``what`` when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        listing = _rule_groups(ml)
        if want(listing):
            return listing
        if time.monotonic() > deadline:
            raise AssertionError(f"after {budget_s:.0f}s the rule group listing still did not show {what}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListEventBridgeRuleTemplateGroups lists each new group under its own id and name, counts the
    rule templates it holds, and no longer lists a group once it is deleted.
    """
    ml = ctx.client("medialive")
    budget = max(30.0, min(120.0, ctx.time_left() / 4))

    created = {}
    for label, text in (("ebfull", "rules for channel alerts"), ("ebbare", "an empty rule group")):
        name = ctx.unique_name(f"sim2real-{label}-")
        group = ml.create_event_bridge_rule_template_group(
            Name=name, Description=text, Tags={"sim2real": CHECK}
        )
        gid = group["Id"]
        ctx.on_cleanup(_gone_ok(lambda g=gid: ml.delete_event_bridge_rule_template_group(Identifier=g)))
        assert _USER_ID.fullmatch(gid), f"group id {gid!r} is not seven digits"
        arn_shape = rf"arn:aws[a-z-]*:medialive:{ctx.region}:{ctx.account}:eventbridge-rule-template-group:{gid}"
        assert re.fullmatch(arn_shape, group["Arn"]), f"group ARN has an unexpected shape: {group['Arn']!r}"
        created[gid] = (name, text, group["Arn"])
    full_id, bare_id = list(created)

    rule_ids = []
    for event_type in ("MEDIALIVE_CHANNEL_ALERT", "MEDIALIVE_CHANNEL_STATE_CHANGE"):
        rule = ml.create_event_bridge_rule_template(
            GroupIdentifier=full_id, Name=ctx.unique_name("sim2real-ebrule-"),
            EventType=event_type, Tags={"sim2real": CHECK},
        )
        rid = rule["Id"]
        ctx.on_cleanup(_gone_ok(lambda r=rid: ml.delete_event_bridge_rule_template(Identifier=r)))
        assert _USER_ID.fullmatch(rid), f"rule template id {rid!r} is not seven digits"
        assert rule["GroupId"] == full_id, "the rule template reports a group other than the one it was created in"
        rule_ids.append(rid)

    listing = _wait_listing(
        ml, lambda groups: groups.get(full_id, {}).get("TemplateCount") == 2 and bare_id in groups,
        budget, "both groups with TemplateCount 2 on the populated one",
    )
    for gid, (name, text, arn) in created.items():
        summary = listing[gid]
        assert summary["Name"] == name, f"listed name {summary['Name']!r}, expected the created name"
        assert summary.get("Description") == text, f"listed description {summary.get('Description')!r}, expected {text!r}"
        assert summary["Arn"] == arn, "listed ARN differs from the ARN the create returned"
        assert summary.get("Tags") == {"sim2real": CHECK}, f"listed tags {summary.get('Tags')!r}"
    assert listing[bare_id]["TemplateCount"] == 0, (
        f"the empty group lists TemplateCount {listing[bare_id]['TemplateCount']!r}, expected 0"
    )

    for rid in rule_ids:
        ml.delete_event_bridge_rule_template(Identifier=rid)
    ml.delete_event_bridge_rule_template_group(Identifier=full_id)
    listing = _wait_listing(ml, lambda groups: full_id not in groups, budget, "the deleted group gone")
    assert bare_id in listing, "deleting one group removed the other from the listing"
    try:
        gone = ml.get_event_bridge_rule_template_group(Identifier=full_id)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message") or "")
    else:
        raise AssertionError(f"reading the deleted group succeeded: {gone.get('Name')!r}")
    # A missing group is answered with the code alone, carrying no message.
    assert got == ("NotFoundException", ""), f"reading the deleted group gave {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
