"""deploy-route53-recordset-protection-second-stack-guarding-the-same-set-rejected."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags

CHECK = "deploy-route53-recordset-protection-second-stack-guarding-the-same-set-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "route53"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack, sized to fit the suite's cleanup budget


def paginate(client, op, key, **kw):
    """Every item under ``key`` across all pages of ``op``; presence and absence read every page.

    A ``key`` the operation's output does not declare fails instead of reading as [].
    """
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]


def wait_stack(cf, stack_id, terminal=_TERMINAL, timeout_s=300.0):
    """Poll DescribeStacks by StackId every 2 s until a status in ``terminal``; return it.

    Every error propagates: no ClientError ever stands for "done" or "gone".
    """
    deadline = time.monotonic() + timeout_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {timeout_s:.0f}s")
        time.sleep(2)


def delete_stack(cf, stack_id):
    """Delete by StackId within one deadline; raise unless DELETE_COMPLETE. Safe to call twice.

    A stack still creating or updating is first waited out; a failure names each resource's reason.
    """
    deadline = time.monotonic() + _DELETE_BUDGET_S
    status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS") and status not in ("DELETE_IN_PROGRESS",
                                                          "REVIEW_IN_PROGRESS"):
        wait_stack(cf, stack_id, _TERMINAL, deadline - time.monotonic())
    cf.delete_stack(StackName=stack_id)
    status = wait_stack(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"},
                        deadline - time.monotonic())
    if status != "DELETE_COMPLETE":
        events = stack_events(cf, stack_id)
        starts = [i for i, e in enumerate(events) if e.get("PhysicalResourceId") == stack_id
                  and e["ResourceStatus"] == "DELETE_IN_PROGRESS"]
        failed = [(e["LogicalResourceId"], e.get("ResourceStatusReason"))
                  for e in events[starts[-1] if starts else 0:]
                  if e["ResourceStatus"] == "DELETE_FAILED"]
        raise AssertionError(f"stack {stack_id} delete ended {status!r}: {failed!r}")


def until(fn, done, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until ``done(result)`` (an eventually consistent list); return it.

    Assert on the result afterwards; a result never done past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def delete_stack_named(cf, name, stack_id=None):
    """delete_stack by ``stack_id``, else by the StackId DescribeStacks(StackName=name) returns.

    A ``name`` CloudFormation never accepted ("does not exist") is nothing to delete; the
    client's own ``ClientError`` keeps the helper free of imports.
    """
    if stack_id is None:
        try:
            stack_id = cf.describe_stacks(StackName=name)["Stacks"][0]["StackId"]
        except cf.exceptions.ClientError as exc:
            err = exc.response["Error"]
            if (err.get("Code"), err.get("Message")) == (
                    "ValidationError", f"Stack with id {name} does not exist"):
                return
            raise
    delete_stack(cf, stack_id)


def create_stack(ctx, cf, name, template, **kw):
    """CreateStack tagging the stack with its run-unique name; the delete is registered first.

    Registering before the call means a stack AWS accepted is deleted even if the call raises.
    """
    created = {}
    ctx.on_cleanup(lambda: delete_stack_named(cf, name, created.get("StackId")))
    created["StackId"] = cf.create_stack(
        StackName=name, TemplateBody=template, Tags=[{"Key": "sim2real", "Value": name}], **kw
    )["StackId"]
    return created["StackId"]


def stack_outputs(cf, stack_id):
    """The stack's Outputs as {OutputKey: OutputValue}."""
    stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


def stack_events(cf, stack_id):
    """Every DescribeStackEvents row of the stack, oldest first."""
    return paginate(cf, "describe_stack_events", "StackEvents", StackName=stack_id)[::-1]


def decisive_rows(events, *logical_ids):
    """``(logical id, status)`` of each non-IN_PROGRESS row, oldest first (subsequence asserts)."""
    return [
        (e["LogicalResourceId"], e["ResourceStatus"]) for e in events
        if not e["ResourceStatus"].endswith("_IN_PROGRESS")
        and (not logical_ids or e["LogicalResourceId"] in logical_ids)
    ]


def validation_rows(cf, stack_id):
    """Sorted ``(logical id, ValidationName, Status, FailureMode, Reason, Path)`` rows."""
    # ``describe_events`` is CloudFormation's DescribeEvents operation: its OperationEvents carry the
    # early-validation results, which DescribeStackEvents does not.
    return sorted(
        (e.get("LogicalResourceId"), e.get("ValidationName"), e.get("ValidationStatus"),
         e.get("ValidationFailureMode"), e.get("ValidationStatusReason"), e.get("ValidationPath"))
        for e in paginate(cf, "describe_events", "OperationEvents", StackName=stack_id)
        if e.get("EventType") == "VALIDATION_ERROR"
    )


def masked(text, account, *names):
    """``text`` masking only Request ID, RequestToken, SDK Attempt Count, account, run names."""
    text = re.sub(r"((?:Extended )?Request ID): [^,;)]+", r"\1: <id>", text)
    text = re.sub(r"RequestToken: [0-9a-f-]+", "RequestToken: <token>", text)
    text = re.sub(r"SDK Attempt Count: \d+", "SDK Attempt Count: <n>", text)
    text = text.replace(account, "<account>")
    for name in sorted(names, key=len, reverse=True):
        text = text.replace(name, "<name>")
    return text


# ---- Check-specific: the template, then run(). ----

_OWNER_NOTE = "Owned by the zone stack."
_REFUSED = (
    "Guard", "NAME_CONFLICT_VALIDATION", "FAILED", "FAIL",
    "Resource of type 'AWS::Route53::RecordSetProtection' with identifier "
    "'<name>|claimed.<name>|TXT' already exists.",
    "/Resources/Guard",
)


def _zone_template(apex):
    """A zone with two TXT sets, the first guarded by this stack."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Zone": {"Type": "AWS::Route53::HostedZone", "Properties": {"Name": apex}},
            "Claimed": {"Type": "AWS::Route53::RecordSet", "Properties": {
                "HostedZoneId": {"Ref": "Zone"}, "Name": f"claimed.{apex}", "Type": "TXT",
                "TTL": "60", "ResourceRecords": ['"first-claim"'],
            }},
            "Spare": {"Type": "AWS::Route53::RecordSet", "Properties": {
                "HostedZoneId": {"Ref": "Zone"}, "Name": f"spare.{apex}", "Type": "TXT",
                "TTL": "60", "ResourceRecords": ['"unclaimed"'],
            }},
            "OwnerGuard": {
                "Type": "AWS::Route53::RecordSetProtection",
                "DependsOn": "Claimed",
                "Properties": {
                    "HostedZoneId": {"Ref": "Zone"}, "RecordName": f"claimed.{apex}",
                    "RecordType": "TXT", "Comment": _OWNER_NOTE,
                },
            },
        },
        "Outputs": {"ZoneId": {"Value": {"Ref": "Zone"}}},
    })


def _guard_template(zone_id, name):
    """A stack holding only a protection of ``name`` TXT in an existing zone."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Guard": {"Type": "AWS::Route53::RecordSetProtection", "Properties": {
            "HostedZoneId": zone_id, "RecordName": name, "RecordType": "TXT",
            "Comment": "Claimed by a second stack.",
        }}},
        "Outputs": {"GuardRef": {"Value": {"Ref": "Guard"}}},
    })


def _listed(r53, zone_id):
    """Every protection in the zone as a sorted list of (name, type, comment), across pages."""
    rows, kw = [], {"HostedZoneId": zone_id}
    while True:
        page = r53.list_resource_record_set_protections(**kw)
        rows += [(p["RecordName"], p["RecordType"], p.get("Comment"))
                 for p in page["ResourceRecordSetProtections"]]
        if not page.get("NextToken"):
            return sorted(rows)
        kw["NextToken"] = page["NextToken"]


@tags("axis:rejection", "cap:c2", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A second stack declaring a RecordSetProtection for a name and type another stack already
    guards fails early validation as a name conflict and leaves the first guard as it was; a twin
    guarding an unclaimed set in the same zone deploys.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-route53-recordsetprotection.html
    """
    cf = ctx.client("cloudformation")
    r53 = ctx.client("route53")
    apex = ctx.unique_name("sim2real-claim-") + ".example.test"
    claimed, spare = f"claimed.{apex}.", f"spare.{apex}."

    zone_stack = create_stack(ctx, cf, ctx.unique_name("sim2real-cfnr53-claim-"),
                              _zone_template(apex))
    status = wait_stack(cf, zone_stack, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"zone stack ended {status!r}: {decisive_rows(stack_events(cf, zone_stack))!r}"
    )
    zone_id = stack_outputs(cf, zone_stack)["ZoneId"]
    before = until(lambda: _listed(r53, zone_id), bool)
    assert before == [(claimed, "TXT", _OWNER_NOTE)], f"protections after create {before!r}"

    # Positive control: the same guard-only template naming the unclaimed set deploys.
    twin = create_stack(ctx, cf, ctx.unique_name("sim2real-cfnr53-twin-"),
                        _guard_template(zone_id, f"spare.{apex}"))
    status = wait_stack(cf, twin)
    assert status == "CREATE_COMPLETE", (
        f"twin guard stack ended {status!r}: {decisive_rows(stack_events(cf, twin))!r}"
    )
    twin_ref = stack_outputs(cf, twin)["GuardRef"]
    assert twin_ref == f"{zone_id}|spare.{apex}|TXT", f"twin Ref {twin_ref!r}"

    rival = create_stack(ctx, cf, ctx.unique_name("sim2real-cfnr53-rival-"),
                         _guard_template(zone_id, f"claimed.{apex}"))
    status = wait_stack(cf, rival)
    events = stack_events(cf, rival)
    assert status == "ROLLBACK_COMPLETE", f"rival stack ended {status!r}: {decisive_rows(events)!r}"
    rows = [row[:4] + (masked(row[4] or "", ctx.account, apex, zone_id), row[5])
            for row in validation_rows(cf, rival)]
    assert rows == [_REFUSED], f"rival guard validation {rows!r}, expected {[_REFUSED]!r}"
    started = [e for e in events if e["LogicalResourceId"] == "Guard"]
    assert started == [], f"the refused guard reached provisioning: {decisive_rows(started)!r}"

    after = until(lambda: _listed(r53, zone_id), lambda rows: len(rows) == 2)
    want = [(claimed, "TXT", _OWNER_NOTE), (spare, "TXT", "Claimed by a second stack.")]
    assert after == want, f"protections after the refused claim {after!r}, expected {want!r}"

    # The rolled-back stack held nothing: deleting it leaves the owner's guard in place.
    delete_stack(cf, rival)
    settled = until(lambda: _listed(r53, zone_id), lambda rows: rows == want)
    held = _listed(r53, zone_id)
    assert settled == held == want, (
        f"protections after deleting the refused stack {settled!r} then {held!r}, expected {want!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
