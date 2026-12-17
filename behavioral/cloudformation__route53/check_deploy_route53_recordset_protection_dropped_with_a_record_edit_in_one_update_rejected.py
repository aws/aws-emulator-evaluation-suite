"""deploy-route53-recordset-protection-dropped-with-a-record-edit-in-one-update-rejected."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags

CHECK = "deploy-route53-recordset-protection-dropped-with-a-record-edit-in-one-update-rejected"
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


def failed_reason(events, logical_id, status="CREATE_FAILED"):
    """The reason on the single ``status`` row of ``logical_id``: never an *_IN_PROGRESS row."""
    rows = [e.get("ResourceStatusReason") for e in events
            if e["LogicalResourceId"] == logical_id and e["ResourceStatus"] == status]
    assert len(rows) == 1, f"expected one {status} row for {logical_id}, got {rows!r}"
    return rows[0]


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

_COMMENT = "Pinned: change the TTL only after the pin is lifted."
_REFUSED = (
    "[RRSet with DNS name pinned.<name>., type TXT is protected and cannot be changed. "
    f'Protection comment: "{_COMMENT}". '
    "Call DeleteResourceRecordSetProtections for this record set before changing it.]"
)


def _stack_template(apex, ttl, pinned):
    resources = {
        "Zone": {"Type": "AWS::Route53::HostedZone", "Properties": {"Name": apex}},
        "Pinned": {"Type": "AWS::Route53::RecordSet", "Properties": {
            "HostedZoneId": {"Ref": "Zone"},
            "Name": f"pinned.{apex}",
            "Type": "TXT",
            "TTL": str(ttl),
            "ResourceRecords": ['"ttl-under-test"'],
        }},
    }
    if pinned:
        resources["Pin"] = {
            "Type": "AWS::Route53::RecordSetProtection",
            "DependsOn": "Pinned",
            "Properties": {
                "HostedZoneId": {"Ref": "Zone"},
                "RecordName": f"pinned.{apex}",
                "RecordType": "TXT",
                "Comment": _COMMENT,
            },
        }
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": resources,
        "Outputs": {"ZoneId": {"Value": {"Ref": "Zone"}}},
    })


def _pins(r53, zone_id):
    """{(name, type): comment} of every protection in the zone, across pages."""
    rows, token = {}, None
    while True:
        kw = {"NextToken": token} if token else {}
        page = r53.list_resource_record_set_protections(HostedZoneId=zone_id, **kw)
        rows.update({(p["RecordName"], p["RecordType"]): p.get("Comment")
                     for p in page["ResourceRecordSetProtections"]})
        token = page.get("NextToken")
        if not token:
            return rows


def _ttl(r53, zone_id, name):
    """TTL of the TXT set named ``name`` (trailing dot), None when absent."""
    page = r53.list_resource_record_sets(
        HostedZoneId=zone_id, StartRecordName=name, StartRecordType="TXT", MaxItems="1")
    for rrset in page["ResourceRecordSets"]:
        if (rrset["Name"], rrset["Type"]) == (name, "TXT"):
            return rrset["TTL"]
    return None


def _update(cf, stack_id, template):
    cf.update_stack(StackName=stack_id, TemplateBody=template)
    return wait_stack(cf, stack_id, timeout_s=600.0)


@tags("axis:rejection", "cap:c2", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """One update that drops a RecordSetProtection and edits its record fails on the record and
    rolls back with the pin intact; lifting the pin first lets the identical edit succeed.
    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-route53-recordsetprotection.html
    """
    cf = ctx.client("cloudformation")
    r53 = ctx.client("route53")
    stack = ctx.unique_name("sim2real-cfnr53-pin-")
    apex = ctx.unique_name("sim2real-pin-") + ".example.test"
    pinned = f"pinned.{apex}."

    stack_id = create_stack(ctx, cf, stack, _stack_template(apex, 120, pinned=True))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    zone_id = stack_outputs(cf, stack_id)["ZoneId"]
    first = until(lambda: _pins(r53, zone_id), bool)
    assert first == {(pinned, "TXT"): _COMMENT}, f"pins after create {first!r}"

    # The break: the pin's removal is deferred to the cleanup phase, after the record edit.
    status = _update(cf, stack_id, _stack_template(apex, 300, pinned=False))
    events = stack_events(cf, stack_id)
    assert status == "UPDATE_ROLLBACK_COMPLETE", (
        f"combined update ended {status!r}: {decisive_rows(events)!r}"
    )
    reason = masked(failed_reason(events, "Pinned", "UPDATE_FAILED"), ctx.account, apex, zone_id)
    assert reason == _REFUSED, f"record edit refused with {reason!r}, expected {_REFUSED!r}"
    assert _ttl(r53, zone_id, pinned) == 120, f"TTL after rollback {_ttl(r53, zone_id, pinned)!r}"
    kept = _pins(r53, zone_id)
    assert kept == {(pinned, "TXT"): _COMMENT}, f"pins after rollback {kept!r}"

    # Restore in two steps: lift the pin alone, then the identical edit goes through.
    status = _update(cf, stack_id, _stack_template(apex, 120, pinned=False))
    assert status == "UPDATE_COMPLETE", f"pin-only removal ended {status!r}"
    lifted = until(lambda: _pins(r53, zone_id), lambda rows: not rows)
    assert lifted == {}, f"pins after lifting {lifted!r}"
    status = _update(cf, stack_id, _stack_template(apex, 300, pinned=False))
    assert status == "UPDATE_COMPLETE", (
        f"record edit after the pin ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    ttl = until(lambda: _ttl(r53, zone_id, pinned), lambda t: t == 300)
    assert ttl == 300, f"TTL after the unpinned edit {ttl!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
