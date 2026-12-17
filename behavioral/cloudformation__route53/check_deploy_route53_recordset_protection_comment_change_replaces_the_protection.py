"""deploy-route53-recordset-protection-comment-change-replaces-the-protection."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-route53-recordset-protection-comment-change-replaces-the-protection"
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


def expect_error(fn, code, message, undo=None, names=None):
    """Assert ``fn()`` raises exactly ``(code, message)``, run values masked first.

    ``names`` maps each run-specific value to the placeholder ``message`` holds in its place; on
    an unexpected success ``undo(result)`` registers the cleanup before the failure is raised.
    """
    try:
        result = fn()
    except ClientError as exc:
        text = exc.response["Error"].get("Message") or ""
        for value, placeholder in sorted((names or {}).items(), key=lambda kv: -len(kv[0])):
            text = text.replace(value, placeholder)
        got = (exc.response["Error"].get("Code"), text)
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


# ---- Check-specific: the template, then run(). ----

_FIRST = "Version one of the lock note."
_SECOND = "Version two of the lock note."


def _lock_template(apex, note):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Zone": {"Type": "AWS::Route53::HostedZone", "Properties": {"Name": apex}},
            "Locked": {"Type": "AWS::Route53::RecordSet", "Properties": {
                "HostedZoneId": {"Ref": "Zone"}, "Name": f"locked.{apex}", "Type": "TXT",
                "TTL": "90", "ResourceRecords": ['"stays-put"'],
            }},
            "Open": {"Type": "AWS::Route53::RecordSet", "Properties": {
                "HostedZoneId": {"Ref": "Zone"}, "Name": f"open.{apex}", "Type": "TXT",
                "TTL": "90", "ResourceRecords": ['"stays-put"'],
            }},
            "Lock": {
                "Type": "AWS::Route53::RecordSetProtection",
                "DependsOn": "Locked",
                "Properties": {
                    "HostedZoneId": {"Ref": "Zone"}, "RecordName": f"locked.{apex}",
                    "RecordType": "TXT", "Comment": note,
                },
            },
        },
        "Outputs": {"ZoneId": {"Value": {"Ref": "Zone"}}, "LockRef": {"Value": {"Ref": "Lock"}}},
    })


def _notes(r53, zone_id):
    """[(name, type, comment)] of the zone's protections, sorted, every page read."""
    out, extra = [], {}
    while True:
        page = r53.list_resource_record_set_protections(HostedZoneId=zone_id, **extra)
        out += [(p["RecordName"], p["RecordType"], p.get("Comment"))
                for p in page["ResourceRecordSetProtections"]]
        if "NextToken" not in page:
            return sorted(out)
        extra = {"NextToken": page["NextToken"]}


def _rewrite(r53, zone_id, name, value='"moved"'):
    return r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={"Changes": [{
        "Action": "UPSERT", "ResourceRecordSet": {
            "Name": name, "Type": "TXT", "TTL": 90, "ResourceRecords": [{"Value": value}]}}]})


def _values(r53, zone_id, name):
    """The TXT values Route 53 holds at ``name``; [] when the set is absent."""
    return [r["Value"] for s in r53.list_resource_record_sets(
        HostedZoneId=zone_id, StartRecordName=name, StartRecordType="TXT", MaxItems="1"
    )["ResourceRecordSets"] if (s["Name"], s["Type"]) == (name, "TXT")
        for r in s["ResourceRecords"]]


def _put_back(r53, zone_id, name):
    """Return ``name`` to its declared value so the stack deletes what it created; zone gone is done."""
    try:
        if _values(r53, zone_id, name) not in ([], ['"stays-put"']):
            _rewrite(r53, zone_id, name, '"stays-put"')
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchHostedZone":
            raise


def _refusal(note):
    """Route 53's refusal of an edit to ``locked.<apex>.`` quoting ``note``, the apex masked."""
    return (
        "InvalidChangeBatch",
        "[RRSet with DNS name locked.<apex>., type TXT is protected and cannot be changed. "
        f'Protection comment: "{note}". '
        "Call DeleteResourceRecordSetProtections for this record set before changing it.]",
    )


def _replacement_rows(events):
    """Decisive (status, physical id) rows of Lock in the latest update, oldest first."""
    starts = [i for i, e in enumerate(events) if e["LogicalResourceId"] == e["StackName"]
              and e["ResourceStatus"] == "UPDATE_IN_PROGRESS"]
    return [(e["ResourceStatus"], e.get("PhysicalResourceId")) for e in events[starts[-1]:]
            if e["LogicalResourceId"] == "Lock" and not e["ResourceStatus"].endswith("_IN_PROGRESS")]


@tags("axis:happy-path", "cap:c2", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Changing a RecordSetProtection's Comment replaces it delete-first under the same identifier;
    Route 53 then lists only the new comment and quotes it when it refuses an edit of the set.
    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-route53-recordsetprotection.html
    """
    cf = ctx.client("cloudformation")
    r53 = ctx.client("route53")
    apex = ctx.unique_name("sim2real-lock-") + ".example.test"
    locked = f"locked.{apex}."
    opened = f"open.{apex}."

    stack_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfnr53-lock-"),
                            _lock_template(apex, _FIRST))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    zone_id = out["ZoneId"]
    ref = f"{zone_id}|locked.{apex}|TXT"
    assert out["LockRef"] == ref, f"Ref {out['LockRef']!r}, expected {ref!r}"
    first = until(lambda: _notes(r53, zone_id), bool)
    assert first == [(locked, "TXT", _FIRST)], f"protections after create {first!r}"
    expect_error(lambda: _rewrite(r53, zone_id, locked), *_refusal(_FIRST), names={apex: "<apex>"})

    cf.update_stack(StackName=stack_id, TemplateBody=_lock_template(apex, _SECOND))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    events = stack_events(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"comment update ended {status!r}: {decisive_rows(events)!r}"
    # The identifier cannot hold two guards, so the old one is deleted before the new one exists.
    rows = _replacement_rows(events)
    want = [("DELETE_COMPLETE", ref), ("CREATE_COMPLETE", ref), ("UPDATE_COMPLETE", ref)]
    assert rows == want, f"Lock rows {rows!r}, expected {want!r}"
    assert stack_outputs(cf, stack_id)["LockRef"] == ref, "Ref changed across the replacement"

    second = until(lambda: _notes(r53, zone_id), lambda found: found != first)
    assert second == [(locked, "TXT", _SECOND)], f"protections after the update {second!r}"
    expect_error(lambda: _rewrite(r53, zone_id, locked), *_refusal(_SECOND), names={apex: "<apex>"})
    values = _values(r53, zone_id, locked)
    assert values == ['"stays-put"'], f"guarded set after both refusals {values!r}"

    # Control: the identical rewrite of the unguarded sibling set in the same zone is accepted.
    _rewrite(r53, zone_id, opened)
    ctx.on_cleanup(lambda: _put_back(r53, zone_id, opened))
    moved = _values(r53, zone_id, opened)
    assert moved == ['"moved"'], f"unguarded set after the same rewrite {moved!r}"
    _put_back(r53, zone_id, opened)
    restored = _values(r53, zone_id, opened)
    assert restored == ['"stays-put"'], f"unguarded set after the put-back {restored!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
