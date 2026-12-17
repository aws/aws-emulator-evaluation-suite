"""deploy-route53-recordset-protection-blocks-record-changes-until-the-stack-drops-it."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-route53-recordset-protection-blocks-record-changes-until-the-stack-drops-it"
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

_NOTE = "Held by the stack; drop the protection before editing this TXT set."


def _template(apex, held, protect=True):
    resources = {
        "Zone": {"Type": "AWS::Route53::HostedZone", "Properties": {
            "Name": apex,
            "HostedZoneConfig": {"Comment": "sim2real protection deploy"},
        }},
        "Held": {"Type": "AWS::Route53::RecordSet", "Properties": {
            "HostedZoneId": {"Ref": "Zone"},
            "Name": held,
            "Type": "TXT",
            "TTL": "120",
            "ResourceRecords": ['"kept-as-declared"'],
        }},
    }
    outputs = {"ZoneRef": {"Value": {"Ref": "Zone"}}}
    if protect:
        # Mixed case and a trailing dot: the identifier is documented lowercase, dot-free.
        resources["Guard"] = {
            "Type": "AWS::Route53::RecordSetProtection",
            "DependsOn": "Held",
            "Properties": {
                "HostedZoneId": {"Ref": "Zone"},
                "RecordName": "HELD." + apex + ".",
                "RecordType": "txt",
                "Comment": _NOTE,
            },
        }
        outputs["GuardRef"] = {"Value": {"Ref": "Guard"}}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": resources,
        "Outputs": outputs,
    })


def _protections(r53, zone_id):
    """Every protection in the zone as {(name, type): comment}, following NextToken."""
    found, token = {}, None
    while True:
        page = r53.list_resource_record_set_protections(
            HostedZoneId=zone_id, **({"NextToken": token} if token else {}))
        for p in page["ResourceRecordSetProtections"]:
            found[(p["RecordName"], p["RecordType"])] = p.get("Comment")
        token = page.get("NextToken")
        if not token:
            return found


def _txt(r53, zone_id, name):
    """The TXT values at ``name`` (fully qualified, trailing dot), [] when the set is absent."""
    page = r53.list_resource_record_sets(
        HostedZoneId=zone_id, StartRecordName=name, StartRecordType="TXT", MaxItems="1")
    sets = [s for s in page["ResourceRecordSets"] if (s["Name"], s["Type"]) == (name, "TXT")]
    return [r["Value"] for s in sets for r in s.get("ResourceRecords", [])]


def _upsert(r53, zone_id, name, value):
    batch = {"Changes": [{"Action": "UPSERT", "ResourceRecordSet": {
        "Name": name, "Type": "TXT", "TTL": 120, "ResourceRecords": [{"Value": value}]}}]}
    return r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch=batch)


def _drop_txt(r53, zone_id, name, value):
    """Delete the TXT set when the zone still holds it; a zone already gone has nothing to drop."""
    try:
        if _txt(r53, zone_id, name) != [value]:
            return
        r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={
            "Changes": [{"Action": "DELETE", "ResourceRecordSet": {
                "Name": name, "Type": "TXT", "TTL": 120, "ResourceRecords": [{"Value": value}]}}]})
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchHostedZone":
            raise


def _restore_txt(r53, zone_id, name, value):
    """UPSERT the declared value back unless the zone is already gone."""
    try:
        if _txt(r53, zone_id, name) not in ([], [value]):
            _upsert(r53, zone_id, name, value)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchHostedZone":
            raise


def _zone_ids(r53, apex):
    """Ids of every hosted zone named ``apex`` (trailing dot), read by name across pages."""
    found, kw = [], {"DNSName": apex}
    while True:
        page = r53.list_hosted_zones_by_name(**kw)
        found += [z["Id"].split("/")[-1] for z in page["HostedZones"] if z["Name"] == apex]
        if not page.get("IsTruncated") or page.get("NextDNSName") != apex:
            return found
        kw = {"DNSName": page["NextDNSName"], "HostedZoneId": page["NextHostedZoneId"]}


@tags("axis:happy-path", "cap:c2", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stack's RecordSetProtection is listed by Route 53 under its normalised Ref and refuses
    edits to the TXT set it names; an update dropping it frees the set, and the stack delete
    removes the zone.
    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-route53-recordsetprotection.html
    """
    cf = ctx.client("cloudformation")
    r53 = ctx.client("route53")
    stack = ctx.unique_name("sim2real-cfnr53-guard-")
    apex = ctx.unique_name("sim2real-guard-") + ".example.test"
    held = f"held.{apex}."
    loose = f"loose.{apex}."

    stack_id = create_stack(ctx, cf, stack, _template(apex, held))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    zones = until(lambda: _zone_ids(r53, apex + "."), bool)
    assert zones == [out["ZoneRef"]], f"zones named {apex!r}: {zones!r}, Ref {out['ZoneRef']!r}"
    zone_id = zones[0]

    # Ref is HostedZoneId|name|TYPE with the name lowercased and its trailing dot dropped.
    want_ref = f"{zone_id}|held.{apex}|TXT"
    assert out["GuardRef"] == want_ref, f"protection Ref {out['GuardRef']!r}, expected {want_ref!r}"
    listed = until(lambda: _protections(r53, zone_id), bool)
    assert listed == {(held, "TXT"): _NOTE}, f"zone lists protections {listed!r}"

    # Control: an unprotected TXT set in the same zone accepts the same kind of change.
    _upsert(r53, zone_id, loose, '"free-to-write"')
    ctx.on_cleanup(lambda: _drop_txt(r53, zone_id, loose, '"free-to-write"'))
    assert _txt(r53, zone_id, loose) == ['"free-to-write"'], _txt(r53, zone_id, loose)

    refused = (
        "InvalidChangeBatch",
        "[RRSet with DNS name held.<apex>., type TXT is protected and cannot be changed. "
        f'Protection comment: "{_NOTE}". '
        "Call DeleteResourceRecordSetProtections for this record set before changing it.]",
    )
    expect_error(lambda: _upsert(r53, zone_id, held, '"edited-out-of-band"'), *refused,
                 names={apex: "<apex>"})
    assert _txt(r53, zone_id, held) == ['"kept-as-declared"'], (
        f"the refused UPSERT changed the protected set: {_txt(r53, zone_id, held)!r}"
    )

    # Dropping only the protection from the template deletes it in Route 53 and frees the set.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(apex, held, protect=False))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", (
        f"protection-removing update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    left = until(lambda: _protections(r53, zone_id), lambda found: not found)
    assert left == {}, f"after the update the zone lists protections {left!r}"
    _upsert(r53, zone_id, held, '"edited-out-of-band"')
    # Put the declared value back so the stack's own delete of the set matches what it holds.
    ctx.on_cleanup(lambda: _restore_txt(r53, zone_id, held, '"kept-as-declared"'))
    assert _txt(r53, zone_id, held) == ['"edited-out-of-band"'], _txt(r53, zone_id, held)
    _upsert(r53, zone_id, held, '"kept-as-declared"')
    _drop_txt(r53, zone_id, loose, '"free-to-write"')
    assert _txt(r53, zone_id, held) == ['"kept-as-declared"'], _txt(r53, zone_id, held)

    delete_stack(cf, stack_id)
    gone = until(lambda: _zone_ids(r53, apex + "."), lambda found: not found)
    assert gone == [], f"zones still named {apex!r} after the stack delete: {gone!r}"
    expect_error(
        lambda: r53.list_resource_record_set_protections(HostedZoneId=zone_id),
        "NoSuchHostedZone", "No hosted zone found with ID: <zone>", names={zone_id: "<zone>"},
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
