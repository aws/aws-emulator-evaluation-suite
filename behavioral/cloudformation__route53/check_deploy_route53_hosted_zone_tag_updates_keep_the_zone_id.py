"""deploy-route53-hosted-zone-tag-updates-keep-the-zone-id."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-route53-hosted-zone-tag-updates-keep-the-zone-id"
GROUP = "deploy"
SERVICES = ["cloudformation", "route53"]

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
    """CreateStack tagged sim2real=<name> (propagates to every taggable resource); cleanup first.

    ``name`` comes from ctx.unique_name("sim2real-..."), so the tag value is unique per run. The
    cleanup is registered before the call: a stack AWS accepted is deleted even if the call raises.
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


def _refusal(fn):
    """Call ``fn()`` and return its ``(code, message)``; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


_ZONE_ID = re.compile(r"^Z[A-Z0-9]{1,31}$")
_ZONE_ID_IN_TEXT = re.compile(r"(?<=: )Z[A-Z0-9]{1,31}$")


def _template(zone_name, owner):
    props = {"Name": zone_name, "HostedZoneConfig": {"Comment": "tag update in place"}}
    if owner is not None:
        props["HostedZoneTags"] = [{"Key": "Owner", "Value": owner}]
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Zone": {"Type": "AWS::Route53::HostedZone", "Properties": props}},
        "Outputs": {"ZoneRef": {"Value": {"Ref": "Zone"}},
                    "ZoneId": {"Value": {"Fn::GetAtt": ["Zone", "Id"]}}},
    })


def _zone_tags(r53, zone_id):
    """The zone's tags from Route 53, aws: keys left out."""
    rows = r53.list_tags_for_resource(ResourceType="hostedzone", ResourceId=zone_id)
    return {t["Key"]: t["Value"] for t in rows["ResourceTagSet"].get("Tags", [])
            if not t["Key"].startswith("aws:")}


def _update(cf, stack_id, template, budget_s):
    cf.update_stack(StackName=stack_id, TemplateBody=template)
    return wait_stack(cf, stack_id, timeout_s=budget_s)


@tags("axis:happy-path", "cap:c2", "concern:deploy", "plane:control")
def run(ctx) -> None:
    """A stack update that only changes or drops HostedZoneTags updates the same Route 53 zone.

    Each update ends UPDATE_COMPLETE with the zone id unchanged, and Route 53 lists the new tags.
    """
    cf = ctx.client("cloudformation")
    r53 = ctx.client("route53")
    stack = ctx.unique_name("sim2real-xsvc-zonetag-")
    zone_name = f"{stack}.test"

    def budget():
        return max(60.0, min(600.0, (ctx.time_left() or 900.0) - 120.0))

    stack_id = create_stack(ctx, cf, stack, _template(zone_name, "v1"))
    status = wait_stack(cf, stack_id, timeout_s=budget())
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    zone_id = out["ZoneRef"]
    assert _ZONE_ID.match(zone_id), f"Ref of the zone is not a zone id: {zone_id!r}"
    assert out["ZoneId"] == zone_id, f"GetAtt Id {out['ZoneId']!r} differs from Ref {zone_id!r}"

    # The Ref names a zone Route 53 lists under the declared name.
    listed = r53.list_hosted_zones_by_name(DNSName=zone_name, MaxItems="1")["HostedZones"]
    assert [(z["Id"], z["Name"]) for z in listed] == [(f"/hostedzone/{zone_id}", f"{zone_name}.")], (
        f"ListHostedZonesByName answered {[(z['Id'], z['Name']) for z in listed]!r}"
    )
    caller_ref = r53.get_hosted_zone(Id=zone_id)["HostedZone"]["CallerReference"]
    want = {"Owner": "v1", "sim2real": stack}
    got = until(lambda: _zone_tags(r53, zone_id), lambda t: t == want)
    assert got == want, f"zone tags after create {got!r}, expected {want!r}"

    status = _update(cf, stack_id, _template(zone_name, "v2"), budget())
    assert status == "UPDATE_COMPLETE", f"Owner=v2 update ended {status!r}"
    assert stack_outputs(cf, stack_id)["ZoneRef"] == zone_id, "the zone was replaced by the update"
    zone = r53.get_hosted_zone(Id=zone_id)["HostedZone"]
    assert zone["CallerReference"] == caller_ref, (
        f"CallerReference changed: {zone['CallerReference']!r} != {caller_ref!r}"
    )
    want = {"Owner": "v2", "sim2real": stack}
    got = until(lambda: _zone_tags(r53, zone_id), lambda t: t == want)
    assert got == want, f"zone tags after Owner=v2 {got!r}, expected {want!r}"

    status = _update(cf, stack_id, _template(zone_name, None), budget())
    assert status == "UPDATE_COMPLETE", f"tag-removing update ended {status!r}"
    assert stack_outputs(cf, stack_id)["ZoneRef"] == zone_id, "the zone was replaced on tag removal"
    want = {"sim2real": stack}
    got = until(lambda: _zone_tags(r53, zone_id), lambda t: t == want)
    assert got == want, f"zone tags after dropping HostedZoneTags {got!r}, expected {want!r}"

    delete_stack(cf, stack_id)
    code, message = _refusal(lambda: r53.get_hosted_zone(Id=zone_id))
    # The message echoes the zone id; the id is masked by its shape and the template graded.
    masked = _ZONE_ID_IN_TEXT.sub("<zone-id>", message or "")
    got = (code, masked)
    assert got == ("NoSuchHostedZone", "No hosted zone found with ID: <zone-id>"), (
        f"refusal after delete (code, masked message) {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
