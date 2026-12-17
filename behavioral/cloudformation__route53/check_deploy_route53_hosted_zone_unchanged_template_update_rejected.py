"""deploy-route53-hosted-zone-unchanged-template-update-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-route53-hosted-zone-unchanged-template-update-rejected"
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


def _template(zone_name, comment):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Zone": {"Type": "AWS::Route53::HostedZone", "Properties": {
            "Name": zone_name, "HostedZoneConfig": {"Comment": comment},
            "HostedZoneTags": [{"Key": "Team", "Value": "dns"}]}}},
        "Outputs": {"ZoneRef": {"Value": {"Ref": "Zone"}}},
    })


def _zone_state(r53, zone_id):
    """(comment, non-aws: tags) of the zone as Route 53 reports them."""
    comment = r53.get_hosted_zone(Id=zone_id)["HostedZone"].get("Config", {}).get("Comment")
    rows = r53.list_tags_for_resource(ResourceType="hostedzone", ResourceId=zone_id)
    tag_map = {t["Key"]: t["Value"] for t in rows["ResourceTagSet"].get("Tags", [])
               if not t["Key"].startswith("aws:")}
    return comment, tag_map


@tags("axis:rejection", "cap:c2", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateStack with the hosted zone's current template is refused and Route 53 is untouched.

    The same call carrying a changed zone comment succeeds and Route 53 shows the new comment.
    """
    cf = ctx.client("cloudformation")
    r53 = ctx.client("route53")
    stack = ctx.unique_name("sim2real-xsvc-zonenoop-")
    zone_name = f"{stack}.test"

    def budget():
        return max(60.0, min(600.0, (ctx.time_left() or 900.0) - 120.0))

    stack_id = create_stack(ctx, cf, stack, _template(zone_name, "first"))
    status = wait_stack(cf, stack_id, timeout_s=budget())
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    zone_id = stack_outputs(cf, stack_id)["ZoneRef"]
    assert _ZONE_ID.match(zone_id), f"Ref of the zone is not a zone id: {zone_id!r}"
    want = ("first", {"Team": "dns", "sim2real": stack})
    got = until(lambda: _zone_state(r53, zone_id), lambda s: s == want)
    assert got == want, f"zone after create {got!r}, expected {want!r}"
    before = cf.describe_stacks(StackName=stack_id)["Stacks"][0]

    refused = _refusal(lambda: cf.update_stack(
        StackName=stack_id, TemplateBody=_template(zone_name, "first")))
    expected = ("ValidationError", "No updates are to be performed.")
    assert refused == expected, f"refusal {refused!r}, expected {expected!r}"
    now = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
    assert (now["StackStatus"], now.get("LastUpdatedTime")) == (
        "CREATE_COMPLETE", before.get("LastUpdatedTime")), (
        f"the refused update moved the stack to {now['StackStatus']!r}"
    )
    got = _zone_state(r53, zone_id)
    assert got == want, f"zone after the refused update {got!r}, expected {want!r}"

    # Positive control: the identical call with one changed property updates the same zone.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(zone_name, "second"))
    status = wait_stack(cf, stack_id, timeout_s=budget())
    assert status == "UPDATE_COMPLETE", f"comment update ended {status!r}"
    assert stack_outputs(cf, stack_id)["ZoneRef"] == zone_id, "the comment update replaced the zone"
    want = ("second", {"Team": "dns", "sim2real": stack})
    got = until(lambda: _zone_state(r53, zone_id), lambda s: s == want)
    assert got == want, f"zone after the comment update {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
