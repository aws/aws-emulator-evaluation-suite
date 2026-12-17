"""deploy-route53-hostedzone-resource-drift-for-an-undeclared-logical-id-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-route53-hostedzone-resource-drift-for-an-undeclared-logical-id-rejected"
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


# ---- Check-specific: the template, then run(). ----

def _resource_drifts(cf, stack_id: str) -> list:
    """Every DescribeStackResourceDrifts row of the stack, following NextToken."""
    rows, token = [], None
    while True:
        kw = {"StackName": stack_id, **({"NextToken": token} if token else {})}
        page = cf.describe_stack_resource_drifts(**kw)
        rows.extend(page["StackResourceDrifts"])
        token = page.get("NextToken")
        if not token:
            return rows



def _template(zone_name: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Zone": {"Type": "AWS::Route53::HostedZone", "Properties": {
            "Name": zone_name,
            "HostedZoneConfig": {"Comment": "drift probe zone"},
        }}},
    })


def _refusal(fn) -> tuple:
    """``(code, message)`` of the ClientError ``fn()`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DetectStackResourceDrift for a logical id the stack does not declare is refused and records
    no drift row, while the same call for the declared hosted zone reports it IN_SYNC.
    """
    cf = ctx.client("cloudformation")
    r53 = ctx.client("route53")
    stack = ctx.unique_name("sim2real-xsvc-r53rdrift-")
    zone_name = f"{ctx.unique_name('sim2real-rdrift-')}.test"

    stack_id = create_stack(ctx, cf, stack, _template(zone_name))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    zone_id = cf.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="Zone"
    )["StackResourceDetail"]["PhysicalResourceId"]
    zone = r53.get_hosted_zone(Id=zone_id)["HostedZone"]
    assert zone["Name"] == zone_name + ".", f"Route 53 reads the zone as {zone['Name']!r}"

    got = _refusal(lambda: cf.detect_stack_resource_drift(
        StackName=stack_id, LogicalResourceId="UndeclaredZone"))
    want = ("ValidationError", f"Resource UndeclaredZone does not exist in stack {stack_id}")
    assert got == want, f"refusal {got!r}, expected {want!r}"

    rows = _resource_drifts(cf, stack_id)
    assert [r["LogicalResourceId"] for r in rows if r["LogicalResourceId"] != "Zone"] == [], (
        f"a drift row exists for an undeclared logical id: {rows!r}"
    )

    # The identical call naming the declared resource is answered with the zone's own drift.
    drift = cf.detect_stack_resource_drift(
        StackName=stack_id, LogicalResourceId="Zone")["StackResourceDrift"]
    got = (drift["LogicalResourceId"], drift["PhysicalResourceId"],
           drift["ResourceType"], drift["StackResourceDriftStatus"])
    assert got == ("Zone", zone_id, "AWS::Route53::HostedZone", "IN_SYNC"), (
        f"drift of the declared zone {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
