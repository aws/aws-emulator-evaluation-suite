"""deploy-scalable-target-min-capacity-above-max-capacity-rejected-and-rolled-back."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags

CHECK = "deploy-scalable-target-min-capacity-above-max-capacity-rejected-and-rolled-back"
GROUP = "deploy"
SERVICES = ["application-autoscaling", "cloudformation"]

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


_NS = "dynamodb"
_DIM = "dynamodb:table:ReadCapacityUnits"
_SERVICE_MESSAGE = "Maximum capacity cannot be less than minimum capacity"
# The handler wraps the service message; the request details after it are optional and masked.
_REASON = re.compile(
    r'^Resource handler returned message: "' + re.escape(_SERVICE_MESSAGE)
    + r"(?: \(Service: ApplicationAutoScaling, Status Code: 400, Request ID: [0-9a-f-]{36}\))?"
    + r"(?: \(SDK Attempt Count: \d+\))?"
    + r'" \(RequestToken: [0-9a-f-]{36}, HandlerErrorCode: InvalidRequest\)$'
)


def _wait_s(ctx, reserve_s=120.0, floor_s=60.0):
    """The seconds a stack wait may take: what the run has left less a reserve, never below a floor."""
    left = ctx.time_left()
    return floor_s if left is None else max(floor_s, left - reserve_s)


def _template(table, low):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Table": {"Type": "AWS::DynamoDB::Table", "Properties": {
                "TableName": table,
                "AttributeDefinitions": [{"AttributeName": "id", "AttributeType": "S"}],
                "KeySchema": [{"AttributeName": "id", "KeyType": "HASH"}],
                "ProvisionedThroughput": {"ReadCapacityUnits": 10, "WriteCapacityUnits": 1},
            }},
            "Target": {"Type": "AWS::ApplicationAutoScaling::ScalableTarget", "Properties": {
                "ServiceNamespace": _NS,
                "ScalableDimension": _DIM,
                "ResourceId": {"Fn::Join": ["/", ["table", {"Ref": "Table"}]]},
                "MinCapacity": low,
                "MaxCapacity": 10,
            }},
        },
    })


def _targets(aas, table):
    rows = paginate(aas, "describe_scalable_targets", "ScalableTargets", ServiceNamespace=_NS,
                    ResourceIds=[f"table/{table}"], ScalableDimension=_DIM)
    return [(t["ResourceId"], t["MinCapacity"], t["MaxCapacity"]) for t in rows]


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A ScalableTarget with MinCapacity 11 above MaxCapacity 10 is refused and the stack rolls back
    with nothing registered; MinCapacity equal to MaxCapacity (10) deploys and registers.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-applicationautoscaling-scalabletarget.html
    """
    cf = ctx.client("cloudformation")
    aas = ctx.client("application-autoscaling")
    good = ctx.unique_name("sim2real-aasmin-")
    bad = ctx.unique_name("sim2real-aasmax-")

    good_id = create_stack(ctx, cf, ctx.unique_name("sim2real-aasmin-stack-"),
                           _template(good, 10))
    status = wait_stack(cf, good_id, timeout_s=_wait_s(ctx))
    assert status == "CREATE_COMPLETE", (
        f"control stack ended {status!r}: {decisive_rows(stack_events(cf, good_id))!r}"
    )
    listed = until(lambda: _targets(aas, good), bool)
    assert listed == [(f"table/{good}", 10, 10)], f"control target reads {listed!r}"

    bad_id = create_stack(ctx, cf, ctx.unique_name("sim2real-aasmax-stack-"), _template(bad, 11))
    status = wait_stack(cf, bad_id, timeout_s=_wait_s(ctx))
    assert status == "ROLLBACK_COMPLETE", f"stack with MinCapacity above MaxCapacity ended {status!r}"
    events = stack_events(cf, bad_id)
    rows = decisive_rows(events, "Target")
    assert rows == [("Target", "CREATE_FAILED"), ("Target", "DELETE_COMPLETE")], (
        f"scalable target resource rows {rows!r}"
    )
    reason = failed_reason(events, "Target")
    assert _REASON.fullmatch(reason or ""), f"CREATE_FAILED reason {reason!r}"
    assert _targets(aas, bad) == [], "a target is registered for the refused stack's table"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
