"""deploy-scalable-target-tags-reach-the-target-and-a-tag-value-update-retags-it-in-place."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-scalable-target-tags-reach-the-target-and-a-tag-value-update-retags-it-in-place"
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


def expect_error(fn, code, message, undo=None):
    """Assert ``fn()`` raises exactly ``(code, message)``.

    On an unexpected success ``undo(result)`` registers the cleanup before the failure is raised.
    """
    try:
        result = fn()
    except ClientError as exc:
        got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


_NS = "dynamodb"
_DIM = "dynamodb:table:ReadCapacityUnits"
_GONE = ("ResourceNotFoundException", "Scalable Target not found")


def _wait_s(ctx, reserve_s=120.0, floor_s=60.0):
    """The seconds a stack wait may take: what the run has left less a reserve, never below a floor."""
    left = ctx.time_left()
    return floor_s if left is None else max(floor_s, left - reserve_s)


def _template(table, env):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            # Read capacity starts inside [Min, Max], so registering starts no scaling activity.
            "Table": {"Type": "AWS::DynamoDB::Table", "Properties": {
                "TableName": table,
                "AttributeDefinitions": [{"AttributeName": "pk", "AttributeType": "S"}],
                "KeySchema": [{"AttributeName": "pk", "KeyType": "HASH"}],
                "ProvisionedThroughput": {"ReadCapacityUnits": 5, "WriteCapacityUnits": 1},
            }},
            "Target": {"Type": "AWS::ApplicationAutoScaling::ScalableTarget", "Properties": {
                "ServiceNamespace": _NS,
                "ScalableDimension": _DIM,
                "ResourceId": {"Fn::Sub": "table/${Table}"},
                "MinCapacity": 5,
                "MaxCapacity": 10,
                "Tags": [{"Key": "Environment", "Value": env}],
            }},
        },
        "Outputs": {"TargetRef": {"Value": {"Ref": "Target"}}},
    })


def _targets(aas, table):
    rows = paginate(aas, "describe_scalable_targets", "ScalableTargets", ServiceNamespace=_NS,
                    ResourceIds=[f"table/{table}"], ScalableDimension=_DIM)
    return [(t["ResourceId"], t["MinCapacity"], t["MaxCapacity"], t["ScalableTargetARN"])
            for t in rows]


def _user_tags(tag_map):
    """The tags not reserved for AWS (``aws:`` keys are CloudFormation's system tags)."""
    return {k: v for k, v in tag_map.items() if not k.startswith("aws:")}


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A ScalableTarget's template Tags reach Application Auto Scaling at create, and an update that
    changes only the tag value retags the same target in place (same ScalableTargetARN).

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-applicationautoscaling-scalabletarget.html
    """
    cf = ctx.client("cloudformation")
    aas = ctx.client("application-autoscaling")
    table = ctx.unique_name("sim2real-aastag-")
    stack = ctx.unique_name("sim2real-aastag-stack-")

    stack_id = create_stack(ctx, cf, stack, _template(table, "test"))
    status = wait_stack(cf, stack_id, timeout_s=_wait_s(ctx))
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    targets = until(lambda: _targets(aas, table), bool)
    assert len(targets) == 1, f"DescribeScalableTargets found {targets!r}"
    resource_id, low, high, arn = targets[0]
    assert (resource_id, low, high) == (f"table/{table}", 5, 10), f"target reads {targets[0]!r}"
    partition = stack_id.split(":")[1]
    assert re.fullmatch(
        rf"arn:{partition}:application-autoscaling:{re.escape(ctx.region)}:{ctx.account}:"
        r"scalable-target/[0-9a-z]+", arn
    ), f"ScalableTargetARN has an unexpected form: {arn!r}"
    tags_before = aas.list_tags_for_resource(ResourceARN=arn)["Tags"]
    assert _user_tags(tags_before) == {"Environment": "test", "sim2real": stack}, (
        f"ListTagsForResource returned {tags_before!r}"
    )

    cf.update_stack(StackName=stack_id, TemplateBody=_template(table, "staging"))
    status = wait_stack(cf, stack_id, timeout_s=_wait_s(ctx))
    assert status == "UPDATE_COMPLETE", (
        f"tag-only update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    after = until(lambda: aas.list_tags_for_resource(ResourceARN=arn)["Tags"],
                  lambda t: t.get("Environment") != "test")
    assert _user_tags(after) == {"Environment": "staging", "sim2real": stack}, (
        f"after the update the same ARN lists {after!r}"
    )
    targets_after = _targets(aas, table)
    assert targets_after == [(f"table/{table}", 5, 10, arn)], (
        f"the target was replaced or changed by a tag-only update: {targets_after!r}"
    )

    delete_stack(cf, stack_id)
    expect_error(lambda: aas.list_tags_for_resource(ResourceARN=arn), *_GONE)
    assert _targets(aas, table) == [], "the deleted stack's scalable target is still registered"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
