"""deploy-scaling-plan-round-trip-update-and-stack-delete."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-scaling-plan-round-trip-update-and-stack-delete"
GROUP = "deploy"
SERVICES = ["autoscaling-plans", "cloudformation"]

# CloudFormation helpers

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per-stack delete deadline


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


def expect_error(fn, code, message, undo=None, names=()):
    """Assert ``fn()`` raises exactly ``(code, message)``, each of ``names`` read as ``<name>``.

    On an unexpected success ``undo(result)`` registers the cleanup before the failure is raised.
    """
    try:
        result = fn()
    except ClientError as exc:
        text = exc.response["Error"].get("Message") or ""
        for run_name in sorted(names, key=len, reverse=True):
            text = text.replace(run_name, "<name>")
        got = (exc.response["Error"].get("Code"), text)
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


# ---- Check-specific: the template, then run(). ----

_DIMENSION = "dynamodb:table:ReadCapacityUnits"
_METRIC = "DynamoDBReadCapacityUtilization"
_SETTLED = frozenset({"Active", "ActiveWithProblems", "CreationFailed", "UpdateFailed"})


def _plan_template(table_name, max_capacity, target_value):
    """A provisioned table and a scaling plan sourced from this stack that tracks its reads."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "ReadsTable": {"Type": "AWS::DynamoDB::Table", "Properties": {
                "TableName": table_name,
                "BillingMode": "PROVISIONED",
                "AttributeDefinitions": [{"AttributeName": "id", "AttributeType": "S"}],
                "KeySchema": [{"AttributeName": "id", "KeyType": "HASH"}],
                "ProvisionedThroughput": {"ReadCapacityUnits": 2, "WriteCapacityUnits": 1},
            }},
            "ReadsPlan": {"Type": "AWS::AutoScalingPlans::ScalingPlan", "Properties": {
                "ApplicationSource": {"CloudFormationStackARN": {"Ref": "AWS::StackId"}},
                "ScalingInstructions": [{
                    "ServiceNamespace": "dynamodb",
                    "ResourceId": {"Fn::Sub": "table/${ReadsTable}"},
                    "ScalableDimension": _DIMENSION,
                    "MinCapacity": 2,
                    "MaxCapacity": max_capacity,
                    "TargetTrackingConfigurations": [{
                        "PredefinedScalingMetricSpecification": {
                            "PredefinedScalingMetricType": _METRIC},
                        "TargetValue": target_value,
                    }],
                }],
            }},
        },
        "Outputs": {
            "PlanRef": {"Value": {"Ref": "ReadsPlan"}},
            "PlanArn": {"Value": {"Fn::GetAtt": ["ReadsPlan", "ScalingPlanArn"]}},
            "PlanName": {"Value": {"Fn::GetAtt": ["ReadsPlan", "ScalingPlanName"]}},
            "PlanVersion": {"Value": {"Fn::GetAtt": ["ReadsPlan", "ScalingPlanVersion"]}},
        },
    })


def _plans_from_stack(asp, stack_id):
    """Every plan whose application source is this stack (a list keyed by source, not by name)."""
    return paginate(asp, "describe_scaling_plans", "ScalingPlans",
                    ApplicationSources=[{"CloudFormationStackARN": stack_id}])


def _plan_named(asp, name):
    return paginate(asp, "describe_scaling_plans", "ScalingPlans", ScalingPlanNames=[name])


def _table_target(aas, resource_id):
    return paginate(aas, "describe_scalable_targets", "ScalableTargets",
                    ServiceNamespace="dynamodb", ResourceIds=[resource_id],
                    ScalableDimension=_DIMENSION)


def _table_policies(aas, resource_id):
    return paginate(aas, "describe_scaling_policies", "ScalingPolicies",
                    ServiceNamespace="dynamodb", ResourceId=resource_id,
                    ScalableDimension=_DIMENSION)


def _instruction_view(instruction):
    """The templated members of one returned scaling instruction."""
    tracking = instruction["TargetTrackingConfigurations"]
    return {
        "ServiceNamespace": instruction["ServiceNamespace"],
        "ResourceId": instruction["ResourceId"],
        "ScalableDimension": instruction["ScalableDimension"],
        "MinCapacity": instruction["MinCapacity"],
        "MaxCapacity": instruction["MaxCapacity"],
        "Tracking": [(t["PredefinedScalingMetricSpecification"]["PredefinedScalingMetricType"],
                      t["TargetValue"]) for t in tracking],
    }


def _assert_applied(aas, resource_id, max_capacity, target_value, phase):
    """The plan's instruction is in force on the table: its target bounds and its one policy."""
    targets = until(lambda: _table_target(aas, resource_id),
                    lambda r: len(r) == 1 and r[0]["MaxCapacity"] == max_capacity)
    bounds = (targets[0]["MinCapacity"], targets[0]["MaxCapacity"])
    assert bounds == (2, max_capacity), (
        f"{phase}: scalable target bounds {bounds!r}, expected {(2, max_capacity)!r}")
    policies = until(
        lambda: _table_policies(aas, resource_id),
        lambda r: [p.get("TargetTrackingScalingPolicyConfiguration", {}).get("TargetValue")
                   for p in r] == [target_value])
    got = [{"type": p["PolicyType"],
            "metric": p["TargetTrackingScalingPolicyConfiguration"][
                "PredefinedMetricSpecification"]["PredefinedMetricType"]} for p in policies]
    assert got == [{"type": "TargetTrackingScaling", "metric": _METRIC}], (
        f"{phase}: table policies {got!r}, expected one {_METRIC} target-tracking policy")


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:deploy", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A CloudFormation scaling plan reads back through Auto Scaling Plans and drives its table.

    Ref, GetAtt and every property match the plan, an in-place update changes the same plan, and
    deleting the stack removes the plan and the scaling it applied.
    """
    cf = ctx.client("cloudformation")
    asp = ctx.client("autoscaling-plans")
    aas = ctx.client("application-autoscaling")
    stack = ctx.unique_name("sim2real-cfnasp-rt-")
    table = ctx.unique_name("sim2real-cfnasp-rt-tbl-")
    resource_id = f"table/{table}"

    stack_id = create_stack(ctx, cf, stack, _plan_template(table, 6, 60.0))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    name = out["PlanName"]
    arn = (f"arn:{partition}:autoscaling-plans:{ctx.region}:{ctx.account}:scalingPlan:"
           f"scalingPlanName/{name}:scalingPlanVersion/1")
    assert (out["PlanRef"], out["PlanArn"], out["PlanVersion"]) == (arn, arn, "1"), (
        f"Ref {out['PlanRef']!r}, GetAtt ScalingPlanArn {out['PlanArn']!r}, GetAtt "
        f"ScalingPlanVersion {out['PlanVersion']!r}; expected {arn!r} twice and '1'"
    )
    physical = cf.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="ReadsPlan"
    )["StackResourceDetail"]["PhysicalResourceId"]
    assert physical == out["PlanRef"], "the plan's physical id differs from its Ref"

    # Ref against an independent list: the plans whose application source is this stack.
    listed = until(lambda: _plans_from_stack(asp, stack_id),
                   lambda r: len(r) == 1 and r[0]["StatusCode"] in _SETTLED)
    got_ids = [(p["ScalingPlanName"], p["ScalingPlanVersion"]) for p in listed]
    assert got_ids == [(name, 1)], (
        f"plans sourced from the stack {got_ids!r}, expected the GetAtt name at version 1"
    )
    plan = listed[0]
    assert plan["StatusCode"] == "Active", (
        f"plan settled {plan['StatusCode']!r}: {plan.get('StatusMessage')!r}"
    )
    # The service answers an unset TagFilters as an empty list.
    source = plan["ApplicationSource"]
    assert source == {"CloudFormationStackARN": stack_id, "TagFilters": []}, (
        f"ApplicationSource {source!r}, expected only this stack's id"
    )
    want = {"ServiceNamespace": "dynamodb", "ResourceId": resource_id,
            "ScalableDimension": _DIMENSION, "MinCapacity": 2, "MaxCapacity": 6,
            "Tracking": [(_METRIC, 60.0)]}
    views = [_instruction_view(i) for i in plan["ScalingInstructions"]]
    assert views == [want], f"instructions {views!r}, expected {[want]!r}"
    _assert_applied(aas, resource_id, 6, 60.0, "after create")

    # In-place update: the same plan name and version carry the new bound and target.
    cf.update_stack(StackName=stack_id, TemplateBody=_plan_template(table, 8, 45.0))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", (
        f"update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    assert stack_outputs(cf, stack_id)["PlanRef"] == arn, "the update replaced the plan"
    updated = until(lambda: _plan_named(asp, name),
                    lambda r: len(r) == 1 and r[0]["StatusCode"] in _SETTLED
                    and r[0]["ScalingInstructions"][0]["MaxCapacity"] == 8)
    assert updated[0]["StatusCode"] == "Active", (
        f"updated plan settled {updated[0]['StatusCode']!r}: {updated[0].get('StatusMessage')!r}"
    )
    want_updated = dict(want, MaxCapacity=8, Tracking=[(_METRIC, 45.0)])
    views = [_instruction_view(i) for i in updated[0]["ScalingInstructions"]]
    assert views == [want_updated], f"updated instructions {views!r}, expected {[want_updated]!r}"
    assert updated[0]["CreationTime"] == plan["CreationTime"], (
        "the updated plan reports a new CreationTime, so it is not the same plan"
    )
    _assert_applied(aas, resource_id, 8, 45.0, "after update")

    delete_stack(cf, stack_id)
    gone = until(lambda: _plan_named(asp, name), lambda r: r == [])
    assert gone == [], f"the deleted plan still reads {gone!r}"
    assert _plans_from_stack(asp, stack_id) == [], "a plan is still sourced from the stack"
    left = until(lambda: _table_target(aas, resource_id), lambda r: r == [])
    assert left == [], f"the table's scalable target outlived the plan: {left!r}"
    # The message names the generated plan name; it is masked so the stable text is graded.
    assert name, "GetAtt ScalingPlanName is empty"
    not_found = ("ObjectNotFoundException",
                 "No scaling plan found for scaling plan name: <name>, version: 1")
    expect_error(
        lambda: asp.delete_scaling_plan(ScalingPlanName=name, ScalingPlanVersion=1), *not_found,
        names=(name,),
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
