"""asp-replace-external-policies-scoped-to-instructed-dimension."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "asp-replace-external-policies-scoped-to-instructed-dimension"
GROUP = "external-policy-handling"
SERVICES = ["autoscaling-plans"]

_NS = "dynamodb"
_READ = "dynamodb:table:ReadCapacityUnits"
_WRITE = "dynamodb:table:WriteCapacityUnits"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _cap(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 60.0))


def _drop_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150})


def _drop_plan(asp, name: str) -> None:
    """Delete the plan, waiting out a pending mutation, then poll until it no longer lists."""
    for attempt in range(8):
        try:
            asp.delete_scaling_plan(ScalingPlanName=name, ScalingPlanVersion=1)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ObjectNotFoundException":
                return
            if code != "ConcurrentUpdateException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 20))
    deadline = time.monotonic() + 240.0
    while asp.describe_scaling_plans(ScalingPlanNames=[name])["ScalingPlans"]:
        if time.monotonic() > deadline:
            raise AssertionError(f"scaling plan {name!r} still listed 240s after its delete")
        time.sleep(2)


def _plan_settled(ctx, asp, name: str) -> dict:
    """Poll the plan until its status leaves the in-progress states; return the plan."""
    deadline = time.monotonic() + _cap(ctx, 240.0)
    while True:
        plans = asp.describe_scaling_plans(ScalingPlanNames=[name])["ScalingPlans"]
        status = plans[0]["StatusCode"] if plans else None
        if status and not status.endswith("InProgress"):
            return plans[0]
        if time.monotonic() > deadline:
            raise AssertionError(f"plan {name!r} still in status {status!r} at the deadline")
        time.sleep(2)


def _until(ctx, fetch, ok):
    """Re-read ``fetch()`` until ``ok`` holds for it or the deadline passes; return the last read."""
    deadline = time.monotonic() + _cap(ctx, 90.0)
    while True:
        seen = fetch()
        if ok(seen) or time.monotonic() > deadline:
            return seen
        time.sleep(2)


def _policies(aas, table: str, dim: str) -> list:
    out, token = [], None
    while True:
        kw = {"NextToken": token} if token else {}
        page = aas.describe_scaling_policies(
            ServiceNamespace=_NS, ResourceId=f"table/{table}", ScalableDimension=dim, **kw)
        out.extend(page["ScalingPolicies"])
        token = page.get("NextToken")
        if not token:
            return out


def _tracking(metric: str, target: float) -> dict:
    return {
        "TargetValue": target,
        "PredefinedMetricSpecification": {"PredefinedMetricType": metric},
    }


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ReplaceExternalPolicies deletes the outside policy on the instructed dimension and installs
    the plan's own, while an outside policy on the table's other dimension is left untouched.
    """
    asp = ctx.client("autoscaling-plans")
    ddb = ctx.client("dynamodb")
    aas = ctx.client("application-autoscaling")

    table = ctx.unique_name("sim2real-behav-asprep-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        BillingMode="PROVISIONED",
        ProvisionedThroughput={"ReadCapacityUnits": 1, "WriteCapacityUnits": 1},
        Tags=[{"Key": "sim2real", "Value": CHECK}, {"Key": "sim2real-asp-src", "Value": table}],
    )
    ctx.on_cleanup(_teardown(lambda t=table: _drop_table(ddb, t), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 120})

    # Outside the plan: a scalable target and a tracking policy on each dimension.
    outside = {}
    for dim, metric in ((_READ, "DynamoDBReadCapacityUtilization"),
                        (_WRITE, "DynamoDBWriteCapacityUtilization")):
        aas.register_scalable_target(
            ServiceNamespace=_NS, ResourceId=f"table/{table}", ScalableDimension=dim,
            MinCapacity=1, MaxCapacity=1)
        ctx.on_cleanup(_teardown(
            lambda t=table, d=dim: aas.deregister_scalable_target(
                ServiceNamespace=_NS, ResourceId=f"table/{t}", ScalableDimension=d),
            "ObjectNotFoundException"))
        pname = ctx.unique_name("sim2real-behav-aspext-")
        aas.put_scaling_policy(
            PolicyName=pname, ServiceNamespace=_NS, ResourceId=f"table/{table}",
            ScalableDimension=dim, PolicyType="TargetTrackingScaling",
            TargetTrackingScalingPolicyConfiguration=_tracking(metric, 40.0))
        outside[dim] = pname

    plan = ctx.unique_name("sim2real-behav-asprep-plan-")
    ctx.on_cleanup(lambda p=plan: _drop_plan(asp, p))
    asp.create_scaling_plan(
        ScalingPlanName=plan,
        ApplicationSource={"TagFilters": [{"Key": "sim2real-asp-src", "Values": [table]}]},
        ScalingInstructions=[{
            "ServiceNamespace": _NS,
            "ResourceId": f"table/{table}",
            "ScalableDimension": _READ,
            "MinCapacity": 1,
            "MaxCapacity": 2,
            "ScalingPolicyUpdateBehavior": "ReplaceExternalPolicies",
            "TargetTrackingConfigurations": [{
                "PredefinedScalingMetricSpecification": {
                    "PredefinedScalingMetricType": "DynamoDBReadCapacityUtilization"},
                "TargetValue": 65.0,
            }],
        }],
    )
    settled = _plan_settled(ctx, asp, plan)
    assert settled["StatusCode"] == "Active", (
        f"plan settled in {settled['StatusCode']!r}: {settled.get('StatusMessage')!r}")

    def plan_policy_names():
        resources = asp.describe_scaling_plan_resources(
            ScalingPlanName=plan, ScalingPlanVersion=1)["ScalingPlanResources"]
        return sorted(p["PolicyName"] for r in resources for p in r.get("ScalingPolicies", []))

    plan_policies = _until(ctx, plan_policy_names, lambda names: len(names) == 1)
    assert len(plan_policies) == 1, f"plan reports policies {plan_policies!r}"
    assert outside[_READ] not in plan_policies, (
        "the plan reports the outside read policy as its own instead of installing a new one")

    read_now = _until(ctx, lambda: _policies(aas, table, _READ),
                      lambda ps: sorted(p["PolicyName"] for p in ps) == plan_policies)
    read_names = sorted(p["PolicyName"] for p in read_now)
    assert read_names == plan_policies, (
        f"read dimension holds {read_names!r}; expected only the plan's {plan_policies!r}")
    assert outside[_READ] not in read_names, (
        "the outside read policy is still attached to the read dimension")
    read_target = read_now[0]["TargetTrackingScalingPolicyConfiguration"]["TargetValue"]
    assert read_target == 65.0, f"plan policy target value is {read_target!r}"

    write_now = _policies(aas, table, _WRITE)
    write_view = [(p["PolicyName"],
                   p["TargetTrackingScalingPolicyConfiguration"]["TargetValue"]) for p in write_now]
    assert write_view == [(outside[_WRITE], 40.0)], (
        f"write dimension policies became {write_view!r}; the outside policy should be untouched")

    want_bounds = [(_READ, 1, 2), (_WRITE, 1, 1)]
    targets = _until(
        ctx,
        lambda: aas.describe_scalable_targets(
            ServiceNamespace=_NS, ResourceIds=[f"table/{table}"])["ScalableTargets"],
        lambda ts: sorted((t["ScalableDimension"], t["MinCapacity"], t["MaxCapacity"])
                          for t in ts) == want_bounds)
    bounds = sorted((t["ScalableDimension"], t["MinCapacity"], t["MaxCapacity"]) for t in targets)
    assert bounds == want_bounds, f"scalable targets read back as {bounds!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
