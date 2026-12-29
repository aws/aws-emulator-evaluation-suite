"""asp-duplicate-plan-name-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "asp-duplicate-plan-name-rejected"
GROUP = "plan-identity"
SERVICES = ["autoscaling-plans"]

_NS = "dynamodb"
_READ = "dynamodb:table:ReadCapacityUnits"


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


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; an unexpected success raises, quoting it."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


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


def _deregister(aas, table: str) -> None:
    aas.deregister_scalable_target(
        ServiceNamespace=_NS, ResourceId=f"table/{table}", ScalableDimension=_READ)


def _settled(ctx, asp, name: str) -> dict:
    """Poll the plan until its status leaves the in-progress states; return the plan."""
    left = ctx.time_left()
    budget = 240.0 if left is None else max(5.0, min(240.0, left - 60.0))
    deadline = time.monotonic() + budget
    while True:
        plans = asp.describe_scaling_plans(ScalingPlanNames=[name])["ScalingPlans"]
        status = plans[0]["StatusCode"] if plans else None
        if status and not status.endswith("InProgress"):
            return plans[0]
        if time.monotonic() > deadline:
            raise AssertionError(f"plan {name!r} still in status {status!r} at the deadline")
        time.sleep(2)


def _instruction(table: str, target: float) -> dict:
    return {
        "ServiceNamespace": _NS,
        "ResourceId": f"table/{table}",
        "ScalableDimension": _READ,
        "MinCapacity": 1,
        "MaxCapacity": 2,
        "TargetTrackingConfigurations": [{
            "PredefinedScalingMetricSpecification": {
                "PredefinedScalingMetricType": "DynamoDBReadCapacityUtilization"},
            "TargetValue": target,
        }],
    }


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A second CreateScalingPlan reusing a live plan's name is refused with ValidationException,
    and the first plan keeps its source, instruction and creation time unchanged.
    """
    asp = ctx.client("autoscaling-plans")
    ddb = ctx.client("dynamodb")
    aas = ctx.client("application-autoscaling")

    table = ctx.unique_name("sim2real-behav-aspdup-")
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
    # The plan registers this target; a plan left in a failed state can leave it behind.
    ctx.on_cleanup(_teardown(lambda t=table: _deregister(aas, t), "ObjectNotFoundException"))

    plan = ctx.unique_name("sim2real-behav-aspdup-plan-")
    ctx.on_cleanup(lambda p=plan: _drop_plan(asp, p))
    first = asp.create_scaling_plan(
        ScalingPlanName=plan,
        ApplicationSource={"TagFilters": [{"Key": "sim2real-asp-src", "Values": [table]}]},
        ScalingInstructions=[_instruction(table, 50.0)],
    )
    assert first["ScalingPlanVersion"] == 1, f"first create answered {first!r}"
    before = _settled(ctx, asp, plan)
    assert before["StatusCode"] == "Active", (
        f"first plan settled in {before['StatusCode']!r}: {before.get('StatusMessage')!r}")

    other_source = ctx.unique_name("sim2real-behav-aspdup-src-")
    code, message = _refusal(lambda: asp.create_scaling_plan(
        ScalingPlanName=plan,
        ApplicationSource={"TagFilters": [{"Key": "sim2real-asp-src", "Values": [other_source]}]},
        ScalingInstructions=[_instruction(table, 70.0)],
    ))
    assert code == "ValidationException", f"duplicate name refused with {code!r}: {message!r}"
    assert message == f"A scaling plan with name {plan} already exists", (
        f"duplicate name refusal message was {message!r}")

    after = asp.describe_scaling_plans(ScalingPlanNames=[plan])["ScalingPlans"]
    assert len(after) == 1, f"the name lists {len(after)} plans after the refusal"
    kept = after[0]
    assert kept["ApplicationSource"] == before["ApplicationSource"], (
        f"application source changed to {kept['ApplicationSource']!r}")
    assert kept["CreationTime"] == before["CreationTime"], (
        f"creation time moved from {before['CreationTime']!r} to {kept['CreationTime']!r}")
    targets = [c["TargetValue"] for i in kept["ScalingInstructions"]
               for c in i["TargetTrackingConfigurations"]]
    assert targets == [50.0], f"the plan's target values became {targets!r}"
    assert kept["StatusCode"] == "Active", f"the plan is now in status {kept['StatusCode']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
