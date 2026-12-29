"""workspaces-pool-policy-and-schedule-refused-without-a-registered-target."""
from __future__ import annotations

import hashlib
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "workspaces-pool-policy-and-schedule-refused-without-a-registered-target"
GROUP = "scaling-policies"
SERVICES = ["application-autoscaling"]

_NS = "workspaces"
_DIM = "workspaces:workspacespool:DesiredUserSessions"
_TABLE_NS = "dynamodb"
_TABLE_DIM = "dynamodb:table:ReadCapacityUnits"


def _denial(call) -> tuple:
    """Return the (code, message) pair ``call`` is refused with; raise if it is accepted."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was accepted with {answer!r}, expected a refusal")


def _gone_ok(undo, *codes: str):
    """Cleanup that runs ``undo`` and treats only the named not-found codes as already done."""
    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
    return go


def _drop_table(ddb, name: str) -> None:
    for attempt in range(6):
        try:
            ddb.delete_table(TableName=name)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceInUseException" or attempt == 5:
                raise
            time.sleep(2 ** attempt)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 40})


def _action_names(aas, ns: str, resource_id: str, dim: str) -> list:
    names = []
    for page in aas.get_paginator("describe_scheduled_actions").paginate(
            ServiceNamespace=ns, ResourceId=resource_id, ScalableDimension=dim):
        names.extend(a["ScheduledActionName"] for a in page["ScheduledActions"])
    return sorted(names)


def _policy_names(aas, ns: str, resource_id: str, dim: str) -> list:
    names = []
    for page in aas.get_paginator("describe_scaling_policies").paginate(
            ServiceNamespace=ns, ResourceId=resource_id, ScalableDimension=dim):
        names.extend(p["PolicyName"] for p in page["ScalingPolicies"])
    return sorted(names)


def _settled(ctx, read, want):
    """Re-read until ``read()`` equals ``want`` inside a bounded window; return the last read."""
    stop = time.monotonic() + 60.0
    left = ctx.time_left()
    if left is not None:
        stop = min(stop, time.monotonic() + max(5.0, left - 90.0))
    seen = read()
    while seen != want and time.monotonic() < stop:
        time.sleep(2)
        seen = read()
    return seen


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A target-tracking policy on the WorkSpaces sessions metric and a scheduled action on a
    workspacespool/<pool ID> holding no scalable target are refused with ObjectNotFoundException
    naming it, and neither lists; the same kinds of request on a registered table target list.

    Reference: https://docs.aws.amazon.com/workspaces/latest/adminguide/autoscaling.html
    """
    aas = ctx.client("application-autoscaling")
    ddb = ctx.client("dynamodb")

    seed = hashlib.sha256(ctx.unique_name("sim2real-wspolicy-").encode()).hexdigest()
    pool_target = f"workspacespool/wspool-{seed[:9]}"
    policy = ctx.unique_name("sim2real-wspolicy-")
    action = ctx.unique_name("sim2real-wsaction-")
    pool_tracking = {"TargetValue": 70.0, "PredefinedMetricSpecification": {
        "PredefinedMetricType": "WorkSpacesAverageUserSessionsCapacityUtilization"}}
    table_tracking = {"TargetValue": 70.0, "PredefinedMetricSpecification": {
        "PredefinedMetricType": "DynamoDBReadCapacityUtilization"}}
    window = {"MinCapacity": 1, "MaxCapacity": 2}

    absent = (
        f"No scalable target registered for service namespace: {_NS}, resource ID: "
        f"{pool_target}, scalable dimension: {_DIM}")
    ctx.on_cleanup(_gone_ok(lambda: aas.delete_scaling_policy(
        PolicyName=policy, ServiceNamespace=_NS, ResourceId=pool_target,
        ScalableDimension=_DIM), "ObjectNotFoundException"))
    ctx.on_cleanup(_gone_ok(lambda: aas.delete_scheduled_action(
        ScheduledActionName=action, ServiceNamespace=_NS, ResourceId=pool_target,
        ScalableDimension=_DIM), "ObjectNotFoundException"))
    got = _denial(lambda: aas.put_scaling_policy(
        PolicyName=policy, ServiceNamespace=_NS, ResourceId=pool_target, ScalableDimension=_DIM,
        PolicyType="TargetTrackingScaling",
        TargetTrackingScalingPolicyConfiguration=pool_tracking))
    assert got == ("ObjectNotFoundException", absent), (
        f"a target-tracking policy on the unregistered pool was refused as {got!r}")
    got = _denial(lambda: aas.put_scheduled_action(
        ServiceNamespace=_NS, ResourceId=pool_target, ScalableDimension=_DIM,
        ScheduledActionName=action, Schedule="cron(30 7 * * ? *)", ScalableTargetAction=window))
    assert got == ("ObjectNotFoundException", absent), (
        f"a scheduled action on the unregistered pool was refused as {got!r}")
    stored = (_policy_names(aas, _NS, pool_target, _DIM), _action_names(aas, _NS, pool_target, _DIM))
    assert stored == ([], []), f"the refused requests left (policies, actions) {stored!r}"

    # Control: the same policy type and action against a registered target are stored.
    table = ctx.unique_name("sim2real-wspolicy-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PROVISIONED",
        ProvisionedThroughput={"ReadCapacityUnits": 1, "WriteCapacityUnits": 1},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_table(ddb, table))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 40})
    table_target = f"table/{table}"
    ctx.on_cleanup(_gone_ok(lambda: aas.deregister_scalable_target(
        ServiceNamespace=_TABLE_NS, ResourceId=table_target, ScalableDimension=_TABLE_DIM),
        "ObjectNotFoundException"))
    aas.register_scalable_target(
        ServiceNamespace=_TABLE_NS, ResourceId=table_target, ScalableDimension=_TABLE_DIM,
        MinCapacity=1, MaxCapacity=2)

    ctx.on_cleanup(_gone_ok(lambda: aas.delete_scaling_policy(
        PolicyName=policy, ServiceNamespace=_TABLE_NS, ResourceId=table_target,
        ScalableDimension=_TABLE_DIM), "ObjectNotFoundException"))
    aas.put_scaling_policy(
        PolicyName=policy, ServiceNamespace=_TABLE_NS, ResourceId=table_target,
        ScalableDimension=_TABLE_DIM, PolicyType="TargetTrackingScaling",
        TargetTrackingScalingPolicyConfiguration=table_tracking)
    ctx.on_cleanup(_gone_ok(lambda: aas.delete_scheduled_action(
        ScheduledActionName=action, ServiceNamespace=_TABLE_NS, ResourceId=table_target,
        ScalableDimension=_TABLE_DIM), "ObjectNotFoundException"))
    aas.put_scheduled_action(
        ServiceNamespace=_TABLE_NS, ResourceId=table_target, ScalableDimension=_TABLE_DIM,
        ScheduledActionName=action, Schedule="cron(30 7 * * ? *)", ScalableTargetAction=window)

    want = ([policy], [action])
    seen = _settled(ctx, lambda: (_policy_names(aas, _TABLE_NS, table_target, _TABLE_DIM),
                                  _action_names(aas, _TABLE_NS, table_target, _TABLE_DIM)), want)
    assert seen == want, f"the registered table target holds (policies, actions) {seen!r}"
    still = (_policy_names(aas, _NS, pool_target, _DIM), _action_names(aas, _NS, pool_target, _DIM))
    assert still == ([], []), f"the unregistered pool now lists (policies, actions) {still!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
