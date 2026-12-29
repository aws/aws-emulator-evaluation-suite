"""write-utilization-policy-raises-the-table-write-capacity."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

_NS = "dynamodb"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on every failure but the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget(ctx, cap: float) -> float:
    left = ctx.time_left()
    left = 900.0 if left is None else left
    return max(5.0, min(cap, left - 90.0))


def _settle(ctx, read, done, *, cap: float, what: str):
    """Re-read until ``done(value)`` holds; raise naming the last value when the deadline passes."""
    deadline = time.monotonic() + _budget(ctx, cap)
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held; last read {value!r}")
        time.sleep(2.0)


def _table_ready(ddb, name):
    t = ddb.describe_table(TableName=name)["Table"]
    if t["TableStatus"] != "ACTIVE":
        return None
    if any(g["IndexStatus"] != "ACTIVE" for g in t.get("GlobalSecondaryIndexes", [])):
        return None
    return t


def _drop_table(ddb, name):
    """Delete the table once no update holds it, then wait until DynamoDB reports it gone."""
    pause = 2.0
    for _ in range(10):
        try:
            ddb.delete_table(TableName=name)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceInUseException":
                raise
            time.sleep(pause)
            pause = min(pause * 2, 20.0)
    else:
        raise AssertionError(f"table {name!r} stayed in use through every delete attempt")
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 120})


def _targets(aas, resource_id):
    out = []
    for page in aas.get_paginator("describe_scalable_targets").paginate(
            ServiceNamespace=_NS, ResourceIds=[resource_id]):
        out.extend(page["ScalableTargets"])
    return out


def _activities(aas, resource_id, dim):
    out = []
    for page in aas.get_paginator("describe_scaling_activities").paginate(
            ServiceNamespace=_NS, ResourceId=resource_id, ScalableDimension=dim):
        out.extend(page["ScalingActivities"])
    return out


CHECK = "write-utilization-policy-raises-the-table-write-capacity"
GROUP = "table-scaling"
SERVICES = ["application-autoscaling", "dynamodb"]

_WCU = "dynamodb:table:WriteCapacityUnits"
_RCU = "dynamodb:table:ReadCapacityUnits"
_ROW = "w" * 900  # under 1 KB, so each put consumes one write unit


# timing:real-time — metric: 120 s https://docs.aws.amazon.com/autoscaling/application/userguide/application-auto-scaling-target-tracking.html
@tags("axis:happy-path", "cap:c4", "concern:data-plane", "plane:control", "plane:data", "dp:api",
      "timing:real-time")
def run(ctx) -> None:
    """Writes above a write-utilization policy's target make Application Auto Scaling raise the
    table's provisioned write capacity to MaxCapacity, which DynamoDB reports as a new increase.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/AutoScaling.html
    """
    ddb = ctx.client("dynamodb")
    aas = ctx.client("application-autoscaling")
    table = ctx.unique_name("sim2real-xsvc-wscale-")
    table_id = f"table/{table}"
    policy = ctx.unique_name("sim2real-xsvc-wscale-pol-")

    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PROVISIONED",
        ProvisionedThroughput={"ReadCapacityUnits": 1, "WriteCapacityUnits": 1},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_table(ddb, table))
    before = _settle(ctx, lambda: _table_ready(ddb, table), bool, cap=180,
                     what=f"table {table} ACTIVE")
    assert before["ProvisionedThroughput"]["WriteCapacityUnits"] == 1, (
        f"the new table started at {before['ProvisionedThroughput']!r}")
    assert "LastIncreaseDateTime" not in before["ProvisionedThroughput"], (
        f"a new table already reports an increase: {before['ProvisionedThroughput']!r}")

    aas.register_scalable_target(ServiceNamespace=_NS, ResourceId=table_id,
                                 ScalableDimension=_WCU, MinCapacity=1, MaxCapacity=2)
    ctx.on_cleanup(_teardown(lambda: aas.deregister_scalable_target(
        ServiceNamespace=_NS, ResourceId=table_id, ScalableDimension=_WCU),
        "ObjectNotFoundException"))
    aas.put_scaling_policy(
        PolicyName=policy, ServiceNamespace=_NS, ResourceId=table_id,
        ScalableDimension=_WCU, PolicyType="TargetTrackingScaling",
        TargetTrackingScalingPolicyConfiguration={
            "TargetValue": 20.0,
            "PredefinedMetricSpecification": {
                "PredefinedMetricType": "DynamoDBWriteCapacityUtilization"},
        },
    )
    ctx.on_cleanup(_teardown(lambda: aas.delete_scaling_policy(
        PolicyName=policy, ServiceNamespace=_NS, ResourceId=table_id,
        ScalableDimension=_WCU), "ObjectNotFoundException"))
    policies = aas.describe_scaling_policies(
        ServiceNamespace=_NS, ResourceId=table_id, ScalableDimension=_WCU)["ScalingPolicies"]
    shapes = [(p["PolicyName"], p["ScalableDimension"], p["PolicyType"]) for p in policies]
    assert shapes == [(policy, _WCU, "TargetTrackingScaling")], (
        f"the table's write dimension carries policies {shapes!r}")
    alarms = [a["AlarmName"] for a in policies[0]["Alarms"]]
    high = [a for a in alarms if a.startswith(f"TargetTracking-{table_id}-AlarmHigh-")]
    assert len(high) == 1, f"the policy's alarms {alarms!r} hold no single high-utilization alarm"

    # Fifteen one-unit puts every twenty seconds stay below the provisioned unit per second, yet
    # sit far above the 20% target, so the high alarm breaches with at most 30 batches sent.
    deadline = time.monotonic() + _budget(ctx, 600)
    batch = 0
    while True:
        tp = ddb.describe_table(TableName=table)["Table"]["ProvisionedThroughput"]
        if tp["WriteCapacityUnits"] == 2:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"write capacity never reached MaxCapacity 2; last {tp!r}")
        started = time.monotonic()
        batch += 1
        ddb.batch_write_item(RequestItems={table: [
            {"PutRequest": {"Item": {"pk": {"S": f"b{batch}-{n}"}, "v": {"S": _ROW}}}}
            for n in range(15)]})
        time.sleep(max(0.0, 20.0 - (time.monotonic() - started)))  # poll-interval: write pacing

    after = _settle(ctx, lambda: _table_ready(ddb, table), bool, cap=120,
                    what=f"table {table} ACTIVE after scaling")
    tp = after["ProvisionedThroughput"]
    assert (tp["ReadCapacityUnits"], tp["WriteCapacityUnits"]) == (1, 2), (
        f"after scaling the table's capacity is {tp!r}; only writes should have moved, to 2")
    assert "LastIncreaseDateTime" in tp, f"DynamoDB recorded no capacity increase: {tp!r}"
    assert tp["NumberOfDecreasesToday"] == 0, f"DynamoDB recorded a decrease: {tp!r}"

    target = _targets(aas, table_id)
    dims = [(t["ScalableDimension"], t["MinCapacity"], t["MaxCapacity"]) for t in target]
    assert dims == [(_WCU, 1, 2)], f"the table's scalable targets are {dims!r}"
    acts = _settle(ctx, lambda: [a for a in _activities(aas, table_id, _WCU)
                                 if a["StatusCode"] == "Successful"],
                   bool, cap=120, what="a successful write-capacity scaling activity")
    shapes = [(a["Cause"], a["Description"]) for a in acts]
    assert shapes == [(f"monitor alarm {high[0]} in state ALARM triggered policy {policy}",
                       "Setting write capacity units to 2.")], (
        f"the successful write-capacity activities are {shapes!r}; expected one raise to 2 "
        f"caused by the policy's high-utilization alarm")
    rcu_acts = _activities(aas, table_id, _RCU)
    assert rcu_acts == [], f"the unregistered read dimension shows activities: {rcu_acts!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
