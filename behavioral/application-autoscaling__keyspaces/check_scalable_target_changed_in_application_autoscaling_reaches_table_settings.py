"""scalable-target-changed-in-application-autoscaling-reaches-table-settings."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "scalable-target-changed-in-application-autoscaling-reaches-table-settings"
GROUP = "cross-service"
SERVICES = ["application-autoscaling", "keyspaces"]

_NS = "cassandra"
_RD = "cassandra:table:ReadCapacityUnits"
_WD = "cassandra:table:WriteCapacityUnits"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _cql_name(ctx, prefix: str) -> str:
    """Keyspaces names take letters, digits and underscores only."""
    return ctx.unique_name(prefix).replace("-", "_")[:48]


def _until(ctx, read, done, what: str, budget_s: float = 300.0):
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(budget_s, left - 120.0))
    last = None
    while True:
        last = read()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}; last read {last!r}")
        time.sleep(2.0)


def _table_status(ks, keyspace: str, table: str):
    try:
        return ks.get_table(keyspaceName=keyspace, tableName=table)["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _drop_table(ctx, ks, keyspace: str, table: str) -> None:
    try:
        ks.delete_table(keyspaceName=keyspace, tableName=table)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _until(ctx, lambda: _table_status(ks, keyspace, table), lambda s: s is None,
           f"table {table} to be deleted")


def _drop_alarms(cw, prefix: str) -> None:
    names = [a["AlarmName"] for page in cw.get_paginator("describe_alarms").paginate(
        AlarmNamePrefix=prefix) for a in page["MetricAlarms"]]
    if names:
        cw.delete_alarms(AlarmNames=names)


def _settings(ks, keyspace: str, table: str) -> dict:
    return ks.get_table_auto_scaling_settings(
        keyspaceName=keyspace, tableName=table)["autoScalingSpecification"]


def _shape(side: dict) -> tuple:
    policy = side.get("scalingPolicy", {}).get("targetTrackingScalingPolicyConfiguration", {})
    return (side.get("autoScalingDisabled"), side.get("minimumUnits"), side.get("maximumUnits"),
            policy.get("targetValue"))


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Bounds and a target value changed through Application Auto Scaling on a Keyspaces table's
    write dimension are what GetTableAutoScalingSettings then reports, and the read side keeps its own.

    Reference: https://docs.aws.amazon.com/keyspaces/latest/devguide/autoscaling.html
    """
    ks = ctx.client("keyspaces")
    aas = ctx.client("application-autoscaling")
    cw = ctx.client("cloudwatch")
    keyspace = _cql_name(ctx, "sim2real-xsvc-ks-")
    table = _cql_name(ctx, "sim2real-xsvc-tb-")
    resource_id = f"keyspace/{keyspace}/table/{table}"
    label = [{"key": "sim2real", "value": CHECK}]

    ks.create_keyspace(keyspaceName=keyspace, tags=label)
    ctx.on_cleanup(_teardown(lambda: ks.delete_keyspace(keyspaceName=keyspace),
                             "ResourceNotFoundException"))

    side = {"autoScalingDisabled": False, "minimumUnits": 1, "maximumUnits": 2,
            "scalingPolicy": {"targetTrackingScalingPolicyConfiguration": {"targetValue": 50.0}}}

    def create():
        try:
            ks.create_table(
                keyspaceName=keyspace, tableName=table,
                schemaDefinition={"allColumns": [{"name": "id", "type": "text"}],
                                  "partitionKeys": [{"name": "id"}]},
                capacitySpecification={"throughputMode": "PROVISIONED",
                                       "readCapacityUnits": 1, "writeCapacityUnits": 1},
                autoScalingSpecification={"writeCapacityAutoScaling": side,
                                          "readCapacityAutoScaling": side},
                tags=label)
            return True
        except ClientError as exc:
            # a keyspace just created can be unknown to CreateTable for a moment
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return False
            raise

    _until(ctx, create, bool, f"keyspace {keyspace} to accept CreateTable", budget_s=90.0)
    ctx.on_cleanup(lambda: _drop_table(ctx, ks, keyspace, table))
    ctx.on_cleanup(lambda: _drop_alarms(cw, f"TargetTracking-{resource_id}-"))
    for dim in (_RD, _WD):
        ctx.on_cleanup(_teardown(
            lambda d=dim: aas.deregister_scalable_target(
                ServiceNamespace=_NS, ResourceId=resource_id, ScalableDimension=d),
            "ObjectNotFoundException"))

    _until(ctx, lambda: _table_status(ks, keyspace, table), lambda s: s == "ACTIVE",
           f"table {table} to become ACTIVE")

    def write_policy():
        return [p for page in aas.get_paginator("describe_scaling_policies").paginate(
            ServiceNamespace=_NS, ResourceId=resource_id, ScalableDimension=_WD)
            for p in page["ScalingPolicies"]]

    policies = _until(ctx, write_policy, lambda ps: len(ps) == 1,
                      "one write scaling policy to be listed")
    policy = policies[0]
    assert policy["PolicyType"] == "TargetTrackingScaling", f"policy type {policy['PolicyType']!r}"

    aas.register_scalable_target(ServiceNamespace=_NS, ResourceId=resource_id,
                                 ScalableDimension=_WD, MinCapacity=1, MaxCapacity=3)
    config = dict(policy["TargetTrackingScalingPolicyConfiguration"])
    config["TargetValue"] = 75.0
    aas.put_scaling_policy(PolicyName=policy["PolicyName"], ServiceNamespace=_NS,
                           ResourceId=resource_id, ScalableDimension=_WD,
                           PolicyType="TargetTrackingScaling",
                           TargetTrackingScalingPolicyConfiguration=config)

    want_write = (False, 1, 3, 75.0)
    want_read = (False, 1, 2, 50.0)
    got = _until(ctx, lambda: _settings(ks, keyspace, table),
                 lambda s: _shape(s["writeCapacityAutoScaling"]) == want_write,
                 "the write settings to show the new bounds and target")
    read_side = _shape(got["readCapacityAutoScaling"])
    assert read_side == want_read, (
        f"read settings (disabled, min, max, target) are {read_side!r}, expected {want_read!r}")

    targets = {t["ScalableDimension"]: (t["MinCapacity"], t["MaxCapacity"])
               for t in aas.describe_scalable_targets(
                   ServiceNamespace=_NS, ResourceIds=[resource_id])["ScalableTargets"]}
    assert targets == {_RD: (1, 2), _WD: (1, 3)}, f"scalable targets are {targets!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
