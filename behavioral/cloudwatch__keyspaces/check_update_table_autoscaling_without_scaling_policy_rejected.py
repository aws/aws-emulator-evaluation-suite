"""update-table-autoscaling-without-scaling-policy-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-table-autoscaling-without-scaling-policy-rejected"
GROUP = "autoscaling-alarms"
SERVICES = ["cloudwatch", "keyspaces"]

_TAG = [{"key": "sim2real", "value": CHECK}]
_TARGET_PCT = 70.0
_ALARM_WAIT_S = 240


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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but succeeded: {sorted(result)!r}")


def _wait_for(ctx, what: str, probe, budget_s: float):
    """Poll ``probe`` until it returns something truthy; raise naming ``what`` on timeout."""
    left = ctx.time_left()
    cap = budget_s if left is None else max(5.0, min(budget_s, left - 60))
    deadline = time.monotonic() + cap
    while True:
        got = probe()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: not observed in {cap:.0f}s")
        time.sleep(2)


def _keyspace_there(ks, keyspace: str) -> bool:
    try:
        ks.get_keyspace(keyspaceName=keyspace)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return False
        raise
    return True


def _ready(ks, keyspace: str, table: str) -> bool:
    try:
        return ks.get_table(keyspaceName=keyspace, tableName=table)["status"] == "ACTIVE"
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return False
        raise


def _table_alarms(cw, keyspace: str, table: str) -> list[dict]:
    """The account's metric alarms whose dimensions name this keyspace and table."""
    out = []
    for page in cw.get_paginator("describe_alarms").paginate(AlarmTypes=["MetricAlarm"]):
        for alarm in page["MetricAlarms"]:
            dims = {d["Name"]: d["Value"] for d in alarm.get("Dimensions", [])}
            if dims.get("Keyspace") == keyspace and dims.get("TableName") == table:
                out.append(alarm)
    return out


def _of(kind: str, alarms: list[dict]) -> list[dict]:
    return [a for a in alarms if f"{kind}CapacityUnits" in a["MetricName"]]


def _delete_keyspace(ctx, ks, keyspace: str) -> None:
    ks.delete_keyspace(keyspaceName=keyspace)
    _wait_for(ctx, f"keyspace {keyspace} deleted", lambda: not _keyspace_there(ks, keyspace), 300)


def _scaling_off(ctx, ks, cw, keyspace: str, table: str) -> None:
    """Turn off whichever dimension still scales and wait until no scaling alarm of the table is left."""
    if not _keyspace_there(ks, keyspace):
        return
    _wait_for(ctx, "table ACTIVE before cleanup", lambda: _ready(ks, keyspace, table), 300)
    on = ks.get_table_auto_scaling_settings(keyspaceName=keyspace, tableName=table)[
        "autoScalingSpecification"
    ]
    # Only a dimension whose scaling is on may be turned off; AWS refuses the flag on the others.
    spec = {
        dim: {"autoScalingDisabled": True}
        for dim in ("readCapacityAutoScaling", "writeCapacityAutoScaling")
        if not on.get(dim, {}).get("autoScalingDisabled", True)
    }
    if spec:
        ks.update_table(keyspaceName=keyspace, tableName=table, autoScalingSpecification=spec)
    _wait_for(ctx, "scaling alarms removed", lambda: not _table_alarms(cw, keyspace, table), 300)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:metrics", "plane:control")
def run(ctx) -> None:
    """UpdateTable refuses read auto scaling limits sent with no scaling policy, creating no alarm;
    with a 70% target policy the same settings create alarms whose upper bound is 70% of capacity.

    Reference: https://docs.aws.amazon.com/keyspaces/latest/devguide/autoscaling.html
    """
    ks = ctx.client("keyspaces")
    cw = ctx.client("cloudwatch")
    keyspace = ctx.unique_name("sim2real_xsvc_nopol_")
    table = "orders"

    ks.create_keyspace(keyspaceName=keyspace, tags=_TAG)
    ctx.on_cleanup(
        _teardown(lambda k=keyspace: _delete_keyspace(ctx, ks, k), "ResourceNotFoundException")
    )
    _wait_for(ctx, f"keyspace {keyspace} readable", lambda: _keyspace_there(ks, keyspace), 120)
    ks.create_table(
        keyspaceName=keyspace,
        tableName=table,
        schemaDefinition={
            "allColumns": [{"name": "order_id", "type": "text"}, {"name": "qty", "type": "int"}],
            "partitionKeys": [{"name": "order_id"}],
        },
        capacitySpecification={
            "throughputMode": "PROVISIONED",
            "readCapacityUnits": 1,
            "writeCapacityUnits": 1,
        },
        tags=_TAG,
    )
    ctx.on_cleanup(
        _teardown(
            lambda k=keyspace, t=table: _scaling_off(ctx, ks, cw, k, t),
            "ResourceNotFoundException",
        )
    )
    _wait_for(ctx, f"table {table} ACTIVE", lambda: _ready(ks, keyspace, table), 300)

    limits = {"autoScalingDisabled": False, "minimumUnits": 1, "maximumUnits": 2}
    policy = {"targetTrackingScalingPolicyConfiguration": {"targetValue": _TARGET_PCT}}

    got = _refusal(
        lambda: ks.update_table(
            keyspaceName=keyspace,
            tableName=table,
            autoScalingSpecification={"readCapacityAutoScaling": limits},
        )
    )
    assert got == (
        "ValidationException",
        "Need to first setup both scalable target and scaling policy for auto scaling settings",
    ), f"read limits with no scaling policy were answered {got!r}"
    read_off = ks.get_table_auto_scaling_settings(keyspaceName=keyspace, tableName=table)[
        "autoScalingSpecification"
    ]["readCapacityAutoScaling"]["autoScalingDisabled"]
    assert read_off is True, f"after the refusal read auto scaling disabled is {read_off!r}, expected True"

    # Control on the other dimension: its alarms arriving bounds when refused-read ones would have.
    ks.update_table(
        keyspaceName=keyspace,
        tableName=table,
        autoScalingSpecification={"writeCapacityAutoScaling": {**limits, "scalingPolicy": policy}},
    )
    _wait_for(ctx, "table ACTIVE after write scaling on", lambda: _ready(ks, keyspace, table), 300)
    alarms = _wait_for(
        ctx,
        "write scaling alarms",
        lambda: (lambda got: got if len(_of("Write", got)) >= 4 else None)(_table_alarms(cw, keyspace, table)),
        _ALARM_WAIT_S,
    )
    read_alarms = _of("Read", alarms)
    assert read_alarms == [], (
        f"the refused read settings left {len(read_alarms)} read alarm(s): "
        f"{sorted(a['MetricName'] for a in read_alarms)!r}"
    )
    upper = [
        a for a in alarms
        if a["MetricName"] == "ConsumedWriteCapacityUnits" and a["ComparisonOperator"] == "GreaterThanThreshold"
    ]
    expected = _TARGET_PCT / 100 * 1 * 60
    assert len(upper) == 1 and round(upper[0]["Threshold"], 6) == round(expected, 6), (
        f"upper write alarm thresholds {[a['Threshold'] for a in upper]!r}, expected one at {expected!r} "
        f"({_TARGET_PCT}% of 1 WCU over a minute)"
    )

    # The refused input fixed: the same read limits with the policy are accepted and alarmed.
    ks.update_table(
        keyspaceName=keyspace,
        tableName=table,
        autoScalingSpecification={"readCapacityAutoScaling": {**limits, "scalingPolicy": policy}},
    )
    _wait_for(ctx, "table ACTIVE after read scaling on", lambda: _ready(ks, keyspace, table), 300)
    read_alarms = _wait_for(
        ctx,
        "read scaling alarms once the policy is sent",
        lambda: (lambda got: got if len(got) >= 4 else None)(_of("Read", _table_alarms(cw, keyspace, table))),
        _ALARM_WAIT_S,
    )
    assert len(read_alarms) == 4, (
        f"expected 4 read alarms (an upper and lower pair on consumed and provisioned), found "
        f"{sorted((a['MetricName'], a['ComparisonOperator']) for a in read_alarms)!r}"
    )
    read_upper = [
        a for a in read_alarms
        if a["MetricName"] == "ConsumedReadCapacityUnits" and a["ComparisonOperator"] == "GreaterThanThreshold"
    ]
    assert len(read_upper) == 1 and round(read_upper[0]["Threshold"], 6) == round(expected, 6), (
        f"upper read alarm thresholds {[a['Threshold'] for a in read_upper]!r}, expected one at {expected!r} "
        f"({_TARGET_PCT}% of 1 RCU over a minute)"
    )
    read_target = ks.get_table_auto_scaling_settings(keyspaceName=keyspace, tableName=table)[
        "autoScalingSpecification"
    ]["readCapacityAutoScaling"]["scalingPolicy"]["targetTrackingScalingPolicyConfiguration"]["targetValue"]
    assert read_target == _TARGET_PCT, f"read target value reads {read_target!r}, expected {_TARGET_PCT!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
