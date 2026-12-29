"""target-tracking-policy-creates-consumed-and-provisioned-alarm-pairs."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "target-tracking-policy-creates-consumed-and-provisioned-alarm-pairs"
GROUP = "autoscaling-alarms"
SERVICES = ["cloudwatch", "keyspaces"]

_TAG = [{"key": "sim2real", "value": CHECK}]
_TARGET_PCT = 50.0
_UNITS = 1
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


def _until(ctx, what: str, probe, budget_s: float):
    """Poll ``probe`` until it returns something truthy, raising naming ``what`` on timeout."""
    left = ctx.time_left()
    cap = budget_s if left is None else max(5.0, min(budget_s, left - 60))
    deadline = time.monotonic() + cap
    while True:
        got = probe()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: not reached within {cap:.0f}s")
        time.sleep(2)


def _keyspace_exists(ks, keyspace: str) -> bool:
    try:
        ks.get_keyspace(keyspaceName=keyspace)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return False
        raise
    return True


def _table_active(ks, keyspace: str, table: str) -> bool:
    try:
        return ks.get_table(keyspaceName=keyspace, tableName=table)["status"] == "ACTIVE"
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return False
        raise


def _alarms_for(cw, keyspace: str, table: str) -> list[dict]:
    """Every metric alarm in the account whose dimensions name this keyspace and table."""
    mine = []
    for page in cw.get_paginator("describe_alarms").paginate(AlarmTypes=["MetricAlarm"]):
        for alarm in page["MetricAlarms"]:
            dims = {d["Name"]: d["Value"] for d in alarm.get("Dimensions", [])}
            if dims.get("Keyspace") == keyspace and dims.get("TableName") == table:
                mine.append(alarm)
    return mine


def _drop_keyspace(ctx, ks, keyspace: str) -> None:
    ks.delete_keyspace(keyspaceName=keyspace)
    _until(ctx, f"keyspace {keyspace} gone", lambda: not _keyspace_exists(ks, keyspace), 300)


def _scaling_off(ctx, ks, cw, keyspace: str, table: str) -> None:
    """Switch off whichever dimension still scales, then wait until its alarms are deleted."""
    if not _keyspace_exists(ks, keyspace):
        return
    _until(ctx, f"table {table} ACTIVE before cleanup", lambda: _table_active(ks, keyspace, table), 300)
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
    try:
        _until(ctx, "scaling alarms deleted", lambda: not _alarms_for(cw, keyspace, table), 180)
    except AssertionError:
        # Scaling is off, so an alarm still naming this table watches nothing; remove it by name.
        names = [a["AlarmName"] for a in _alarms_for(cw, keyspace, table)]
        if names:
            cw.delete_alarms(AlarmNames=names)
        _until(ctx, "leftover scaling alarms deleted", lambda: not _alarms_for(cw, keyspace, table), 120)


@tags("axis:happy-path", "cap:c2", "concern:metrics", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A table's target tracking policy makes Keyspaces create, per scaled dimension, a high/low alarm
    pair on consumed capacity at the target utilization and a pair on provisioned capacity.

    Reference: https://docs.aws.amazon.com/keyspaces/latest/devguide/autoscaling.html
    """
    ks = ctx.client("keyspaces")
    cw = ctx.client("cloudwatch")
    keyspace = ctx.unique_name("sim2real_xsvc_pairs_")
    table = "meter"

    ks.create_keyspace(keyspaceName=keyspace, tags=_TAG)
    ctx.on_cleanup(
        _teardown(lambda k=keyspace: _drop_keyspace(ctx, ks, k), "ResourceNotFoundException")
    )
    _until(ctx, f"keyspace {keyspace} readable", lambda: _keyspace_exists(ks, keyspace), 120)

    scaling = {
        "autoScalingDisabled": False,
        "minimumUnits": _UNITS,
        "maximumUnits": _UNITS + 1,
        "scalingPolicy": {"targetTrackingScalingPolicyConfiguration": {"targetValue": _TARGET_PCT}},
    }
    created = ks.create_table(
        keyspaceName=keyspace,
        tableName=table,
        schemaDefinition={
            "allColumns": [{"name": "id", "type": "text"}, {"name": "v", "type": "int"}],
            "partitionKeys": [{"name": "id"}],
        },
        capacitySpecification={
            "throughputMode": "PROVISIONED",
            "readCapacityUnits": _UNITS,
            "writeCapacityUnits": _UNITS,
        },
        autoScalingSpecification={
            "readCapacityAutoScaling": scaling,
            "writeCapacityAutoScaling": scaling,
        },
        tags=_TAG,
    )
    ctx.on_cleanup(
        _teardown(
            lambda k=keyspace, t=table: _scaling_off(ctx, ks, cw, k, t),
            "ResourceNotFoundException",
        )
    )
    table_arn = created["resourceArn"]
    arn_match = re.fullmatch(
        rf"arn:([^:]+):cassandra:{re.escape(ctx.region)}:{re.escape(ctx.account)}"
        rf":/keyspace/{re.escape(keyspace)}/table/{re.escape(table)}",
        table_arn,
    )
    assert arn_match, (
        f"CreateTable returned an ARN that is not this Region, account, keyspace and table "
        f"({len(table_arn)} chars)"
    )
    partition = arn_match.group(1)
    _until(ctx, f"table {table} ACTIVE", lambda: _table_active(ks, keyspace, table), 300)

    alarms = _until(
        ctx,
        "eight scaling alarms on the table",
        lambda: (lambda got: got if len(got) >= 8 else None)(_alarms_for(cw, keyspace, table)),
        _ALARM_WAIT_S,
    )
    assert len(alarms) == 8, (
        f"expected 8 alarms (two pairs per scaled dimension), found {len(alarms)}: "
        f"{sorted((a['MetricName'], a['ComparisonOperator']) for a in alarms)!r}"
    )
    policy_prefix = f"arn:{partition}:autoscaling:{ctx.region}:{ctx.account}:scalingPolicy:"
    high_threshold = _TARGET_PCT / 100 * _UNITS * 60
    actions_by_dimension = {}
    for kind in ("Read", "Write"):
        for metric in (f"Consumed{kind}CapacityUnits", f"Provisioned{kind}CapacityUnits"):
            pair = [a for a in alarms if a["MetricName"] == metric]
            ops = sorted(a["ComparisonOperator"] for a in pair)
            assert ops == ["GreaterThanThreshold", "LessThanThreshold"], (
                f"{metric}: expected one upper and one lower alarm, got {ops!r}"
            )
            for a in pair:
                dims = {d["Name"]: d["Value"] for d in a["Dimensions"]}
                assert a["Namespace"] == "AWS/Cassandra" and dims == {
                    "Keyspace": keyspace,
                    "TableName": table,
                }, f"{metric} alarm watches {a['Namespace']!r} {sorted(dims)!r}"
        consumed = {
            a["ComparisonOperator"]: a for a in alarms if a["MetricName"] == f"Consumed{kind}CapacityUnits"
        }
        high = consumed["GreaterThanThreshold"]
        assert (high["Statistic"], high["Period"]) == ("Sum", 60), (
            f"{kind} upper alarm reads {high['Statistic']!r} over {high['Period']!r}s, expected Sum over 60s"
        )
        assert round(high["Threshold"], 6) == round(high_threshold, 6), (
            f"{kind} upper alarm threshold {high['Threshold']!r}, expected {high_threshold!r} "
            f"({_TARGET_PCT}% of {_UNITS} unit(s) over a minute)"
        )
        low = consumed["LessThanThreshold"]
        assert low["Threshold"] < high["Threshold"], (
            f"{kind} lower alarm threshold {low['Threshold']!r} is not below the upper {high['Threshold']!r}"
        )
        for a in alarms:
            if a["MetricName"] == f"Provisioned{kind}CapacityUnits":
                assert a["Threshold"] == float(_UNITS), (
                    f"{kind} provisioned alarm threshold {a['Threshold']!r}, expected the provisioned {_UNITS}"
                )
        actions = {
            arn for a in alarms if kind in a["MetricName"] for arn in a["AlarmActions"]
        }
        assert len(actions) == 1 and next(iter(actions)).startswith(policy_prefix), (
            f"{kind} alarms should all act on one scaling policy of this account, got {len(actions)} "
            f"action(s), {sum(a.startswith(policy_prefix) for a in actions)} of them such a policy"
        )
        actions_by_dimension[kind] = actions
    assert actions_by_dimension["Read"] != actions_by_dimension["Write"], (
        "read and write alarms act on the same scaling policy; each dimension has its own"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
