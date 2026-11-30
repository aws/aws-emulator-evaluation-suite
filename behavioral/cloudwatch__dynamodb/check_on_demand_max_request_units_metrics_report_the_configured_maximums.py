"""on-demand-max-request-units-metrics-report-the-configured-maximums."""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from behavioral_harness import tags

CHECK = "on-demand-max-request-units-metrics-report-the-configured-maximums"
GROUP = "metric-emission"
SERVICES = ["cloudwatch", "dynamodb"]

_NS = "AWS/DynamoDB"
_MAX_READ = 100
_MAX_WRITE = 50
#: These two metrics are published at five-minute intervals; a value read before a full interval
#: has elapsed could be an early, partial-period figure, so the check waits out the interval
#: before it starts polling for the published maximum.
_PUBLISH_PERIOD_S = 300.0
_WAIT_S = 900.0
_POLL_S = 20.0


def _latest_max(cw, metric, table, start) -> float | None:
    end = datetime.now(timezone.utc) + timedelta(minutes=5)
    dps = cw.get_metric_statistics(
        Namespace=_NS, MetricName=metric, Dimensions=[{"Name": "TableName", "Value": table}],
        StartTime=start, EndTime=end, Period=300, Statistics=["Maximum"],
    )["Datapoints"]
    return sorted(dps, key=lambda d: d["Timestamp"])[-1]["Maximum"] if dps else None


def _budget_s(ctx, cap_s: float) -> float:
    """cap_s, bounded by the runner's remaining time less 5 s so a wait fails with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


# timing:real-time — metric: 300 s https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/metrics-dimensions.html
@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:metrics", "plane:control", "timing:real-time")
def run(ctx) -> None:
    """An on-demand table created with OnDemandThroughput maximums publishes
    OnDemandMaxReadRequestUnits and OnDemandMaxWriteRequestUnits{TableName} at those values.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/metrics-dimensions.html
    """
    run_start = time.monotonic()
    ddb = ctx.client("dynamodb")
    cw = ctx.client("cloudwatch")
    table = ctx.unique_name("sim2real-xsvc-ddbm-odmax-")
    start = datetime.now(timezone.utc) - timedelta(minutes=10)
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        OnDemandThroughput={"MaxReadRequestUnits": _MAX_READ, "MaxWriteRequestUnits": _MAX_WRITE},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: ddb.delete_table(TableName=table))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    odt = ddb.describe_table(TableName=table)["Table"]["OnDemandThroughput"]
    assert odt == {"MaxReadRequestUnits": _MAX_READ, "MaxWriteRequestUnits": _MAX_WRITE}, (
        f"DescribeTable OnDemandThroughput is {odt!r}"
    )
    ddb.put_item(TableName=table, Item={"pk": {"S": "a"}})

    floor_remaining = _PUBLISH_PERIOD_S - (time.monotonic() - run_start)
    if floor_remaining > 0:
        time.sleep(_budget_s(ctx, floor_remaining))

    deadline = time.monotonic() + _budget_s(ctx, _WAIT_S)
    read = write = None
    while time.monotonic() < deadline:
        read = _latest_max(cw, "OnDemandMaxReadRequestUnits", table, start)
        write = _latest_max(cw, "OnDemandMaxWriteRequestUnits", table, start)
        if read is not None and write is not None:
            break
        time.sleep(min(_POLL_S, max(0.0, deadline - time.monotonic())))
    assert read == float(_MAX_READ), (
        f"OnDemandMaxReadRequestUnits{{TableName}} latest Maximum is {read!r}, expected {_MAX_READ}"
    )
    assert write == float(_MAX_WRITE), (
        f"OnDemandMaxWriteRequestUnits{{TableName}} latest Maximum is {write!r}, expected {_MAX_WRITE}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
