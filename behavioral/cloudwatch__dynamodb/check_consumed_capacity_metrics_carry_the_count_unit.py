"""consumed-capacity-metrics-carry-the-count-unit."""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from behavioral_harness import tags

CHECK = "consumed-capacity-metrics-carry-the-count-unit"
GROUP = "metric-emission"
SERVICES = ["cloudwatch", "dynamodb"]

_NS = "AWS/DynamoDB"
_WRITES = 3
#: ConsumedWriteCapacityUnits and ConsumedReadCapacityUnits aggregate at one-minute intervals; a
#: value read before a full interval has elapsed could be an early, partial-period figure, so the
#: check waits out the interval before it starts polling for the published sum.
_PUBLISH_PERIOD_S = 60.0
_WAIT_S = 240.0
_POLL_S = 10.0


def _points(cw, metric, table, start, **unit):
    end = datetime.now(timezone.utc) + timedelta(minutes=2)
    return cw.get_metric_statistics(
        Namespace=_NS, MetricName=metric, Dimensions=[{"Name": "TableName", "Value": table}],
        StartTime=start, EndTime=end, Period=60, Statistics=["Sum"], **unit,
    )["Datapoints"]


def _budget_s(ctx, cap_s: float) -> float:
    """cap_s, bounded by the runner's remaining time less 5 s so a wait fails with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


# timing:real-time — metric: 60 s https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/cloudwatch_concepts.html
@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:metrics", "dp:api", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """ConsumedWriteCapacityUnits and ConsumedReadCapacityUnits are published in the Count unit, so a
    statistics query or alarm that names Unit=Count sees the table's consumption.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/metrics-dimensions.html
    """
    run_start = time.monotonic()
    ddb = ctx.client("dynamodb")
    cw = ctx.client("cloudwatch")
    table = ctx.unique_name("sim2real-xsvc-ddbm-unit-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: ddb.delete_table(TableName=table))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    start = datetime.now(timezone.utc) - timedelta(minutes=2)
    for i in range(_WRITES):
        ddb.put_item(TableName=table, Item={"pk": {"S": f"k{i}"}})
    ddb.get_item(TableName=table, Key={"pk": {"S": "k0"}}, ConsistentRead=True)

    floor_remaining = _PUBLISH_PERIOD_S - (time.monotonic() - run_start)
    if floor_remaining > 0:
        time.sleep(_budget_s(ctx, floor_remaining))

    deadline = time.monotonic() + _budget_s(ctx, _WAIT_S)
    wcu = []
    while time.monotonic() < deadline:
        wcu = _points(cw, "ConsumedWriteCapacityUnits", table, start)
        if sum(d["Sum"] for d in wcu) >= _WRITES:
            break
        time.sleep(_POLL_S)
    assert sum(d["Sum"] for d in wcu) == float(_WRITES), (
        f"ConsumedWriteCapacityUnits datapoints {wcu!r} do not sum to {_WRITES} sub-KB puts"
    )
    units = sorted({d["Unit"] for d in wcu})
    assert units == ["Count"], f"ConsumedWriteCapacityUnits datapoints carry unit(s) {units!r}"
    with_unit = _points(cw, "ConsumedWriteCapacityUnits", table, start, Unit="Count")
    assert sum(d["Sum"] for d in with_unit) == float(_WRITES), (
        f"a Unit=Count query for ConsumedWriteCapacityUnits returned {with_unit!r}"
    )
    rcu = _points(cw, "ConsumedReadCapacityUnits", table, start, Unit="Count")
    assert sum(d["Sum"] for d in rcu) == 1.0, (
        f"a Unit=Count query for ConsumedReadCapacityUnits returned {rcu!r} after one strong read"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
