"""user-errors-metric-counts-refused-requests."""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "user-errors-metric-counts-refused-requests"
GROUP = "metric-emission"
SERVICES = ["cloudwatch", "dynamodb"]

_NS = "AWS/DynamoDB"
_REJECTED = 5
#: UserErrors aggregates at five-minute granularity (metrics-dimensions.html), so a datapoint can
#: lag behind the request that produced it.
_WAIT_S = 600.0
_POLL_S = 5.0
#: UserErrors carries no dimensions: it is the account's single series, shared with every other
#: caller. A baseline taken right before the refused calls nets out whatever is already on the
#: series; the delta is then a floor, since another caller's own 4xx can only add to it further.
_LOOKBACK = timedelta(minutes=2)


def expect_error(fn, code: str, message: str) -> None:
    """Asserts ``fn`` raises exactly (code, message). An unexpected success raises too, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _user_errors_sum(cw, start, end) -> float:
    dps = cw.get_metric_statistics(
        Namespace=_NS, MetricName="UserErrors", Dimensions=[],
        StartTime=start, EndTime=end, Period=60, Statistics=["Sum"],
    )["Datapoints"]
    return sum(d["Sum"] for d in dps) if dps else 0.0


def _budget_s(ctx, cap_s: float) -> float:
    """cap_s, bounded by the runner's remaining time less 5 s so a wait fails with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:metrics", "dp:api", "plane:data")
def run(ctx) -> None:
    """Data-plane requests DynamoDB rejects with HTTP 400 raise the account-level, dimensionless
    AWS/DynamoDB UserErrors metric by at least their own count over a pre-call baseline.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/metrics-dimensions.html
    """
    ddb = ctx.client("dynamodb")
    cw = ctx.client("cloudwatch")
    table = ctx.unique_name("sim2real-xsvc-ddbm-ue-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: ddb.delete_table(TableName=table))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    window_start = datetime.now(timezone.utc) - _LOOKBACK
    baseline = _user_errors_sum(cw, window_start, datetime.now(timezone.utc))

    _BAD_KEY = ("ValidationException", "The provided key element does not match the schema")
    for i in range(_REJECTED):
        expect_error(lambda i=i: ddb.get_item(TableName=table, Key={"not_the_key": {"S": str(i)}}), *_BAD_KEY)
    missing = ctx.unique_name("sim2real-xsvc-ddbm-absent-")
    _NO_SUCH_TABLE = ("ResourceNotFoundException", "Requested resource not found")
    expect_error(lambda: ddb.get_item(TableName=missing, Key={"pk": {"S": "x"}}), *_NO_SUCH_TABLE)

    expected_floor = baseline + float(_REJECTED + 1)
    deadline = time.monotonic() + _budget_s(ctx, _WAIT_S)
    total = baseline
    while time.monotonic() < deadline:
        total = _user_errors_sum(cw, window_start, datetime.now(timezone.utc) + timedelta(minutes=2))
        if total >= expected_floor:
            break
        time.sleep(_POLL_S)
    assert total >= expected_floor, (
        f"AWS/DynamoDB UserErrors Sum must rise by at least {_REJECTED + 1} over its baseline "
        f"{baseline!r} within {_WAIT_S:.0f}s for the {_REJECTED + 1} requests this check "
        f"rejected with HTTP 400; observed {total!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
