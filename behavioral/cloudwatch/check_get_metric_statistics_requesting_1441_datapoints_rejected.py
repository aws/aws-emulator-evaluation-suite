"""get-metric-statistics-requesting-1441-datapoints-rejected."""

from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from behavioral_harness import tags

CHECK = "get-metric-statistics-requesting-1441-datapoints-rejected"
GROUP = "metric-query"
SERVICES = ["cloudwatch"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetMetricStatistics serves exactly 1440 one-minute buckets and rejects 1441 with the exact
    InvalidParameterCombination message; the identical window is still answered at a coarser
    period, since the ceiling is computed from window and period together, not the window alone.
    """
    cw = ctx.client("cloudwatch")
    ns = ctx.unique_name("sim2real-flint-") + "/Flint"
    dims = [{"Name": "Camera_name", "Value": "ALL"}, {"Name": "Operation", "Value": "CPU"}]
    stamp = (datetime.now(timezone.utc) - timedelta(minutes=10)).replace(second=0, microsecond=0)
    cw.put_metric_data(Namespace=ns, MetricData=[{"MetricName": "NonIdlePct", "Dimensions": dims,
                                                  "Value": 48.0, "Unit": "Percent",
                                                  "Timestamp": stamp}])
    end = datetime.now(timezone.utc).replace(second=0, microsecond=0) + timedelta(minutes=1)

    def stats(minutes, period):
        return cw.get_metric_statistics(Namespace=ns, MetricName="NonIdlePct", Dimensions=dims,
                                        StartTime=end - timedelta(minutes=minutes), EndTime=end,
                                        Period=period, Statistics=["Average"])["Datapoints"]

    day = _poll(lambda: stats(1440, 60), lambda d: d != [],
                description="the published datum readable over a 1440-bucket window")
    assert [(p["Timestamp"], p["Average"]) for p in day] == [(stamp, 48.0)], (
        f"the 24 h / 60 s window should return the one published datum, got {day!r}"
    )
    hourly = stats(1441, 3600)
    assert [p["Average"] for p in hourly] == [48.0], (
        f"the same 24 h + 1 min window at Period=3600 should be answered, got {hourly!r}"
    )
    code, message = _error_code(lambda: stats(1441, 60))
    assert code == "InvalidParameterCombination", (
        f"1441 one-minute buckets should be rejected with InvalidParameterCombination, got {code!r}"
    )
    expected_message = (
        "You have requested up to 1441 datapoints, which exceeds the limit of 1440. "
        "You may reduce the datapoints requested by increasing Period, or decreasing the time range."
    )
    assert message == expected_message, (
        f"expected the exact message {expected_message!r}, got {message!r}"
    )


_POLL_DEADLINE_S = 240.0  # a ceiling for a poll to FAIL at; never asserted as a latency


def _poll(probe, predicate, *, timeout_s=_POLL_DEADLINE_S, interval_s=5.0, description="condition"):
    """Poll probe() until predicate(result); FAIL (never skip) naming the last observation."""
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description} not met within {timeout_s}s; last {last!r}")
        time.sleep(interval_s)


def _error_code(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; a call that SUCCEEDS is the mismatch, named as such."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call succeeded; real AWS rejects it, got {result!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
