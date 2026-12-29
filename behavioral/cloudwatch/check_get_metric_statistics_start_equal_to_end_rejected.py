"""get-metric-statistics-start-equal-to-end-rejected."""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-metric-statistics-start-equal-to-end-rejected"
GROUP = "time-window"
SERVICES = ["cloudwatch"]

_VALUE = 3.0
_EMPTY_WINDOW = ("InvalidParameterValue",
                 "The parameter StartTime must be less than the parameter EndTime.")


def _refusal(fn):
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the request to be refused, but it returned {result!r}")


def _wait_for(read, ready, ctx, what: str):
    """Call ``read()`` until ``ready(result)``; raise naming ``what`` when the budget runs out."""
    left = ctx.time_left()
    budget = 180.0 if left is None else max(5.0, min(180.0, left - 60.0))
    deadline = time.monotonic() + budget
    while True:
        result = read()
        if ready(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held within {budget:.0f}s; last read {result!r}")
        time.sleep(2.0)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:metrics", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """GetMetricStatistics refuses with InvalidParameterValue a window whose StartTime equals its
    EndTime, which holds no instant, while the one-minute window from the same start returns the datum.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/APIReference/API_GetMetricStatistics.html
    """
    cw = ctx.client("cloudwatch")
    namespace = ctx.unique_name("Sim2RealEmptyWindow")
    metric = "Samples"
    stamp = datetime.now(timezone.utc).replace(second=0, microsecond=0) - timedelta(minutes=8)
    cw.put_metric_data(
        Namespace=namespace,
        MetricData=[{"MetricName": metric, "Timestamp": stamp, "Value": _VALUE, "Unit": "Count"}],
    )

    def stats(end):
        return cw.get_metric_statistics(
            Namespace=namespace, MetricName=metric, StartTime=stamp, EndTime=end,
            Period=60, Statistics=["Maximum"],
        )["Datapoints"]

    control = _wait_for(lambda: stats(stamp + timedelta(minutes=1)), bool, ctx,
                        "the one-minute window returning the published datum")
    got = [(p["Timestamp"], p["Maximum"], p["Unit"]) for p in control]
    assert got == [(stamp, _VALUE, "Count")], (
        f"the one-minute window from the datum's timestamp returned {got!r}"
    )

    refused = _refusal(lambda: stats(stamp))
    assert refused == _EMPTY_WINDOW, (
        f"a window with StartTime equal to EndTime answered {refused!r}; expected {_EMPTY_WINDOW!r}"
    )

    again = [(p["Timestamp"], p["Maximum"]) for p in stats(stamp + timedelta(minutes=1))]
    assert again == [(stamp, _VALUE)], (
        f"after the refusal the one-minute window returned {again!r}; the datum must still read back"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
