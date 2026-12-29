"""get-metric-data-max-datapoints-above-100800-rejected."""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-metric-data-max-datapoints-above-100800-rejected"
GROUP = "metric-data"
SERVICES = ["cloudwatch"]

_ABOVE_CAP = ("ValidationError", "The parameter MaxDatapoints must be less than or equal to 100,800.\n")


def _cap(ctx, wanted_s):
    """A poll deadline: wanted_s, kept inside the runner's remaining time."""
    left = ctx.time_left()
    return wanted_s if left is None else max(5.0, min(wanted_s, left - 10.0))


def _refusal(fn):
    """(code, message) of the error fn raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call returned {result!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:metrics", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """GetMetricData accepts MaxDatapoints at 100,800 and reads the published value, and refuses
    100,801 with ValidationError and its exact message, returning no results.
    """
    cw = ctx.client("cloudwatch")
    namespace = ctx.unique_name("sim2real-cw-maxdp/")
    minute = datetime.now(timezone.utc).replace(second=0, microsecond=0) - timedelta(minutes=5)
    cw.put_metric_data(Namespace=namespace, MetricData=[
        {"MetricName": "Gauge", "Timestamp": minute, "Value": 41.5},
    ])

    def read(max_datapoints):
        return cw.get_metric_data(
            MetricDataQueries=[{"Id": "g", "MetricStat": {
                "Metric": {"Namespace": namespace, "MetricName": "Gauge"}, "Period": 60, "Stat": "Sum"}}],
            StartTime=minute, EndTime=minute + timedelta(minutes=1), MaxDatapoints=max_datapoints,
        )

    deadline = time.monotonic() + _cap(ctx, 180.0)
    while True:
        at_cap = read(100800)
        (result,) = at_cap["MetricDataResults"]
        if result["Values"]:
            break
        assert time.monotonic() < deadline, f"the published point never became readable; last {result!r}"
        time.sleep(2.0)
    assert result["Values"] == [41.5] and result["StatusCode"] == "Complete", (
        f"MaxDatapoints=100800 should read the one published value, got {result!r}"
    )

    got = _refusal(lambda: read(100801))
    assert got == _ABOVE_CAP, f"MaxDatapoints=100801: expected {_ABOVE_CAP!r}, got {got!r}"

    again = read(100800)["MetricDataResults"][0]
    assert again["Values"] == [41.5], f"after the refusal the same read at the cap returned {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
