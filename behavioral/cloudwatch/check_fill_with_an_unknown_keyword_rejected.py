"""fill-with-an-unknown-keyword-rejected."""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fill-with-an-unknown-keyword-rejected"
GROUP = "metric-math"
SERVICES = ["cloudwatch"]


@tags("axis:rejection", "cap:c2", "concern:metrics", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """FILL accepts REPEAT as its filler but reads an unknown word as a query id and refuses it.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/using-metric-math.html
    """
    cw = ctx.client("cloudwatch")
    namespace = ctx.unique_name("Sim2RealFillWord")
    origin = datetime.now(timezone.utc).replace(second=0, microsecond=0) - timedelta(minutes=12)
    cw.put_metric_data(Namespace=namespace, MetricData=[{"MetricName": "Pulse", "Timestamp": origin, "Value": 7.0}])
    window = {"StartTime": origin, "EndTime": origin + timedelta(minutes=3), "ScanBy": "TimestampAscending"}
    stat = {"Metric": {"Namespace": namespace, "MetricName": "Pulse"}, "Period": 60, "Stat": "Sum"}

    def query(filler):
        return [
            {"Id": "pulse", "MetricStat": stat, "ReturnData": False},
            {"Id": "filled", "Expression": f"FILL(pulse, {filler})"},
        ]

    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + min(180.0, left - 30)
    values = None
    while time.monotonic() < deadline:
        values = cw.get_metric_data(MetricDataQueries=query("REPEAT"), **window)["MetricDataResults"][0]["Values"]
        if values:
            break
        time.sleep(2)
    assert values == [7.0, 7.0, 7.0], f"REPEAT should carry the one value through the window, got {values!r}"

    got = _refusal(lambda: cw.get_metric_data(MetricDataQueries=query("NEAREST"), **window))
    assert got == ("ValidationError", "Error in expression 'filled': ID 'NEAREST' not found"), (
        f"an unknown FILL keyword should be refused, got {got!r}"
    )


def _refusal(fn):
    """The (code, message) of the ClientError ``fn`` raises; an accepted call fails the check."""
    try:
        resp = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"FILL with an unknown keyword was accepted: {resp['MetricDataResults']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
