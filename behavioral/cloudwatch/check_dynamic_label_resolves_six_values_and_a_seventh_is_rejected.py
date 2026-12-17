"""dynamic-label-resolves-six-values-and-a-seventh-is-rejected."""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dynamic-label-resolves-six-values-and-a-seventh-is-rejected"
GROUP = "dynamic-labels"
SERVICES = ["cloudwatch"]

_VALUES = [4.0, 1.0, 14.0, 9.0]
_SIX = "avg=${AVG} first=${FIRST} last=${LAST} min=${MIN} max=${MAX} sum=${SUM}"


@tags("axis:rejection", "cap:c2", "concern:metrics", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A label holds at most six dynamic values: six resolve from the window's data, a seventh is refused.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/graph-dynamic-labels.html
    """
    cw = ctx.client("cloudwatch")
    namespace = ctx.unique_name("Sim2RealLabelCap")
    origin = datetime.now(timezone.utc).replace(second=0, microsecond=0) - timedelta(minutes=15)
    cw.put_metric_data(
        Namespace=namespace,
        MetricData=[
            {"MetricName": "Gauge", "Timestamp": origin + timedelta(minutes=i), "Value": v}
            for i, v in enumerate(_VALUES)
        ],
    )
    window = {"StartTime": origin, "EndTime": origin + timedelta(minutes=len(_VALUES)),
              "ScanBy": "TimestampAscending"}
    stat = {"Metric": {"Namespace": namespace, "MetricName": "Gauge"}, "Period": 60, "Stat": "Sum"}

    def query(label):
        return [{"Id": "gauge", "MetricStat": stat, "Label": label, "ReturnData": True}]

    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + min(180.0, left - 30)
    result = None
    while time.monotonic() < deadline:
        result = cw.get_metric_data(MetricDataQueries=query(_SIX), **window)["MetricDataResults"][0]
        if len(result["Values"]) == len(_VALUES):
            break
        time.sleep(2)
    assert result is not None and result["Values"] == _VALUES, (
        f"expected the published values {_VALUES!r}, last read {result!r}"
    )

    def fmt(x):
        return f"{x:g}"

    expected = (
        f"avg={fmt(sum(_VALUES) / len(_VALUES))} first={fmt(_VALUES[0])} last={fmt(_VALUES[-1])} "
        f"min={fmt(min(_VALUES))} max={fmt(max(_VALUES))} sum={fmt(sum(_VALUES))}"
    )
    assert result["Label"] == expected, f"six dynamic values should resolve to {expected!r}, got {result['Label']!r}"

    seventh = _SIX + " n=${DATAPOINT_COUNT}"
    got = _refusal(lambda: cw.get_metric_data(MetricDataQueries=query(seventh), **window))
    assert got == ("ValidationError", "Error in label 'gauge': Limit of 6 label expressions exceeded."), (
        f"a seventh dynamic value should be refused, got {got!r}"
    )


def _refusal(fn):
    """The (code, message) of the ClientError ``fn`` raises; an accepted call fails the check."""
    try:
        resp = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"a label with seven dynamic values was accepted: {resp['MetricDataResults']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
