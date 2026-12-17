"""dynamic-label-with-two-label-placeholders-rejected."""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dynamic-label-with-two-label-placeholders-rejected"
GROUP = "dynamic-labels"
SERVICES = ["cloudwatch"]

_METRIC = "Throughput"


@tags("axis:rejection", "cap:c2", "concern:metrics", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """One ${LABEL} in a label resolves to the metric's default label; a second one is refused.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/graph-dynamic-labels.html
    """
    cw = ctx.client("cloudwatch")
    namespace = ctx.unique_name("Sim2RealLabelOnce")
    stamp = datetime.now(timezone.utc).replace(second=0, microsecond=0) - timedelta(minutes=10)
    cw.put_metric_data(Namespace=namespace, MetricData=[{"MetricName": _METRIC, "Timestamp": stamp, "Value": 4.0}])
    window = {"StartTime": stamp, "EndTime": stamp + timedelta(minutes=1)}
    stat = {"Metric": {"Namespace": namespace, "MetricName": _METRIC}, "Period": 60, "Stat": "Sum"}

    def query(label):
        return [{"Id": "tp", "MetricStat": stat, "Label": label, "ReturnData": True}]

    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + min(180.0, left - 30)
    result = None
    while time.monotonic() < deadline:
        result = cw.get_metric_data(MetricDataQueries=query("${LABEL}"), **window)["MetricDataResults"][0]
        if result["Values"]:
            break
        time.sleep(2)
    assert result is not None and result["Values"] == [4.0], f"expected the published value, last read {result!r}"
    assert result["Label"] == _METRIC, f"${{LABEL}} should resolve to the metric name, got {result['Label']!r}"

    got = _refusal(lambda: cw.get_metric_data(MetricDataQueries=query("${LABEL} ${LABEL}"), **window))
    assert got == ("ValidationError", "Error in label 'tp': Limit of 1 LABEL expression per label exceeded."), (
        f"a second ${{LABEL}} should be refused, got {got!r}"
    )


def _refusal(fn):
    """The (code, message) of the ClientError ``fn`` raises; an accepted call fails the check."""
    try:
        resp = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"a label with two LABEL placeholders was accepted: {resp['MetricDataResults']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
