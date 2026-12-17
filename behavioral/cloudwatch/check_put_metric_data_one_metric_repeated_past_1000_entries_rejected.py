"""put-metric-data-one-metric-repeated-past-1000-entries-rejected."""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "put-metric-data-one-metric-repeated-past-1000-entries-rejected"
GROUP = "metric-data"
SERVICES = ["cloudwatch"]

# A fixed bound of the PutMetricData request, not an adjustable quota.
_ENTRY_BOUND = 1000
_REFUSED_VALUE = 2.0
_ACCEPTED_VALUE = 1.0


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """The 1000-entry bound counts MetricData entries, not distinct metrics: one metric sent 1001
    times in a request is refused whole, and the same metric sent 1000 times is stored in full.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/APIReference/API_PutMetricData.html
    """
    cw = ctx.client("cloudwatch")
    # Metrics cannot be deleted; a namespace of its own keeps this series apart from every other.
    namespace = ctx.unique_name("Sim2RealRepeatBound")
    metric = "SameSeries"
    minute = datetime.now(timezone.utc).replace(second=0, microsecond=0)

    def _entries(count: int, value: float) -> list[dict]:
        return [
            {"MetricName": metric, "Timestamp": minute, "Value": value, "Unit": "Count"}
            for _ in range(count)
        ]

    over = _entries(_ENTRY_BOUND + 1, _REFUSED_VALUE)
    code, message = _refusal(lambda: cw.put_metric_data(Namespace=namespace, MetricData=over))
    assert (code, message) == (
        "InvalidParameterValue",
        f"The collection MetricData must not have a size greater than {_ENTRY_BOUND}.",
    ), (
        f"{_ENTRY_BOUND + 1} entries of one metric were refused with {code!r} / {message!r}; "
        f"expected InvalidParameterValue with the collection-size message"
    )

    # The legal neighbour: the identical metric, exactly at the bound.
    accepted = cw.put_metric_data(
        Namespace=namespace, MetricData=_entries(_ENTRY_BOUND, _ACCEPTED_VALUE)
    )
    status = accepted["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 200, f"{_ENTRY_BOUND} entries of one metric answered HTTP {status!r}"

    point = _poll_one_point(cw, namespace, metric, minute, _ENTRY_BOUND)
    assert point["SampleCount"] == float(_ENTRY_BOUND), (
        f"the minute holds {point['SampleCount']!r} samples, expected exactly {_ENTRY_BOUND}: "
        f"a larger count means datums of the refused request were stored; point {point!r}"
    )
    assert point["Sum"] == _ENTRY_BOUND * _ACCEPTED_VALUE, (
        f"the minute sums to {point['Sum']!r}, expected {_ENTRY_BOUND * _ACCEPTED_VALUE!r}; "
        f"point {point!r}"
    )
    assert point["Maximum"] == _ACCEPTED_VALUE, (
        f"the minute's maximum is {point['Maximum']!r}; only the refused request carried "
        f"{_REFUSED_VALUE!r}, so anything above {_ACCEPTED_VALUE!r} is a partial ingestion"
    )


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError fn raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(
        f"the request was expected to be refused but succeeded: {result['ResponseMetadata']!r}"
    )


def _poll_one_point(cw, namespace, metric, minute, samples, *, budget_s=240.0):
    """Read the minute's datapoint until it holds the expected sample count or the budget ends."""
    deadline = time.monotonic() + budget_s
    delay = 2.0
    last = None
    while True:
        last = cw.get_metric_statistics(
            Namespace=namespace,
            MetricName=metric,
            StartTime=minute,
            EndTime=minute + timedelta(minutes=1),
            Period=60,
            Statistics=["SampleCount", "Sum", "Maximum"],
        )["Datapoints"]
        if len(last) == 1 and last[0]["SampleCount"] >= samples:
            return last[0]
        if time.monotonic() + delay > deadline:
            raise AssertionError(
                f"{namespace}/{metric} never held one datapoint of {samples} samples within "
                f"{budget_s}s; last datapoints {last!r}"
            )
        time.sleep(delay)
        delay = min(delay * 2, 10.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
