"""put-metric-data-repeated-dimension-name-rejected."""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-metric-data-repeated-dimension-name-rejected"
GROUP = "metric-publish"
SERVICES = ["cloudwatch"]

_METRIC = "Requests"
_ACCEPTED = 21.0
_REFUSED = 5.0


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """PutMetricData refuses a datum that names one dimension twice; neither GetMetricData nor
    ListMetrics shows it, while the datum with two distinct dimension names is stored and listed.
    """
    cw = ctx.client("cloudwatch")
    namespace = ctx.unique_name("RepeatDim")
    stamp = datetime.now(timezone.utc).replace(second=0, microsecond=0) - timedelta(minutes=1)

    def _put(dims: list[tuple[str, str]], value: float):
        return cw.put_metric_data(
            Namespace=namespace,
            MetricData=[
                {
                    "MetricName": _METRIC,
                    "Dimensions": [{"Name": n, "Value": v} for n, v in dims],
                    "Timestamp": stamp,
                    "Value": value,
                    "Unit": "Count",
                }
            ],
        )

    def _values(*dim_sets: list[tuple[str, str]]) -> list[float]:
        page = cw.get_metric_data(
            MetricDataQueries=[
                {
                    "Id": f"m{i}",
                    "MetricStat": {
                        "Metric": {
                            "Namespace": namespace,
                            "MetricName": _METRIC,
                            "Dimensions": [{"Name": n, "Value": v} for n, v in dims],
                        },
                        "Period": 60,
                        "Stat": "Sum",
                    },
                    "ReturnData": True,
                }
                for i, dims in enumerate(dim_sets)
            ],
            StartTime=stamp - timedelta(minutes=5),
            EndTime=stamp + timedelta(minutes=5),
        )
        return [float(v) for r in page["MetricDataResults"] for v in r["Values"]]

    def _listed() -> list[tuple[str, tuple[tuple[str, str], ...]]]:
        listed = []
        for page in cw.get_paginator("list_metrics").paginate(Namespace=namespace):
            for metric in page["Metrics"]:
                dims = tuple(sorted((d["Name"], d["Value"]) for d in metric.get("Dimensions", [])))
                listed.append((metric["MetricName"], dims))
        return sorted(listed)

    # The legal neighbour: the second dimension carries its own name.
    control = [("Environment", "local"), ("Service", "prod")]
    _put(control, _ACCEPTED)
    latency, seen = _latency(ctx, lambda: _values(control))
    assert seen == [_ACCEPTED], (
        f"the accepted datum read back as {seen!r}, expected [{_ACCEPTED!r}]"
    )
    control_listed = [(_METRIC, tuple(sorted(control)))]
    list_latency, listed = _latency(ctx, _listed)
    assert listed == control_listed, (
        f"ListMetrics listed {listed!r} for the namespace, expected only {control_listed!r}"
    )

    repeated = [("Environment", "local"), ("Environment", "prod")]
    code, message = _error(lambda: _put(repeated, _REFUSED))
    assert (code, message) == (
        "InvalidParameterValue", "No metric may specify the same dimension name twice."
    ), (
        f"PutMetricData with the dimension name 'Environment' twice raised {(code, message)!r}"
    )

    leaked = _absent_for(
        lambda: _values([("Environment", "local")], [("Environment", "prod")])
        + [m for m in _listed() if m not in control_listed],
        max(latency, list_latency),
    )
    assert leaked == [], (
        f"the refused datum was stored anyway: single-dimension reads and ListMetrics "
        f"entries beyond the accepted metric returned {leaked!r}"
    )
    assert _values(control) == [_ACCEPTED], (
        f"the accepted series changed after the refusal: {_values(control)!r}"
    )


def _error(fn) -> tuple[str, str]:
    """The (code, message) fn raises; an unexpected success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _latency(ctx, observe):
    """(seconds, result) until observe() first returns something non-empty."""
    left = ctx.time_left()
    budget = max(60.0, ((left if left is not None else 300.0) - 60.0) / 2)
    start = time.monotonic()
    delay = 1.0
    while True:
        result = observe()
        if result:
            return time.monotonic() - start, result
        if time.monotonic() - start > budget:
            raise AssertionError(f"the accepted datum was not readable within {budget:.0f}s")
        time.sleep(delay)
        delay = min(delay * 2, 10.0)


def _absent_for(observe, latency_s: float, *, factor: float = 3.0, floor_s: float = 10.0) -> list:
    """Everything observe() returned over max(floor_s, factor * latency_s) seconds."""
    window = max(floor_s, factor * latency_s)
    end = time.monotonic() + window
    seen: list = []
    while True:
        seen.extend(observe())
        if time.monotonic() >= end:
            return seen
        # poll-interval: PutMetricData indexing is eventual, so a refused datum could only surface
        # late; the window is 3x the accepted control's measured latency on both reads.
        time.sleep(5.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
