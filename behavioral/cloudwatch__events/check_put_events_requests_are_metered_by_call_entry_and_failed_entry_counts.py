"""put-events-requests-are-metered-by-call-entry-and-failed-entry-counts."""
from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone

from behavioral_harness import tags

CHECK = "put-events-requests-are-metered-by-call-entry-and-failed-entry-counts"
GROUP = "metric-emission"
SERVICES = ['cloudwatch', 'events']

#: 4x the ~1-minute EventBridge metric publication cadence.
_METRIC_BUDGET_S = 240.0


def _metric_sum(cw, metric: str, dims: list[dict], since: datetime) -> float | None:
    """Sum of AWS/Events ``metric`` under exactly ``dims`` since ``since``; None when no datapoint."""
    dps = cw.get_metric_statistics(
        Namespace="AWS/Events", MetricName=metric, Dimensions=dims, StartTime=since,
        EndTime=datetime.now(timezone.utc) + timedelta(minutes=5), Period=60, Statistics=["Sum"],
    )["Datapoints"]
    return float(sum(d["Sum"] for d in dps)) if dps else None


def _poll(probe, done, *, budget_s: float, interval_s: float, description: str):
    """``probe()`` until ``done(result)`` holds; raises naming the last result after ``budget_s``."""
    deadline = time.monotonic() + budget_s
    while True:
        last = probe()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{description} not observed within {budget_s:.0f}s; last {last!r}")
        time.sleep(interval_s)


# timing:real-time — metric: 0 s https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-monitoring.html
@tags("axis:happy-path", "cap:c2", "concern:eventing", "concern:metrics", "dp:api", "plane:data",
      "timing:real-time")
def run(ctx) -> None:
    """PutEvents requests are metered: one request carrying one valid and one malformed entry adds
    to PutEventsApproximateCallCount, PutEventsEntriesCount and PutEventsFailedEntriesCount.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-monitoring.html
    """
    events = ctx.client("events")
    cw = ctx.client("cloudwatch")
    since = datetime.now(timezone.utc) - timedelta(minutes=5)
    source = ctx.unique_name("sim2real.putevents.")
    put = events.put_events(Entries=[
        {"Source": source, "DetailType": "sim2real-metrics", "Detail": json.dumps({"ok": True})},
        {"Source": source, "DetailType": "sim2real-metrics", "Detail": "not json"},
    ])
    assert put["FailedEntryCount"] == 1, f"expected exactly the malformed entry to fail: {put['Entries']!r}"
    bad = put["Entries"][1]
    assert (bad.get("ErrorCode"), bad.get("ErrorMessage")) == ("MalformedDetail", "Detail is malformed."), (
        f"the malformed entry failed as {bad!r}"
    )
    for metric, at_least in (("PutEventsApproximateCallCount", 1), ("PutEventsEntriesCount", 2),
                             ("PutEventsFailedEntriesCount", 1)):
        total = _poll(lambda m=metric: _metric_sum(cw, m, [], since), lambda v: (v or 0) >= at_least,
                      budget_s=_METRIC_BUDGET_S, interval_s=10,
                      description=f"the AWS/Events {metric} series reaching {at_least}")
        assert total >= at_least, f"AWS/Events {metric} summed {total!r}, expected >= {at_least}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
