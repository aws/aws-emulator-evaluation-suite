"""refarch-sftp-same-datapoints-bucket-differently-by-period-with-one-total."""

from __future__ import annotations

import datetime
import json
import sys
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refarch-sftp-same-datapoints-bucket-differently-by-period-with-one-total"
GROUP = "environment-fidelity"
SERVICES = ['cloudwatch']


@tags("axis:happy-path", "concern:metrics", "plane:data", "dp:api")
def run(ctx) -> None:
    """The same backfilled datapoints return three 60-second buckets and one 300-second bucket.

    `Period` is the bucket WIDTH, not a filter: one series read at two periods must yield different
    bucket counts whose Sums agree and whose per-bucket statistics are recomputed, not re-labelled.
    """
    namespace = _namespace(ctx)
    cw = ctx.client("cloudwatch")
    # The window is the last completed 5-minute block of the wall clock, so it is one 300-second
    # bucket on every run; each datapoint sits mid-minute, so no 60-second boundary splits it.
    now = datetime.datetime.now(datetime.timezone.utc).replace(second=0, microsecond=0)
    window_start = now - datetime.timedelta(minutes=now.minute % 5 + 5)
    window_end = window_start + datetime.timedelta(seconds=300)
    values = {30: 1.0, 90: 2.0, 150: 4.0}
    cw.put_metric_data(Namespace=namespace, MetricData=[
        {"MetricName": "SftpErrors", "Value": v,
         "Timestamp": window_start + datetime.timedelta(seconds=off)}
        for off, v in values.items()])

    def read(period: int) -> dict:
        resp = cw.get_metric_statistics(
            Namespace=namespace, MetricName="SftpErrors",
            StartTime=window_start, EndTime=window_end,
            Period=period, Statistics=["Sum", "SampleCount", "Maximum", "Minimum"])
        return {"points": resp["Datapoints"],
                "sum": sum(p["Sum"] for p in resp["Datapoints"]),
                "samples": sum(p["SampleCount"] for p in resp["Datapoints"])}

    fine = _poll(lambda: read(60), lambda r: len(r["points"]) >= 3,
                 timeout_s=180.0, interval_s=5.0,
                 description="all three backfilled datapoints are readable at Period=60")
    assert len(fine["points"]) == 3, (
        f"three datapoints one minute apart returned {len(fine['points'])} 60-second buckets, "
        f"expected 3: {fine['points']!r}"
    )
    assert fine["sum"] == 7.0 and fine["samples"] == 3.0, (
        f"the 60-second read totals sum={fine['sum']!r} samples={fine['samples']!r}, expected 7.0 "
        f"over 3 — the arithmetic of {sorted(values.values())!r}"
    )
    assert sorted(p["Maximum"] for p in fine["points"]) == [1.0, 2.0, 4.0], (
        f"the per-bucket maxima are {sorted(p['Maximum'] for p in fine['points'])!r}; one datapoint "
        f"per bucket means each bucket's Maximum is its own value"
    )

    coarse = read(300)
    assert len(coarse["points"]) == 1, (
        f"the same three datapoints returned {len(coarse['points'])} 300-second buckets, expected 1 "
        f"— Period is the bucket width, so a wider period must COMBINE them: {coarse['points']!r}"
    )
    assert coarse["sum"] == fine["sum"], (
        f"the 300-second read totals {coarse['sum']!r} against the 60-second read's {fine['sum']!r}; "
        f"re-bucketing may not change the total"
    )
    assert coarse["points"][0]["Maximum"] == 4.0 and coarse["points"][0]["Minimum"] == 1.0, (
        f"the combined bucket reports Maximum={coarse['points'][0]['Maximum']!r} "
        f"Minimum={coarse['points'][0]['Minimum']!r}, expected 4.0 / 1.0 — the statistics are "
        f"recomputed over the wider bucket, not carried over from the narrow one"
    )

def _namespace(ctx) -> str:
    """A tokenised metric namespace; the SftpErrors metric name is kept verbatim.

    Tokenised because the namespace is account-and-region scoped shared state, and two runs
    publishing into one namespace would read each other's datapoints as their own.
    """
    return "SFTP/Transfer/" + ctx.unique_name("sim2real-refarch-sftp-")

def _poll(probe, predicate, *, timeout_s=180.0, interval_s=5.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
