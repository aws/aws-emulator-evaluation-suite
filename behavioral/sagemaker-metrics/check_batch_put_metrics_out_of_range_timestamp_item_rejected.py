"""batch-put-metrics-out-of-range-timestamp-item-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-put-metrics-out-of-range-timestamp-item-rejected"
GROUP = "validation"
SERVICES = ["sagemaker-metrics"]

_DAY = 86400


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _values(metrics, arn: str, names: list) -> dict:
    """Metric name -> its values on the IterationNumber axis of resource ``arn``."""
    queries = [{
        "MetricName": n,
        "ResourceArn": arn,
        "MetricStat": "Last",
        "Period": "IterationNumber",
        "XAxisType": "IterationNumber",
    } for n in names]
    results = metrics.batch_get_metrics(MetricQueries=queries)["MetricQueryResults"]
    assert len(results) == len(names), f"{len(names)} queries answered {len(results)} results"
    out = {}
    for n, r in zip(names, results):
        assert r["Status"] == "Complete", f"query for {n!r} ended {r!r}"
        out[n] = r["MetricValues"]
    return out


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """BatchPutMetrics answers 200 and lists VALIDATION_ERROR in Errors at the MetricIndex of each
    item stamped 400 days in the past or future; the in-range items of the same batch, one a day
    old, are stored and the rejected ones stay unreadable after a later in-range write reads back.

    Reference: https://docs.aws.amazon.com/sagemaker/latest/APIReference/API_metrics_BatchPutMetricsError.html
    """
    sm = ctx.client("sagemaker")
    metrics = ctx.client("sagemaker-metrics")
    name = ctx.unique_name("sim2real-tc-ts-").lower()
    created = sm.create_trial_component(
        TrialComponentName=name, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )
    ctx.on_cleanup(_teardown(lambda n=name: sm.delete_trial_component(TrialComponentName=n),
                             "ResourceNotFound"))
    arn = created["TrialComponentArn"]

    now = int(time.time())
    batch = [
        {"MetricName": "fresh", "Timestamp": now, "Step": 0, "Value": 0.5},
        {"MetricName": "stale", "Timestamp": now - 400 * _DAY, "Step": 0, "Value": 1.5},
        {"MetricName": "yesterday", "Timestamp": now - _DAY, "Step": 0, "Value": 2.5},
        {"MetricName": "future", "Timestamp": now + 400 * _DAY, "Step": 0, "Value": 3.5},
    ]
    resp = metrics.batch_put_metrics(TrialComponentName=name, MetricData=batch)
    errors = resp.get("Errors", [])
    by_index = {e["MetricIndex"]: e["Code"] for e in errors}
    assert by_index == {1: "VALIDATION_ERROR", 3: "VALIDATION_ERROR"}, (
        f"expected VALIDATION_ERROR at indices 1 and 3 only, got {errors!r}"
    )
    assert len(errors) == 2, f"expected exactly two entries in Errors, got {errors!r}"

    # A later in-range write: once it reads back, the earlier batch has had its chance to land.
    late = metrics.batch_put_metrics(TrialComponentName=name, MetricData=[
        {"MetricName": "sentinel", "Timestamp": int(time.time()), "Step": 0, "Value": 4.5},
    ])
    assert late.get("Errors", []) == [], f"the in-range sentinel was refused: {late!r}"

    names = [m["MetricName"] for m in batch] + ["sentinel"]
    left = ctx.time_left()
    deadline = time.monotonic() + (120.0 if left is None else max(10.0, min(120.0, left - 60.0)))
    while True:
        seen = _values(metrics, arn, names)
        if seen["fresh"] and seen["yesterday"] and seen["sentinel"]:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the accepted items never became readable: {seen!r}")
        time.sleep(2.0)
    assert seen["fresh"] == [0.5], f"index 0 should read back 0.5, got {seen['fresh']!r}"
    assert seen["yesterday"] == [2.5], f"index 2 should read back 2.5, got {seen['yesterday']!r}"
    assert seen["sentinel"] == [4.5], f"the sentinel should read back 4.5, got {seen['sentinel']!r}"

    # Absence is graded on a fresh read taken after the later write is readable.
    settled = _values(metrics, arn, ["stale", "future"])
    assert settled["stale"] == [], f"the rejected past item was stored: {settled['stale']!r}"
    assert settled["future"] == [], f"the rejected future item was stored: {settled['future']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
