"""batch-put-metrics-trial-component-name-case-keys-a-separate-series."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-put-metrics-trial-component-name-case-keys-a-separate-series"
GROUP = "representation"
SERVICES = ["sagemaker-metrics"]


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


def _series(metrics, arn: str, name: str) -> list:
    """(step, value) pairs of metric ``name`` on the IterationNumber axis of resource ``arn``."""
    got = metrics.batch_get_metrics(
        MetricQueries=[{
            "MetricName": name,
            "ResourceArn": arn,
            "MetricStat": "Last",
            "Period": "IterationNumber",
            "XAxisType": "IterationNumber",
        }]
    )["MetricQueryResults"][0]
    assert got["Status"] == "Complete", f"query on the series ended {got!r}"
    return sorted(zip((round(x) for x in got["XAxisValues"]), got["MetricValues"]))


def _wait_for_points(ctx, read, what: str) -> list:
    """Read until the series holds a point; ingestion is asynchronous."""
    left = ctx.time_left()
    deadline = time.monotonic() + (120.0 if left is None else max(10.0, min(120.0, left - 60.0)))
    while True:
        points = read()
        if points:
            return points
        if time.monotonic() > deadline:
            raise AssertionError(f"no point became readable for {what}")
        time.sleep(2.0)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """BatchPutMetrics keys metrics by the exact TrialComponentName: a write under the upper-case
    form of a lower-case component's name is accepted, lands in its own series and never joins
    the component's series read through the component's ARN.

    Reference: https://docs.aws.amazon.com/sagemaker/latest/APIReference/API_metrics_BatchPutMetrics.html
    """
    sm = ctx.client("sagemaker")
    metrics = ctx.client("sagemaker-metrics")
    name = ctx.unique_name("sim2real-tc-case-").lower()
    created = sm.create_trial_component(
        TrialComponentName=name, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )
    ctx.on_cleanup(_teardown(lambda n=name: sm.delete_trial_component(TrialComponentName=n),
                             "ResourceNotFound"))
    arn = created["TrialComponentArn"]
    assert arn.endswith(f":experiment-trial-component/{name}"), (
        f"trial component ARN does not end with its lower-case name: tail {arn.rsplit(':', 1)[-1]!r}"
    )
    upper_arn = arn[: -len(name)] + name.upper()

    now = int(time.time())
    exact = metrics.batch_put_metrics(
        TrialComponentName=name,
        MetricData=[{"MetricName": "loss", "Timestamp": now, "Step": 0, "Value": 1.25}],
    )
    assert exact.get("Errors", []) == [], f"write under the exact name reported {exact.get('Errors')!r}"
    shouted = metrics.batch_put_metrics(
        TrialComponentName=name.upper(),
        MetricData=[{"MetricName": "loss", "Timestamp": now, "Step": 1, "Value": 7.5}],
    )
    assert shouted.get("Errors", []) == [], (
        f"write under the upper-case name reported {shouted.get('Errors')!r}"
    )

    upper_points = _wait_for_points(ctx, lambda: _series(metrics, upper_arn, "loss"),
                                    "the upper-case name's series")
    assert upper_points == [(1, 7.5)], (
        f"the upper-case name's series should hold only step 1 = 7.5, got {upper_points!r}"
    )
    own_points = _wait_for_points(ctx, lambda: _series(metrics, arn, "loss"),
                                  "the component's own series")
    assert own_points == [(0, 1.25)], (
        f"the component's series should hold only its exact-name write (step 0 = 1.25), "
        f"got {own_points!r}"
    )
    # A second read after both series are visible: the upper-case write never merges in.
    again = _series(metrics, arn, "loss")
    assert again == [(0, 1.25)], f"the component's series changed on a later read: {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
