"""batch-get-metrics-unknown-period-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-metrics-unknown-period-rejected"
GROUP = "validation"
SERVICES = ["sagemaker-metrics"]

_SERIES = "val_accuracy"
_POINTS = {0: 0.31, 1: 0.58, 2: 0.74, 3: 0.81}


def _delete_component(sm, name: str) -> None:
    """Delete trial component ``name``; done once a read finds it gone or its deletion under way.

    Deletion runs in the background, so the component reads back as Deleting for a while.
    """
    try:
        sm.delete_trial_component(TrialComponentName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFound":
            raise
    try:
        status = sm.describe_trial_component(TrialComponentName=name).get("Status") or {}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFound":
            return
        raise
    if status.get("PrimaryStatus") != "Deleting":
        raise AssertionError(f"trial component {name!r} is not being deleted: status {status!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """On the IterationNumber axis a Period outside OneMinute, FiveMinute, OneHour and IterationNumber
    gets a per-query ValidationError and no points; Period IterationNumber beside it reads the series.

    Reference: https://docs.aws.amazon.com/sagemaker/latest/APIReference/API_metrics_MetricQuery.html
    """
    sm = ctx.client("sagemaker")
    metrics = ctx.client("sagemaker-metrics", config=Config(parameter_validation=False))

    component = ctx.unique_name("sim2real-behav-period-").lower()
    resp = sm.create_trial_component(
        TrialComponentName=component, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )
    ctx.on_cleanup(lambda n=component: _delete_component(sm, n))
    arn = resp["TrialComponentArn"]
    assert arn.endswith(f"/{component}"), f"CreateTrialComponent returned ARN {arn!r}"

    now = int(time.time())
    written = metrics.batch_put_metrics(
        TrialComponentName=component,
        MetricData=[
            {"MetricName": _SERIES, "Timestamp": now, "Step": s, "Value": v}
            for s, v in _POINTS.items()
        ],
    )
    assert written.get("Errors") == [], f"the write reported per-item errors: {written!r}"

    def query(period: str) -> dict:
        return {
            "MetricName": _SERIES,
            "ResourceArn": arn,
            "MetricStat": "Last",
            "Period": period,
            "XAxisType": "IterationNumber",
        }

    want_steps, want_values = list(_POINTS), list(_POINTS.values())
    left = ctx.time_left()
    budget = 120.0 if left is None else max(5.0, min(120.0, left - 60.0))
    deadline = time.monotonic() + budget
    # Points are readable only after ingestion; poll until the legal query sees all of them.
    while True:
        answer = metrics.batch_get_metrics(
            MetricQueries=[query("IterationNumber"), query("TenMinute")]
        )["MetricQueryResults"]
        legal = answer[0] if answer else {}
        if legal.get("Status") == "Complete" and legal.get("XAxisValues") == want_steps:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"series not readable within {budget:.0f}s; last answer {answer!r}")
        time.sleep(2.0)

    assert len(answer) == 2, f"expected one result per query (2), got {answer!r}"
    assert legal.get("MetricValues") == want_values, (
        f"Period IterationNumber read values {legal.get('MetricValues')!r}, expected {want_values!r}"
    )

    bad = answer[1]
    message = "Period must be IterationNumber when XAxisType is IterationNumber"
    assert (bad.get("Status"), bad.get("Message")) == ("ValidationError", message), (
        f"Period 'TenMinute' answered {(bad.get('Status'), bad.get('Message'))!r}, "
        f"expected {('ValidationError', message)!r}"
    )
    assert not bad.get("XAxisValues") and not bad.get("MetricValues"), (
        f"Period 'TenMinute' still returned points: {bad!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
