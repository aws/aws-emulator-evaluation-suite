"""batch-get-metrics-unknown-x-axis-type-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-metrics-unknown-x-axis-type-rejected"
GROUP = "validation"
SERVICES = ["sagemaker-metrics"]

_SERIES = "epoch_loss"
_VALUES = [0.9, 0.6, 0.4]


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


def _query(arn: str, x_axis: str) -> dict:
    return {
        "MetricName": _SERIES,
        "ResourceArn": arn,
        "MetricStat": "Last",
        "Period": "IterationNumber",
        "XAxisType": x_axis,
    }


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A query whose XAxisType is not IterationNumber or Timestamp gets a per-query ValidationError
    with no values, while the same query on the IterationNumber axis in that request reads the series.

    Reference: https://docs.aws.amazon.com/sagemaker/latest/APIReference/API_metrics_MetricQuery.html
    """
    sm = ctx.client("sagemaker")
    # botocore does not check enum values, but turning validation off keeps the body as written.
    metrics = ctx.client("sagemaker-metrics", config=Config(parameter_validation=False))

    component = ctx.unique_name("sim2real-behav-xaxis-").lower()
    created = sm.create_trial_component(
        TrialComponentName=component,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda n=component: _delete_component(sm, n))
    arn = created["TrialComponentArn"]
    assert arn.endswith(f"/{component}"), f"CreateTrialComponent returned ARN {arn!r}"

    stamp = int(time.time())
    put = metrics.batch_put_metrics(
        TrialComponentName=component,
        MetricData=[
            {"MetricName": _SERIES, "Timestamp": stamp, "Step": step, "Value": value}
            for step, value in enumerate(_VALUES)
        ],
    )
    assert put.get("Errors") == [], f"writing the series reported per-item errors: {put!r}"

    # Written points become readable after a short ingestion delay; poll the legal query until
    # every step is there.
    left = ctx.time_left()
    deadline = time.monotonic() + (120.0 if left is None else max(5.0, min(120.0, left - 60.0)))
    while True:
        results = metrics.batch_get_metrics(
            MetricQueries=[_query(arn, "IterationNumber"), _query(arn, "Epoch")]
        )["MetricQueryResults"]
        control = results[0] if results else {}
        if control.get("Status") == "Complete" and control.get("MetricValues") == _VALUES:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the written series never became readable; last answer {results!r}")
        time.sleep(2.0)

    assert len(results) == 2, f"two queries were sent, {len(results)} results came back: {results!r}"
    assert control.get("XAxisValues") == [0, 1, 2], (
        f"the IterationNumber query returned steps {control.get('XAxisValues')!r}, expected [0, 1, 2]"
    )

    refused = results[1]
    assert refused.get("Status") == "ValidationError", (
        f"XAxisType 'Epoch' answered Status {refused.get('Status')!r}, expected 'ValidationError'"
    )
    expected = "XAxisType must be IterationNumber when Period is IterationNumber"
    assert refused.get("Message") == expected, (
        f"XAxisType 'Epoch' answered Message {refused.get('Message')!r}, expected {expected!r}"
    )
    assert not refused.get("MetricValues") and not refused.get("XAxisValues"), (
        f"the refused query still returned points: {refused!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
