"""batch-put-metrics-eleven-items-all-stored."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-put-metrics-eleven-items-all-stored"
GROUP = "state"
SERVICES = ["sagemaker-metrics"]

_COUNT = 11  # one past the documented ten-item maximum of MetricData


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


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A BatchPutMetrics call with eleven MetricData items answers no Errors and stores every item,
    the eleventh included, each readable under its own metric name.

    Reference: https://docs.aws.amazon.com/sagemaker/latest/APIReference/API_metrics_BatchPutMetrics.html
    """
    sm = ctx.client("sagemaker")
    # The SDK refuses a list above the member's maximum before sending it.
    metrics = ctx.client("sagemaker-metrics", config=Config(parameter_validation=False))

    name = ctx.unique_name("sim2real-behav-eleven-").lower()
    tc = sm.create_trial_component(TrialComponentName=name, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda n=name: _delete_component(sm, n))
    arn = tc["TrialComponentArn"]
    assert arn.endswith(f"/{name}"), f"CreateTrialComponent returned ARN {arn!r}"

    when = int(time.time())
    items = [
        {"MetricName": f"layer{i:02d}_norm", "Timestamp": when, "Step": 7, "Value": 1.5 * i}
        for i in range(_COUNT)
    ]
    resp = metrics.batch_put_metrics(TrialComponentName=name, MetricData=items)
    assert resp.get("Errors") == [], f"an {_COUNT}-item batch reported Errors {resp.get('Errors')!r}"

    queries = [
        {
            "MetricName": item["MetricName"],
            "ResourceArn": arn,
            "MetricStat": "Last",
            "Period": "IterationNumber",
            "XAxisType": "IterationNumber",
        }
        for item in items
    ]
    want = [[item["Value"]] for item in items]
    left = ctx.time_left()
    limit = 120.0 if left is None else max(5.0, min(120.0, left - 60.0))
    deadline = time.monotonic() + limit
    # Each series becomes readable after ingestion; poll until all eleven are there.
    while True:
        results = metrics.batch_get_metrics(MetricQueries=queries)["MetricQueryResults"]
        values = [r.get("MetricValues") for r in results]
        if values == want:
            break
        if time.monotonic() > deadline:
            missing = [q["MetricName"] for q, v in zip(queries, values) if not v]
            raise AssertionError(
                f"after {limit:.0f}s {len(missing)} series were still unreadable: {missing!r}; "
                f"values {values!r}"
            )
        time.sleep(2.0)

    statuses = {r.get("Status") for r in results}
    assert statuses == {"Complete"}, f"read-back statuses were {statuses!r}, expected only Complete"
    steps = [r.get("XAxisValues") for r in results]
    assert steps == [[7]] * _COUNT, f"read-back steps were {steps!r}, expected [7] for every item"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
