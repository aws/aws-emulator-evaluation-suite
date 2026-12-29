"""latency-metric-milliseconds-one-sample-per-request."""
from __future__ import annotations

import datetime
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "latency-metric-milliseconds-one-sample-per-request"
GROUP = "metrics"
SERVICES = ["cloudwatch", "nova-act"]
# Nova Act is served only in us-east-1, and it publishes its metrics there.
NOVA_REGION = "us-east-1"
NAMESPACE = "AWS/NovaAct"
OPERATION = "GetWorkflowDefinition"


def _unique_definition(ctx) -> str:
    return re.sub(r"[^a-zA-Z0-9_-]", "-", ctx.unique_name("sim2real-novaact-lat"))[:40]


def _remove(nova, name: str):
    def undo() -> None:
        try:
            nova.delete_workflow_definition(workflowDefinitionName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _latency_stats(cw, definition: str, since, **stat_kwargs) -> list:
    return cw.get_metric_statistics(
        Namespace=NAMESPACE,
        MetricName="Latency",
        Dimensions=[
            {"Name": "WorkflowDefinitionName", "Value": definition},
            {"Name": "Operation", "Value": OPERATION},
        ],
        StartTime=since,
        EndTime=since + datetime.timedelta(hours=1),
        Period=3600,
        **stat_kwargs,
    )["Datapoints"]


@tags("axis:happy-path", "cap:c2", "concern:metrics", "plane:control")
def run(ctx) -> None:
    """Nova Act records one Latency sample in Milliseconds per request, and the p50 and p99
    percentiles of those samples lie within their minimum and maximum.

    Reference: https://docs.aws.amazon.com/nova-act/latest/userguide/monitoring-overview.html
    """
    nova = ctx.client("nova-act", region=NOVA_REGION)
    cw = ctx.client("cloudwatch", region=NOVA_REGION)
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=5)

    name = _unique_definition(ctx)
    nova.create_workflow_definition(name=name, clientToken=uuid.uuid4().hex * 2)
    ctx.on_cleanup(_remove(nova, name))

    for _ in range(4):
        nova.get_workflow_definition(workflowDefinitionName=name)

    left = ctx.time_left()
    left = 300.0 if left is None else left
    deadline = time.monotonic() + min(240.0, max(30.0, left - 60.0))
    pause = 2.0
    while True:
        plain = _latency_stats(
            cw, name, since, Statistics=["SampleCount", "Sum", "Minimum", "Maximum"]
        )
        if sum(p["SampleCount"] for p in plain) >= 4:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"Latency never held 4 samples for the definition: {plain!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)

    assert len(plain) == 1, f"one hour-long period gave {len(plain)} datapoints: {plain!r}"
    point = plain[0]
    assert point["SampleCount"] == 4.0, f"four requests gave {point['SampleCount']!r} samples"
    assert point["Unit"] == "Milliseconds", f"Latency is published in {point['Unit']!r}"
    assert 0 < point["Minimum"] <= point["Maximum"], f"Latency bounds are {point!r}"
    # Four samples, each within the bounds, total between four minimums and four maximums.
    assert point["Minimum"] * 4 <= point["Sum"] <= point["Maximum"] * 4, (
        f"Latency totals {point['Sum']!r} ms outside four times its bounds: {point!r}"
    )

    tails = _latency_stats(cw, name, since, ExtendedStatistics=["p50", "p99"])
    assert len(tails) == 1, f"percentile read gave {len(tails)} datapoints: {tails!r}"
    p50 = tails[0]["ExtendedStatistics"]["p50"]
    p99 = tails[0]["ExtendedStatistics"]["p99"]
    assert point["Minimum"] <= p50 <= p99 <= point["Maximum"], (
        f"p50 {p50!r} and p99 {p99!r} fall outside [{point['Minimum']!r}, {point['Maximum']!r}]"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
