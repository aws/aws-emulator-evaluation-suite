"""describe-anomaly-detectors-max-results-zero-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-anomaly-detectors-max-results-zero-rejected"
GROUP = "pagination"
SERVICES = ["cloudwatch"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; an unexpected success raises with the response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected MaxResults=0 to be refused, but the call returned {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeAnomalyDetectors refuses a MaxResults of 0, below the minimum page size of 1, with
    a ValidationError, while its legal neighbour MaxResults=1 lists the namespace's detector.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/APIReference/API_DescribeAnomalyDetectors.html
    """
    # Client-side validation would stop MaxResults=0 before it is sent.
    cw = ctx.client("cloudwatch", config=Config(parameter_validation=False))
    namespace = ctx.unique_name("sim2real-cw-adzero-")
    detector = {"Namespace": namespace, "MetricName": "Depth", "Stat": "Average"}
    cw.put_anomaly_detector(SingleMetricAnomalyDetector=detector)
    ctx.on_cleanup(_teardown(
        lambda: cw.delete_anomaly_detector(SingleMetricAnomalyDetector=detector),
        "ResourceNotFoundException",
    ))

    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(1.0, min(60.0, left - 10.0)))
    while True:
        at_min = cw.describe_anomaly_detectors(Namespace=namespace, MaxResults=1)["AnomalyDetectors"]
        if at_min:
            break
        if time.monotonic() > deadline:
            raise AssertionError("MaxResults=1 never listed the namespace's one detector")
        time.sleep(1.0)
    stats = [d["SingleMetricAnomalyDetector"]["Stat"] for d in at_min]
    assert stats == ["Average"], f"MaxResults=1 listed stats {stats!r}, expected the one 'Average' detector"

    got = _refusal(lambda: cw.describe_anomaly_detectors(Namespace=namespace, MaxResults=0))
    expected = (
        "ValidationError",
        "1 validation error detected: Value '0' at 'maxResults' failed to satisfy constraint: "
        "Member must have value greater than or equal to 1",
    )
    assert got == expected, f"MaxResults=0 was refused with {got!r}, expected {expected!r}"

    after = cw.describe_anomaly_detectors(Namespace=namespace, MaxResults=1)["AnomalyDetectors"]
    after_stats = [d["SingleMetricAnomalyDetector"]["Stat"] for d in after]
    assert after_stats == ["Average"], f"after the refusal the namespace lists {after_stats!r}, expected ['Average']"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
