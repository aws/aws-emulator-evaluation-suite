"""multi-object-delete-counts-in-delete-requests."""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from botocore.config import Config

from behavioral_harness import tags

CHECK = "multi-object-delete-counts-in-delete-requests"
GROUP = "metric-emission"
SERVICES = ["cloudwatch", "s3"]

_FILTER_ID = "sim2realmultidelete"
#: A new metrics configuration can take up to 15 minutes before CloudWatch tracks it.
_WARMUP_BUDGET_S = 1200.0
_COUNT_BUDGET_S = 600.0
_QUIET_GAP_S = 120
_SAME_MINUTE_BUDGET_S = 120.0


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _sum(cw, bucket: str, metric: str, start: datetime) -> float:
    resp = cw.get_metric_statistics(
        Namespace="AWS/S3", MetricName=metric,
        Dimensions=[{"Name": "BucketName", "Value": bucket}, {"Name": "FilterId", "Value": _FILTER_ID}],
        StartTime=start, EndTime=datetime.now(timezone.utc) + timedelta(minutes=2),
        Period=60, Statistics=["Sum"],
    )
    return sum(p["Sum"] for p in resp["Datapoints"])


def _poll(probe, predicate, timeout_s: float, interval_s: float, what: str):
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} not met within {timeout_s}s (last observed: {last!r})")
        time.sleep(interval_s)


# timing:real-time — metric: 60 s https://docs.aws.amazon.com/AmazonS3/latest/userguide/metrics-dimensions.html
@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:metrics", "dp:api", "plane:data",
      "timing:real-time")
def run(ctx) -> None:
    """Each DeleteObjects (Multi-Object Delete) request counts once in AWS/S3 DeleteRequests and
    AllRequests for a whole-bucket request-metrics filter, beside a PutObject positive control.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/metrics-dimensions.html
    """
    s3 = ctx.client("s3", config=Config(request_checksum_calculation="when_required"))
    cw = ctx.client("cloudwatch")
    bucket = ctx.unique_name("sim2real-behav-mdel-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, bucket))
    s3.put_bucket_metrics_configuration(Bucket=bucket, Id=_FILTER_ID, MetricsConfiguration={"Id": _FILTER_ID})
    ctx.on_cleanup(lambda: s3.delete_bucket_metrics_configuration(Bucket=bucket, Id=_FILTER_ID))

    # Warm-up: keep writing until the filter's series exists, so the measured window is tracked.
    warm_start = datetime.now(timezone.utc) - timedelta(minutes=1)

    def warm() -> float:
        s3.put_object(Bucket=bucket, Key="warmup", Body=b"w")
        return _sum(cw, bucket, "PutRequests", warm_start)

    _poll(warm, lambda n: n >= 1, _WARMUP_BUDGET_S, 30.0, "the filter's PutRequests series appearing")
    time.sleep(_QUIET_GAP_S)

    start = datetime.now(timezone.utc).replace(second=0, microsecond=0)
    for i in range(3):
        s3.put_object(Bucket=bucket, Key=f"batch/{i}", Body=b"x")
    first = s3.delete_objects(Bucket=bucket, Delete={"Objects": [{"Key": "batch/0"}, {"Key": "batch/1"}]})
    second = s3.delete_objects(Bucket=bucket, Delete={"Objects": [{"Key": "batch/2"}]})
    assert not first.get("Errors") and not second.get("Errors"), (first.get("Errors"), second.get("Errors"))

    puts = _poll(lambda: _sum(cw, bucket, "PutRequests", start), lambda n: n >= 3,
                 _COUNT_BUDGET_S, 20.0, "PutRequests counting the 3 measured PUTs")
    assert puts == 3, f"PutRequests over the measured window was {puts}, expected 3"
    # The DeleteObjects requests share the PUTs' minute, so their datapoints publish with them.
    deletes = _poll(lambda: _sum(cw, bucket, "DeleteRequests", start), lambda n: n >= 2,
                    _SAME_MINUTE_BUDGET_S, 20.0, "DeleteRequests counting the 2 DeleteObjects requests")
    assert deletes == 2, (
        f"DeleteRequests over the measured window was {deletes}; each Multi-Object Delete request "
        "counts once, so 2 were expected"
    )
    total = _poll(lambda: _sum(cw, bucket, "AllRequests", start), lambda n: n >= 5,
                  _SAME_MINUTE_BUDGET_S, 20.0, "AllRequests counting the 3 PUTs and 2 DeleteObjects requests")
    assert total == 5, f"AllRequests over the measured window was {total}, expected 3 PUT + 2 DeleteObjects = 5"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
