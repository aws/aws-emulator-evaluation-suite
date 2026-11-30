"""s3-tagfilter-alarm-describe-for-metric-ignores-dimension-order."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "s3-tagfilter-alarm-describe-for-metric-ignores-dimension-order"
GROUP = "alarm-on-filter-metric"
SERVICES = ["cloudwatch", "s3"]


#: The bucket's three metrics-configuration arms:
#: no filter, a prefix filter, and a single-tag filter. Only the third is tag-filtered.
_ARMS = (
    ("EntireBucket", None),
    ("ImportantPrefix", {"Prefix": "important/"}),
    ("ImportantTag", {"Tag": {"Key": "priority", "Value": "high"}}),
)


def _put_arms(ctx, bucket: str) -> None:
    """Install the three arms on the bucket; they are bucket sub-resources and go with it."""
    s3 = ctx.client("s3")
    for cfg_id, flt in _ARMS:
        doc: dict = {"Id": cfg_id}
        if flt is not None:
            doc["Filter"] = flt
        s3.put_bucket_metrics_configuration(Bucket=bucket, Id=cfg_id, MetricsConfiguration=doc)


@tags("axis:happy-path", "cap:c2", "concern:metrics", "plane:control")
def run(ctx) -> None:
    """A tag-filter alarm is found by DescribeAlarmsForMetric whichever order the two dimensions take.

    CloudWatch identifies a metric by its dimension SET, so BucketName,FilterId and
    FilterId,BucketName must name the same alarm, not fail or split.
    """

    bucket = _bucket(ctx, "ord")
    _put_arms(ctx, bucket)
    # The alarm is put with FilterId FIRST, the reverse of the order S3's own docs list them in.
    name = _alarm(ctx, bucket, None, label="ord", Dimensions=[
        {"Name": "FilterId", "Value": "ImportantTag"}, {"Name": "BucketName", "Value": bucket}])
    as_put = [{"Name": "FilterId", "Value": "ImportantTag"}, {"Name": "BucketName", "Value": bucket}]
    reversed_ = list(reversed(as_put))

    hit = _poll(lambda: _for_metric(ctx, "AllRequests", as_put), lambda r: r == [name],
                description="the alarm is found with the dimensions in the order they were put")
    assert hit == [name], f"the put order must find the alarm; got {hit!r}"
    other = _for_metric(ctx, "AllRequests", reversed_)
    assert other == [name], (
        f"a metric's identity is its dimension SET; the reversed order must find the same alarm, "
        f"got {other!r}")


def _bucket(ctx, label: str) -> str:
    """A fresh bucket in ctx.region, deleted at teardown (its metrics configurations go with it)."""
    s3 = ctx.client("s3")
    name = ctx.unique_name(f"sim2real-tfa-{label}-")
    kwargs: dict = {"Bucket": name}
    # Transport fork only, never an assertion: us-east-1 is the one region whose CreateBucket must
    # OMIT a LocationConstraint.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: ctx.client("s3").delete_bucket(Bucket=name))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name

def _alarm(ctx, bucket: str, filter_id: str | None, *, label: str, metric: str = "AllRequests",
           **overrides) -> str:
    """Put a metric alarm on an AWS/S3 metric keyed by BucketName (+ FilterId); return its name.

    The delete is registered BEFORE the put, so a put that half-succeeds still cannot leak, and
    DeleteAlarms of a name that never landed is a silent success on CloudWatch.
    """
    cw = ctx.client("cloudwatch")
    name = ctx.unique_name(f"sim2real-tfa-{label}-")
    ctx.on_cleanup(lambda: ctx.client("cloudwatch").delete_alarms(AlarmNames=[name]))
    dims = [{"Name": "BucketName", "Value": bucket}]
    if filter_id is not None:
        dims.append({"Name": "FilterId", "Value": filter_id})
    params = dict(
        AlarmName=name, Namespace="AWS/S3", MetricName=metric, Statistic="Sum", Period=60,
        EvaluationPeriods=1, Threshold=100.0, ComparisonOperator="GreaterThanThreshold",
        Dimensions=dims, Tags=[{"Key": "sim2real-behavioral", "Value": CHECK}],
    )
    params.update(overrides)
    cw.put_metric_alarm(**params)
    return name

def _poll(probe, predicate, *, timeout_s: float = 60.0, interval_s: float = 2.0,
          description: str = "condition"):
    """Re-read until predicate(result) holds or the deadline passes; a timeout is a FAIL."""
    deadline = time.monotonic() + timeout_s
    last = None
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description} not met within {timeout_s}s; last result {last!r}")
        time.sleep(interval_s)

def _for_metric(ctx, metric: str, dims: list[dict], **extra) -> list[str]:
    """Names DescribeAlarmsForMetric returns for one AWS/S3 metric and dimension set, sorted."""
    resp = ctx.client("cloudwatch").describe_alarms_for_metric(
        Namespace="AWS/S3", MetricName=metric, Dimensions=dims, **extra)
    return sorted(a["AlarmName"] for a in resp.get("MetricAlarms") or [])


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
