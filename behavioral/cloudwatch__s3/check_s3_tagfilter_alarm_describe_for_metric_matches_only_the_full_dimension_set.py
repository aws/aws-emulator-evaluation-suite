"""s3-tagfilter-alarm-describe-for-metric-matches-only-the-full-dimension-set."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "s3-tagfilter-alarm-describe-for-metric-matches-only-the-full-dimension-set"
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
    """DescribeAlarmsForMetric finds a tag-filter alarm only through the full BucketName+FilterId set.

    A subset of the dimensions, another FilterId, another metric name, or a mismatched
    Statistic/Period must each match nothing; only the exact set finds the stored alarm.
    """

    bucket = _bucket(ctx, "fm")
    _put_arms(ctx, bucket)
    name = _alarm(ctx, bucket, "ImportantTag", label="fm")
    full = [{"Name": "BucketName", "Value": bucket}, {"Name": "FilterId", "Value": "ImportantTag"}]

    # Positive control first: the exact metric identity finds the alarm. This is also the barrier
    # that makes every absence below mean "did not match" rather than "not visible yet".
    hit = _poll(lambda: _for_metric(ctx, "AllRequests", full), lambda r: r == [name],
                description=f"DescribeAlarmsForMetric on the full dimension set returns {name!r}")
    assert hit == [name], f"the full dimension set must find exactly the alarm; got {hit!r}"

    # The bucket-wide series is a DIFFERENT metric: a subset of the dimensions is not a match.
    bucket_only = _for_metric(ctx, "AllRequests", full[:1])
    assert bucket_only == [], (
        f"BucketName alone names the bucket-wide series, not the FilterId series the alarm watches; "
        f"DescribeAlarmsForMetric must return nothing for it, got {bucket_only!r}")
    other_arm = _for_metric(ctx, "AllRequests",
                            [full[0], {"Name": "FilterId", "Value": "ImportantPrefix"}])
    assert other_arm == [], (
        f"a different FilterId on the same bucket is a different metric; got {other_arm!r}")
    other_metric = _for_metric(ctx, "GetRequests", full)
    assert other_metric == [], (
        f"the same dimensions under another MetricName are another metric; got {other_metric!r}")

    # The optional narrowing parameters filter on the alarm's own statistic and period.
    wrong_stat = _for_metric(ctx, "AllRequests", full, Statistic="Average")
    assert wrong_stat == [], f"Statistic=Average must exclude a Sum alarm; got {wrong_stat!r}"
    wrong_period = _for_metric(ctx, "AllRequests", full, Period=300)
    assert wrong_period == [], f"Period=300 must exclude a 60 s alarm; got {wrong_period!r}"
    right = _for_metric(ctx, "AllRequests", full, Statistic="Sum", Period=60)
    assert right == [name], f"Statistic=Sum, Period=60 must still find the alarm; got {right!r}"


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
