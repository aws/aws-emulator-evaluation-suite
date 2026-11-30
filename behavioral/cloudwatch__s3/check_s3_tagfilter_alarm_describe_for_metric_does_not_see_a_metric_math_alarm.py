"""s3-tagfilter-alarm-describe-for-metric-does-not-see-a-metric-math-alarm."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "s3-tagfilter-alarm-describe-for-metric-does-not-see-a-metric-math-alarm"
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
    """DescribeAlarmsForMetric returns a plain alarm on the tag arm's series but not a math alarm on it.

    The lookup does not see an alarm that reaches the metric only through metric math, even though
    DescribeAlarms lists both; the plain alarm on the identical series is the positive control.
    """

    bucket = _bucket(ctx, "mathfm")
    _put_arms(ctx, bucket)
    dims = [{"Name": "BucketName", "Value": bucket}, {"Name": "FilterId", "Value": "ImportantTag"}]
    math = _math_alarm(ctx, bucket, label="mathfm")
    # Positive control on the same series: a plain alarm on the SAME metric identity.
    plain = _alarm(ctx, bucket, "ImportantTag", label="mathfm-plain", metric="4xxErrors")

    hit = _poll(lambda: _for_metric(ctx, "4xxErrors", dims), lambda r: plain in r,
                description=f"DescribeAlarmsForMetric lists the plain alarm {plain!r}")
    assert hit == [plain], (
        f"DescribeAlarmsForMetric indexes single-metric alarms only; for the tag arm's 4xxErrors it "
        f"must return the plain alarm and NOT the metric-math alarm {math!r}; got {hit!r}")
    listed = _metric_alarm_names(ctx, AlarmNames=[math, plain])
    assert listed == sorted([math, plain]), (
        f"both alarms exist and DescribeAlarms lists both; got {listed!r}")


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
        Dimensions=dims, Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    params.update(overrides)
    cw.put_metric_alarm(**params)
    return name

def _math_alarm(ctx, bucket: str, *, label: str) -> str:
    """A metric-math alarm whose only input is the tag arm's 4xxErrors series; return its name."""
    name = ctx.unique_name(f"sim2real-tfa-{label}-")
    ctx.on_cleanup(lambda: ctx.client("cloudwatch").delete_alarms(AlarmNames=[name]))
    ctx.client("cloudwatch").put_metric_alarm(
        AlarmName=name, EvaluationPeriods=1, Threshold=5.0,
        ComparisonOperator="GreaterThanThreshold", Metrics=_math_metrics(bucket),
        Tags=[{"Key": "sim2real", "Value": CHECK}])
    return name


def _math_metrics(bucket: str) -> list[dict]:
    return [
        {"Id": "m1", "ReturnData": False, "MetricStat": {
            "Metric": {"Namespace": "AWS/S3", "MetricName": "4xxErrors", "Dimensions": [
                {"Name": "BucketName", "Value": bucket},
                {"Name": "FilterId", "Value": "ImportantTag"}]},
            "Period": 60, "Stat": "Sum"}},
        {"Id": "e1", "Expression": "m1*2", "Label": "doubled", "ReturnData": True},
    ]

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

def _metric_alarm_names(ctx, **kwargs) -> list[str]:
    """Names of the MetricAlarms DescribeAlarms returns for kwargs, following NextToken."""
    cw = ctx.client("cloudwatch")
    out: list[str] = []
    token = None
    while True:
        resp = cw.describe_alarms(**kwargs, **({"NextToken": token} if token else {}))
        out += [a["AlarmName"] for a in resp.get("MetricAlarms") or []]
        token = resp.get("NextToken")
        if not token:
            return sorted(out)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
