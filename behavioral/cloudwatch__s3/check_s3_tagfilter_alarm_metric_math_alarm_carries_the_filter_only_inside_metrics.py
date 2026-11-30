"""s3-tagfilter-alarm-metric-math-alarm-carries-the-filter-only-inside-metrics."""

from __future__ import annotations


from behavioral_harness import tags

CHECK = "s3-tagfilter-alarm-metric-math-alarm-carries-the-filter-only-inside-metrics"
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


@tags("axis:happy-path", "cap:c1", "concern:metrics", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A metric-math alarm on the tag arm's series names it only inside Metrics, not at the top level.

    The alarm document has no top-level Namespace, MetricName or Statistic and an EMPTY top-level
    Dimensions list, so a survey that filters alarms on Namespace=='AWS/S3' misses it.
    """

    cw = ctx.client("cloudwatch")
    bucket = _bucket(ctx, "math")
    _put_arms(ctx, bucket)
    name = _math_alarm(ctx, bucket, label="math")

    found = cw.describe_alarms(AlarmNames=[name])["MetricAlarms"]
    assert len(found) == 1, f"the math alarm must be a MetricAlarm; DescribeAlarms gave {found!r}"
    alarm = found[0]
    top = sorted(k for k in ("Namespace", "MetricName", "Statistic", "ExtendedStatistic", "Period",
                             "Unit") if k in alarm)
    assert top == [], (
        f"a metric-math alarm carries no single-metric identity at the top level; found {top!r}")
    assert alarm.get("Dimensions") == [], (
        f"the top-level Dimensions of a math alarm comes back as an EMPTY list; got "
        f"{alarm.get('Dimensions')!r}")
    assert alarm["Metrics"] == _math_metrics(bucket), (
        f"the Metrics list must round-trip exactly, the FilterId nested in MetricStat.Metric; got "
        f"{alarm['Metrics']!r}")
    inner = {d["Name"]: d["Value"] for d in alarm["Metrics"][0]["MetricStat"]["Metric"]["Dimensions"]}
    assert inner == {"BucketName": bucket, "FilterId": "ImportantTag"}, (
        f"the tag arm's identity is reachable only inside Metrics[0]; got {inner!r}")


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
    return name

def _math_alarm(ctx, bucket: str, *, label: str) -> str:
    """A metric-math alarm whose only input is the tag arm's 4xxErrors series; return its name."""
    name = ctx.unique_name(f"sim2real-tfa-{label}-")
    ctx.on_cleanup(lambda: ctx.client("cloudwatch").delete_alarms(AlarmNames=[name]))
    ctx.client("cloudwatch").put_metric_alarm(
        AlarmName=name, EvaluationPeriods=1, Threshold=5.0,
        ComparisonOperator="GreaterThanThreshold", Metrics=_math_metrics(bucket),
        Tags=[{"Key": "sim2real-behavioral", "Value": "alarm-on-filter-metric"}])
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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
