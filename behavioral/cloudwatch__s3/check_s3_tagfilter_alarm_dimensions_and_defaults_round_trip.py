"""s3-tagfilter-alarm-dimensions-and-defaults-round-trip."""

from __future__ import annotations


from behavioral_harness import tags

CHECK = "s3-tagfilter-alarm-dimensions-and-defaults-round-trip"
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
    """An AWS/S3 alarm round-trips its BucketName+FilterId dimension pair in put order, fills in
    CloudWatch's documented defaults (ActionsEnabled, empty action lists, INSUFFICIENT_DATA with
    the initial-creation reason) and omits every field it never set.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/APIReference/API_DescribeAlarms.html
    """

    cw = ctx.client("cloudwatch")
    bucket = _bucket(ctx, "rt")
    _put_arms(ctx, bucket)
    name = _alarm(ctx, bucket, "ImportantTag", label="rt")

    found = cw.describe_alarms(AlarmNames=[name])["MetricAlarms"]
    assert len(found) == 1, f"DescribeAlarms must return exactly the one alarm {name!r}; got {found!r}"
    alarm = found[0]

    # Declared values survive, the dimension list in the order it was put.
    assert alarm["Dimensions"] == [
        {"Name": "BucketName", "Value": bucket}, {"Name": "FilterId", "Value": "ImportantTag"},
    ], f"the BucketName+FilterId pair must round-trip exactly; got {alarm['Dimensions']!r}"
    declared = {k: alarm.get(k) for k in ("Namespace", "MetricName", "Statistic", "Period",
                                          "EvaluationPeriods", "Threshold", "ComparisonOperator")}
    assert declared == {
        "Namespace": "AWS/S3", "MetricName": "AllRequests", "Statistic": "Sum", "Period": 60,
        "EvaluationPeriods": 1, "Threshold": 100.0, "ComparisonOperator": "GreaterThanThreshold",
    }, f"every declared scalar must come back as set; got {declared!r}"

    # Defaults are applied, not left absent.
    defaults = {k: alarm.get(k) for k in ("ActionsEnabled", "OKActions", "AlarmActions",
                                          "InsufficientDataActions", "StateValue", "StateReason")}
    assert defaults == {
        "ActionsEnabled": True, "OKActions": [], "AlarmActions": [], "InsufficientDataActions": [],
        "StateValue": "INSUFFICIENT_DATA", "StateReason": "Unchecked: Initial alarm creation",
    }, f"a fresh alarm must carry the documented defaults; got {defaults!r}"
    assert alarm["AlarmArn"].endswith(f":alarm:{name}"), (
        f"the alarm ARN must end in :alarm:<name>; got {alarm['AlarmArn']!r}")

    # Omissions stay omissions: nothing this check did not set may be filled in.
    filled = sorted(k for k in ("TreatMissingData", "Unit", "ExtendedStatistic", "Metrics",
                                "DatapointsToAlarm", "AlarmDescription",
                                "EvaluateLowSampleCountPercentile", "ThresholdMetricId")
                    if k in alarm)
    assert filled == [], f"keys never set must be ABSENT from the alarm document; found {filled!r}"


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
    s3.put_bucket_tagging(
        Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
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
        Dimensions=dims,
    )
    params.update(overrides)
    params.setdefault("Tags", [{"Key": "sim2real", "Value": CHECK}])
    cw.put_metric_alarm(**params)
    return name


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
