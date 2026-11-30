"""s3-tagfilter-alarm-composite-parent-and-children-resolve-both-ways."""

from __future__ import annotations


from behavioral_harness import tags

CHECK = "s3-tagfilter-alarm-composite-parent-and-children-resolve-both-ways"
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
    """A composite alarm resolves as the parent of a tag-filtered metric alarm, and it as the child.

    DescribeAlarms resolves ChildrenOfAlarmName/ParentsOfAlarmName both ways; AlarmRule round-trips.
    """

    cw = ctx.client("cloudwatch")
    bucket = _bucket(ctx, "comp")
    _put_arms(ctx, bucket)
    tag_alarm = _alarm(ctx, bucket, "ImportantTag", label="comp-tag")
    pfx_alarm = _alarm(ctx, bucket, "ImportantPrefix", label="comp-pfx")
    parent = _composite(ctx, f'ALARM("{tag_alarm}") OR ALARM("{pfx_alarm}")', label="comp")

    kids = cw.describe_alarms(ChildrenOfAlarmName=parent)
    assert sorted(a["AlarmName"] for a in kids["MetricAlarms"]) == sorted([tag_alarm, pfx_alarm]), (
        f"ChildrenOfAlarmName must return both metric alarms the rule names; got "
        f"{kids['MetricAlarms']!r}")
    assert kids.get("CompositeAlarms") == [], (
        f"the composite has no composite children; got {kids.get('CompositeAlarms')!r}")

    parents = cw.describe_alarms(ParentsOfAlarmName=tag_alarm)
    assert [a["AlarmName"] for a in parents["CompositeAlarms"]] == [parent], (
        f"ParentsOfAlarmName on the tag-filter alarm must return the composite; got "
        f"{parents['CompositeAlarms']!r}")
    assert parents.get("MetricAlarms") == [], (
        f"a metric alarm has no metric-alarm parents; got {parents.get('MetricAlarms')!r}")
    stored = cw.describe_alarms(AlarmNames=[parent], AlarmTypes=["CompositeAlarm"])
    assert [a["AlarmRule"] for a in stored["CompositeAlarms"]] == [
        f'ALARM("{tag_alarm}") OR ALARM("{pfx_alarm}")'], (
        f"the AlarmRule must round-trip verbatim; got {stored['CompositeAlarms']!r}")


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

def _composite(ctx, rule: str, *, label: str) -> str:
    """Put a composite alarm; its delete is registered first and pops before its children's."""
    name = ctx.unique_name(f"sim2real-tfa-{label}-")
    ctx.on_cleanup(lambda: ctx.client("cloudwatch").delete_alarms(AlarmNames=[name]))
    ctx.client("cloudwatch").put_composite_alarm(
        AlarmName=name, AlarmRule=rule.format(name=name),
        Tags=[{"Key": "sim2real", "Value": CHECK}])
    return name


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
