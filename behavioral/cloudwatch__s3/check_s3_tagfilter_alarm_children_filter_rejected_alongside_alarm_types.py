"""s3-tagfilter-alarm-children-filter-rejected-alongside-alarm-types."""

from __future__ import annotations


from behavioral_harness import tags

CHECK = "s3-tagfilter-alarm-children-filter-rejected-alongside-alarm-types"
GROUP = "alarm-on-filter-metric"
SERVICES = ["cloudwatch", "s3"]


#: The bucket's three metrics-configuration arms:
#: no filter, a prefix filter, and a single-tag filter. Only the third is tag-filtered.
_ARMS = (
    ("EntireBucket", None),
    ("ImportantPrefix", {"Prefix": "important/"}),
    ("ImportantTag", {"Tag": {"Key": "priority", "Value": "high"}}),
)

#: DescribeAlarms' exclusion list for a relationship filter (ChildrenOfAlarmName,
#: ParentsOfAlarmName): the other selectors it may never be combined with.
_RELATIONSHIP_EXCLUDED_PARAMS = "ActionPrefix, AlarmNamePrefix, AlarmNames, AlarmTypes, StateValue"


def _put_arms(ctx, bucket: str) -> None:
    """Install the three arms on the bucket; they are bucket sub-resources and go with it."""
    s3 = ctx.client("s3")
    for cfg_id, flt in _ARMS:
        doc: dict = {"Id": cfg_id}
        if flt is not None:
            doc["Filter"] = flt
        s3.put_bucket_metrics_configuration(Bucket=bucket, Id=cfg_id, MetricsConfiguration=doc)


@tags("axis:rejection", "cap:c1", "concern:metrics", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeAlarms rejects a relationship filter combined with any other selector.

    ChildrenOfAlarmName and ParentsOfAlarmName are exclusive with AlarmTypes, AlarmNamePrefix and
    the other selectors, a cross-parameter rule the model cannot express; the filter alone answers.
    """

    cw = ctx.client("cloudwatch")
    bucket = _bucket(ctx, "cfx")
    _put_arms(ctx, bucket)
    child = _alarm(ctx, bucket, "ImportantTag", label="cfx-tag")
    parent = _composite(ctx, f'ALARM("{child}")', label="cfx")

    code, msg = _error(lambda: cw.describe_alarms(ChildrenOfAlarmName=parent,
                                                  AlarmTypes=["MetricAlarm"]))
    assert code == "ValidationError", (
        f"ChildrenOfAlarmName combined with AlarmTypes must be rejected; got {code!r} {msg!r}")
    assert msg == (
        f"ChildrenOfAlarmName requests cannot be used with the following parameters: "
        f"{_RELATIONSHIP_EXCLUDED_PARAMS}"
    ), f"the rejection must name the incompatible parameters exactly; got {msg!r}"
    code, msg = _error(lambda: cw.describe_alarms(ParentsOfAlarmName=child,
                                                  AlarmNamePrefix="sim2real-"))
    assert code == "ValidationError", (
        f"ParentsOfAlarmName combined with AlarmNamePrefix must be rejected; got {code!r} {msg!r}")
    assert msg == (
        f"ParentsOfAlarmName requests cannot be used with the following parameters: "
        f"{_RELATIONSHIP_EXCLUDED_PARAMS}"
    ), f"the rejection must name the incompatible parameters exactly; got {msg!r}"

    # Positive control: the relationship filters alone are accepted and answer.
    kids = cw.describe_alarms(ChildrenOfAlarmName=parent)["MetricAlarms"]
    assert [a["AlarmName"] for a in kids] == [child], (
        f"ChildrenOfAlarmName alone must return the child; got {kids!r}")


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
    cw.put_metric_alarm(**params)
    return name

def _composite(ctx, rule: str, *, label: str) -> str:
    """Put a composite alarm; its delete is registered first and pops before its children's."""
    name = ctx.unique_name(f"sim2real-tfa-{label}-")
    ctx.on_cleanup(lambda: ctx.client("cloudwatch").delete_alarms(AlarmNames=[name]))
    ctx.client("cloudwatch").put_composite_alarm(AlarmName=name, AlarmRule=rule.format(name=name))
    return name

def _error(fn) -> tuple[str, str]:
    """(code, message) of the ClientError fn() raises; a success fails the check."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
