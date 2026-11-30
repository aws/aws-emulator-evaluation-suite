"""s3-tagfilter-alarm-delete-rejected-while-a-composite-depends-on-it."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-tagfilter-alarm-delete-rejected-while-a-composite-depends-on-it"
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


@tags("axis:rejection", "cap:c1", "concern:metrics", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteAlarms refuses the tag-filter alarm while a composite depends on it, but the S3
    metrics configuration backing its FilterId dimension deletes freely regardless: CloudWatch's
    referential check is scoped to its own alarm graph, not to S3.
    """

    cw = ctx.client("cloudwatch")
    s3 = ctx.client("s3")
    bucket = _bucket(ctx, "cdep")
    _put_arms(ctx, bucket)
    child = _alarm(ctx, bucket, "ImportantTag", label="cdep-tag")
    parent = _composite(ctx, f'ALARM("{child}")', label="cdep")

    expected = f"Cannot delete {child} as there are composite alarm(s) depending on it."
    code, msg = _error(lambda: cw.delete_alarms(AlarmNames=[child]))
    assert (code, msg) == ("ValidationError", expected), (
        f"deleting a metric alarm a composite depends on must fail with ValidationError "
        f"{expected!r}; got {code!r} {msg!r}")
    still = _metric_alarm_names(ctx, AlarmNames=[child])
    assert still == [child], f"the refused delete must leave the alarm in place; got {still!r}"

    # The dependency CloudWatch just enforced lives entirely in its own alarm graph: deleting the
    # S3 metrics configuration that originated the blocked alarm's FilterId dimension succeeds
    # regardless, and the alarm and the composite that depends on it are unaffected by it.
    s3.delete_bucket_metrics_configuration(Bucket=bucket, Id="ImportantTag")
    remaining_arms = sorted(
        c["Id"] for c in s3.list_bucket_metrics_configurations(Bucket=bucket)["MetricsConfigurationList"])
    assert remaining_arms == ["EntireBucket", "ImportantPrefix"], (
        f"deleting the ImportantTag arm must not be blocked by the alarm depending on its "
        f"FilterId; got {remaining_arms!r}")
    unaffected = _metric_alarm_names(ctx, AlarmNames=[child])
    assert unaffected == [child], (
        f"the alarm must survive the unrelated S3-side delete; got {unaffected!r}")
    composites = cw.describe_alarms(AlarmNames=[parent], AlarmTypes=["CompositeAlarm"])["CompositeAlarms"]
    assert [a["AlarmName"] for a in composites] == [parent], (
        f"the composite must survive the unrelated S3-side delete; got {composites!r}")

    # And the CloudWatch-side block is unchanged by it: the alarm is still unreachable because
    # the composite still names it, not because of anything S3 knows about the FilterId.
    code, msg = _error(lambda: cw.delete_alarms(AlarmNames=[child]))
    assert (code, msg) == ("ValidationError", expected), (
        f"the composite dependency must still block the alarm delete after the unrelated S3-side "
        f"delete; got {code!r} {msg!r}")

    # Positive control: once the composite is gone the same delete succeeds.
    cw.delete_alarms(AlarmNames=[parent])
    code, msg = _error(lambda: cw.delete_alarms(AlarmNames=[child]))
    assert code == _SUCCEEDED, (
        f"with no dependent composite the delete must succeed; got {code!r} {msg!r}")
    gone = _metric_alarm_names(ctx, AlarmNames=[child])
    assert gone == [], f"the alarm must be gone after the permitted delete; got {gone!r}"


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

_SUCCEEDED = "<succeeded>"


def _error(fn) -> tuple[str, str]:
    """(code, message) of the ClientError fn() raises, or (_SUCCEEDED, "") when it SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    return _SUCCEEDED, ""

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
