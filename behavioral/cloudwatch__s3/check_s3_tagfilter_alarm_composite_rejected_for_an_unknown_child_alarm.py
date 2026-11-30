"""s3-tagfilter-alarm-composite-rejected-for-an-unknown-child-alarm."""

from __future__ import annotations


from behavioral_harness import tags

CHECK = "s3-tagfilter-alarm-composite-rejected-for-an-unknown-child-alarm"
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
    """A composite rule naming one real alarm and one nonexistent alarm is rejected wholesale, the
    refusal names only the missing alarm, and the rejected attempt leaves the real alarm's parent
    list untouched.
    """

    cw = ctx.client("cloudwatch")
    bucket = _bucket(ctx, "cbad")
    _put_arms(ctx, bucket)
    child = _alarm(ctx, bucket, "ImportantTag", label="cbad-tag")
    missing = child + "-absent"

    bad = ctx.unique_name("sim2real-tfa-cbad-")
    ctx.on_cleanup(lambda: ctx.client("cloudwatch").delete_alarms(AlarmNames=[bad]))
    code, msg = _error(lambda: cw.put_composite_alarm(
        AlarmName=bad, AlarmRule=f'ALARM("{child}") AND ALARM("{missing}")'))
    assert code == "ValidationError", (
        f"a composite rule mixing a real and a nonexistent alarm must be rejected with "
        f"ValidationError; got {code!r} {msg!r}")
    assert msg == (
        "Could not save the composite alarm as alarms "
        f"[arn:aws:cloudwatch:{ctx.region}:{ctx.account}:alarm:{missing}] "
        "in the alarm rule do not exist"
    ), (
        f"the refusal must name only the missing alarm, not the real one the rule also "
        f"references; got {msg!r}")
    gone = cw.describe_alarms(AlarmNames=[bad], AlarmTypes=["CompositeAlarm"])["CompositeAlarms"]
    assert gone == [], f"the rejected composite must not have been stored; got {gone!r}"
    orphan_parents = cw.describe_alarms(ParentsOfAlarmName=child)["CompositeAlarms"]
    assert orphan_parents == [], (
        f"the rejected mixed rule must not have registered {bad} as {child}'s parent; "
        f"got {orphan_parents!r}")

    # Positive control: the real alarm alone, with no missing co-reference, is accepted — so the
    # rejection above is attributable to the missing alarm, not to referencing a tag-filter alarm.
    good = _composite(ctx, f'ALARM("{child}")', label="cbad-ok")
    ok = cw.describe_alarms(AlarmNames=[good], AlarmTypes=["CompositeAlarm"])["CompositeAlarms"]
    assert [a["AlarmName"] for a in ok] == [good], (
        f"a composite over the existing alarm must be stored; got {ok!r}")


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
