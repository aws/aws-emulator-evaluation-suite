"""s3-tagfilter-alarm-put-rejected-for-a-period-of-forty-five-seconds."""

from __future__ import annotations


from behavioral_harness import tags

CHECK = "s3-tagfilter-alarm-put-rejected-for-a-period-of-forty-five-seconds"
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
    """PutMetricAlarm on the tag arm's series is rejected for Period=45 and accepted for Period=30.

    S3 request metrics are one-minute series, but the alarm period rule is CloudWatch's own: 10,
    20, 30 or a multiple of 60, so an emulator that only enforces the model's integer bound accepts 45.
    """

    cw = ctx.client("cloudwatch")
    bucket = _bucket(ctx, "p45")
    _put_arms(ctx, bucket)
    dims = [{"Name": "BucketName", "Value": bucket}, {"Name": "FilterId", "Value": "ImportantTag"}]
    name = ctx.unique_name("sim2real-tfa-p45-")
    ctx.on_cleanup(lambda: ctx.client("cloudwatch").delete_alarms(AlarmNames=[name]))

    code, msg = _error(lambda: _alarm_params_put(cw, name, dims, Period=45))
    assert code == "ValidationError", (
        f"a 45 s alarm period must be rejected with ValidationError; got {code!r} {msg!r}")
    assert msg == 'Period must be 10, 20, 30 or a multiple of 60', f"the rejection must say why; got {msg!r}"
    assert _metric_alarm_names(ctx, AlarmNames=[name]) == [], "the rejected alarm must not exist"

    # Positive control: the nearest valid value is accepted under the same name.
    _alarm_params_put(cw, name, dims, Period=30)
    assert _metric_alarm_names(ctx, AlarmNames=[name]) == [name], (
        "the control put must store the alarm")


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

def _error(fn) -> tuple[str, str]:
    """(code, message) of the ClientError fn() raises; a success fails the check."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")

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

def _alarm_params_put(cw, name: str, dims: list[dict], **overrides) -> None:
    """One PutMetricAlarm on an AWS/S3 AllRequests series with the given dimensions."""
    params = dict(
        AlarmName=name, Namespace="AWS/S3", MetricName="AllRequests", Statistic="Sum", Period=60,
        EvaluationPeriods=1, Threshold=100.0, ComparisonOperator="GreaterThanThreshold",
        Dimensions=dims,
    )
    params.update(overrides)
    cw.put_metric_alarm(**params)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
