"""s3-tagfilter-alarm-put-rejected-for-duplicate-dimension-names."""

from __future__ import annotations


from behavioral_harness import tags

CHECK = "s3-tagfilter-alarm-put-rejected-for-duplicate-dimension-names"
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
    """PutMetricAlarm is rejected when an alarm names two FilterId dimensions at once.

    Dimension names must be unique, and the rejection names the duplicate rather than silently
    keeping the first or the last; the unchanged store and the accepted control confirm it.
    """

    cw = ctx.client("cloudwatch")
    bucket = _bucket(ctx, "dup")
    _put_arms(ctx, bucket)
    name = ctx.unique_name("sim2real-tfa-dup-")
    ctx.on_cleanup(lambda: ctx.client("cloudwatch").delete_alarms(AlarmNames=[name]))
    code, msg = _error(lambda: _alarm_params_put(cw, name, [
        {"Name": "FilterId", "Value": "ImportantTag"},
        {"Name": "FilterId", "Value": "ImportantPrefix"},
        {"Name": "BucketName", "Value": bucket}]))
    assert code == "ValidationError", (
        f"two FilterId dimensions on one alarm must be rejected with ValidationError; got "
        f"{code!r} {msg!r}")
    assert msg == "Dimension names must be unique (duplicate: FilterId)", (
        f"the message must name the duplicate; got {msg!r}")
    assert _metric_alarm_names(ctx, AlarmNames=[name]) == [], "the rejected alarm must not exist"

    # Positive control: one FilterId is accepted under the same name.
    _alarm_params_put(cw, name, [{"Name": "FilterId", "Value": "ImportantTag"},
                                 {"Name": "BucketName", "Value": bucket}])
    assert _metric_alarm_names(ctx, AlarmNames=[name]) == [name], (
        "with distinct dimension names the alarm must be stored")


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
