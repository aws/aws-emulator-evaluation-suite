"""s3-tagfilter-alarm-math-alarm-rejected-when-namespace-is-also-set."""

from __future__ import annotations


from behavioral_harness import tags

CHECK = "s3-tagfilter-alarm-math-alarm-rejected-when-namespace-is-also-set"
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
    """A metric-math alarm on the tag arm is rejected when it also sets a top-level Namespace.

    Metrics and the single-metric members are mutually exclusive: a caller who copies
    Namespace='AWS/S3' onto a math alarm gets ValidationError, not a merged document.
    """

    cw = ctx.client("cloudwatch")
    bucket = _bucket(ctx, "mns")
    _put_arms(ctx, bucket)
    name = ctx.unique_name("sim2real-tfa-mns-")
    ctx.on_cleanup(lambda: ctx.client("cloudwatch").delete_alarms(AlarmNames=[name]))
    base = dict(AlarmName=name, EvaluationPeriods=1, Threshold=5.0,
                ComparisonOperator="GreaterThanThreshold")
    metrics = _math_metrics(bucket)

    got = _error(lambda: cw.put_metric_alarm(**base, Metrics=metrics, Namespace="AWS/S3"))
    assert got == ("ValidationError", "Namespace should not be set if list of Metrics is set."), (
        f"a math alarm that also sets a top-level Namespace must be rejected with ValidationError "
        f"and say why; got {got!r}")
    assert _metric_alarm_names(ctx, AlarmNames=[name]) == [], "the rejected alarm must not exist"

    # Positive control: the well-formed Metrics list alone is accepted under the same name.
    cw.put_metric_alarm(**base, Metrics=metrics)
    assert _metric_alarm_names(ctx, AlarmNames=[name]) == [name], (
        "the control math alarm must be stored")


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
        ComparisonOperator="GreaterThanThreshold", Metrics=_math_metrics(bucket))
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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
