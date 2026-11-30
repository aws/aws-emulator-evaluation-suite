"""s3-tagfilter-alarm-put-rejected-for-an-extendedstatistic-above-p100."""

from __future__ import annotations


from behavioral_harness import tags

CHECK = "s3-tagfilter-alarm-put-rejected-for-an-extendedstatistic-above-p100"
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
    """PutMetricAlarm on the tag arm's series refuses an ExtendedStatistic above p100 with
    InvalidParameterValue naming the offending value; p100 itself, and a fractional in-range
    percentile such as p99.9, are accepted and stored verbatim on the same series.
    """

    cw = ctx.client("cloudwatch")
    bucket = _bucket(ctx, "sx")
    _put_arms(ctx, bucket)
    dims = [{"Name": "BucketName", "Value": bucket}, {"Name": "FilterId", "Value": "ImportantTag"}]
    name = ctx.unique_name("sim2real-tfa-sx-")
    ctx.on_cleanup(lambda: ctx.client("cloudwatch").delete_alarms(AlarmNames=[name]))

    code, msg = _error(lambda: _alarm_params_put(cw, name, dims, Statistic=None, ExtendedStatistic="p101"))
    assert (code, msg) == (
        "InvalidParameterValue",
        "The value p101 for parameter ExtendedStatistic is not supported.",
    ), f"an ExtendedStatistic above p100 must be rejected naming it; got {code!r} {msg!r}"
    assert _metric_alarm_names(ctx, AlarmNames=[name]) == [], "the rejected alarm must not exist"

    # Boundary control: p100 itself, immediately beside the rejected p101, is accepted and stored
    # verbatim -- the cliff is strictly above 100, not at it.
    _alarm_params_put(cw, name, dims, Statistic=None, ExtendedStatistic="p100")
    stored = _metric_alarm(ctx, name)
    assert stored is not None and stored.get("ExtendedStatistic") == "p100", (
        f"the boundary put of p100 must store ExtendedStatistic verbatim; got {stored!r}")

    # Positive control: an in-range fractional percentile is also accepted and stored verbatim.
    _alarm_params_put(cw, name, dims, Statistic=None, ExtendedStatistic="p99.9")
    stored = _metric_alarm(ctx, name)
    assert stored is not None and stored.get("ExtendedStatistic") == "p99.9", (
        f"the control put must store ExtendedStatistic verbatim; got {stored!r}")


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

def _metric_alarm(ctx, name: str) -> dict | None:
    """The one MetricAlarm named `name`, or None."""
    cw = ctx.client("cloudwatch")
    for page in cw.get_paginator("describe_alarms").paginate(AlarmNames=[name]):
        for a in page.get("MetricAlarms") or []:
            if a["AlarmName"] == name:
                return a
    return None

def _alarm_params_put(cw, name: str, dims: list[dict], **overrides) -> None:
    """One PutMetricAlarm on an AWS/S3 AllRequests series with the given dimensions.

    An override set to None drops the default entirely, so a caller testing ExtendedStatistic
    can omit Statistic rather than triggering the (unrelated) both-fields rejection.
    """
    params = dict(
        AlarmName=name, Namespace="AWS/S3", MetricName="AllRequests", Statistic="Sum", Period=60,
        EvaluationPeriods=1, Threshold=100.0, ComparisonOperator="GreaterThanThreshold",
        Dimensions=dims, Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    params.update(overrides)
    params = {k: v for k, v in params.items() if v is not None}
    cw.put_metric_alarm(**params)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
