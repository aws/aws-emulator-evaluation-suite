"""s3-tagfilter-alarm-delete-of-an-unknown-name-is-a-silent-success."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "s3-tagfilter-alarm-delete-of-an-unknown-name-is-a-silent-success"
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


@tags("axis:happy-path", "cap:c2", "concern:metrics", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A batch DeleteAlarms mixing a real tag-arm alarm with a never-created ghost name still succeeds.

    It unindexes only the real alarm from its FilterId, leaving its S3 arm and a sibling alarm on
    another FilterId unaffected.
    """

    s3 = ctx.client("s3")
    cw = ctx.client("cloudwatch")
    bucket = _bucket(ctx, "del")
    _put_arms(ctx, bucket)
    real = _alarm(ctx, bucket, "ImportantTag", label="del-tag")
    keep = _alarm(ctx, bucket, "ImportantPrefix", label="del-pfx")
    ghost = real + "-never-created"
    tag_dims = [{"Name": "BucketName", "Value": bucket}, {"Name": "FilterId", "Value": "ImportantTag"}]
    pfx_dims = [{"Name": "BucketName", "Value": bucket},
                {"Name": "FilterId", "Value": "ImportantPrefix"}]

    # Positive control: before any delete, each alarm is indexed under its own arm.
    before = _poll(
        lambda: (_for_metric(ctx, "AllRequests", tag_dims), _for_metric(ctx, "AllRequests", pfx_dims)),
        lambda r: r == ([real], [keep]), description="each alarm is indexed under its own FilterId")
    assert before == ([real], [keep]), (
        f"before delete the tag and prefix arms must index {real!r} and {keep!r}; got {before!r}")

    code, msg = _error(lambda: cw.delete_alarms(AlarmNames=[ghost]))
    assert code == _SUCCEEDED, (
        f"DeleteAlarms of a name that never existed returns success, not ResourceNotFound; got "
        f"{code!r} {msg!r}")

    code, msg = _error(lambda: cw.delete_alarms(AlarmNames=[real, ghost]))
    assert code == _SUCCEEDED, (
        f"a batch mixing a real and an unknown name must succeed; got {code!r} {msg!r}")

    after = _poll(
        lambda: (_for_metric(ctx, "AllRequests", tag_dims), _for_metric(ctx, "AllRequests", pfx_dims)),
        lambda r: r == ([], [keep]), description="the deleted alarm drops out of the tag arm's index")
    assert after == ([], [keep]), (
        f"deleting {real!r} must unindex only the tag arm and leave the prefix arm's {keep!r} in "
        f"place; got {after!r}")

    cfg = s3.get_bucket_metrics_configuration(Bucket=bucket, Id="ImportantTag")["MetricsConfiguration"]
    assert cfg == {"Id": "ImportantTag", "Filter": {"Tag": {"Key": "priority", "Value": "high"}}}, (
        f"deleting the alarm must never cascade to the S3 metrics-configuration arm it watched; got "
        f"{cfg!r}")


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

_SUCCEEDED = "<succeeded>"


def _error(fn) -> tuple[str, str]:
    """(code, message) of the ClientError fn() raises, or (_SUCCEEDED, "") when it SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    return _SUCCEEDED, ""

def _for_metric(ctx, metric: str, dims: list[dict]) -> list[str]:
    """Names DescribeAlarmsForMetric returns for one AWS/S3 metric and dimension set, sorted."""
    resp = ctx.client("cloudwatch").describe_alarms_for_metric(
        Namespace="AWS/S3", MetricName=metric, Dimensions=dims)
    return sorted(a["AlarmName"] for a in resp.get("MetricAlarms") or [])

def _poll(probe, predicate, *, timeout_s: float = 60.0, interval_s: float = 2.0,
          description: str = "condition"):
    """Re-read until predicate(result) holds or the deadline passes; a timeout is a FAIL."""
    deadline = time.monotonic() + timeout_s
    last = None
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description} not met within {timeout_s}s; last result {last!r}")
        time.sleep(interval_s)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
