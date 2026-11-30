"""s3-tagfilter-alarm-join-on-filter-id-selects-only-the-tag-arm."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "s3-tagfilter-alarm-join-on-filter-id-selects-only-the-tag-arm"
GROUP = "alarm-on-filter-metric"
SERVICES = ["cloudwatch", "s3"]


#: Three metrics-configuration arms on the same bucket: no filter, a prefix filter, and a
#: single-tag filter. Only the third is tag-filtered.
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
    """Joining alarms to a bucket's tag-filtered config ids through FilterId selects only that arm.

    A BucketName-only join also counts alarms on the whole-bucket arm, the prefix arm and a
    storage metric with no FilterId at all; only the FilterId join isolates the tag-arm consumer.
    """

    s3 = ctx.client("s3")
    bucket = _bucket(ctx, "join")
    _put_arms(ctx, bucket)
    # Three decoys on the same bucket: the whole-bucket arm, the prefix arm, and a daily storage
    # metric that carries BucketName but no FilterId at all.
    decoys = sorted([
        _alarm(ctx, bucket, "EntireBucket", label="join-all"),
        _alarm(ctx, bucket, "ImportantPrefix", label="join-pfx"),
        _alarm(ctx, bucket, None, label="join-size", metric="BucketSizeBytes", Statistic="Average",
               Period=86400, Dimensions=[{"Name": "BucketName", "Value": bucket},
                                         {"Name": "StorageType", "Value": "StandardStorage"}]),
    ])

    def derive() -> tuple[list[str], list[str], list[str]]:
        """(tag-filtered config ids, alarms naming the bucket, alarms on a tag-filtered id)."""
        cfgs = s3.list_bucket_metrics_configurations(Bucket=bucket).get(
            "MetricsConfigurationList") or []
        tagged = sorted(c["Id"] for c in cfgs
                        if (c.get("Filter") or {}).get("Tag")
                        or ((c.get("Filter") or {}).get("And") or {}).get("Tags"))
        on_bucket, on_tagged = [], []
        for a in _metric_alarms(ctx):
            dims = {d["Name"]: d["Value"] for d in a.get("Dimensions") or []}
            if a.get("Namespace") != "AWS/S3" or dims.get("BucketName") != bucket:
                continue
            on_bucket.append(a["AlarmName"])
            if dims.get("FilterId") in tagged:
                on_tagged.append(a["AlarmName"])
        return tagged, sorted(on_bucket), sorted(on_tagged)

    tagged, on_bucket, on_tagged = _poll(
        derive, lambda r: len(r[1]) == 3, description="all three decoy alarms are listed")
    assert tagged == ["ImportantTag"], (
        f"exactly the single-tag arm is tag-filtered; the predicate selected {tagged!r}")
    assert on_bucket == decoys, (
        f"a BucketName-only join must see all three decoys {decoys!r}; it saw {on_bucket!r}")
    assert on_tagged == [], (
        f"no alarm watches the ImportantTag series yet, so the FilterId join must select nothing; "
        f"it selected {on_tagged!r}")

    # Now give the tag arm a consumer: the same derivation must select it and only it.
    consumer = _alarm(ctx, bucket, "ImportantTag", label="join-tag")
    tagged, on_bucket, on_tagged = _poll(
        derive, lambda r: len(r[1]) == 4, description="the consumer alarm is listed")
    assert on_tagged == [consumer], (
        f"after an alarm is put on FilterId=ImportantTag the join must select exactly it; got "
        f"{on_tagged!r} out of {on_bucket!r}")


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
        Dimensions=dims,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    params.update(overrides)
    cw.put_metric_alarm(**params)
    return name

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

def _metric_alarms(ctx) -> list[dict]:
    """Every MetricAlarm in the region, following NextToken."""
    cw = ctx.client("cloudwatch")
    out: list[dict] = []
    token = None
    while True:
        resp = cw.describe_alarms(**({"NextToken": token} if token else {}))
        out += resp.get("MetricAlarms") or []
        token = resp.get("NextToken")
        if not token:
            return out


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
