"""s3-tagfilter-alarm-reput-with-another-filter-id-moves-the-alarm."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "s3-tagfilter-alarm-reput-with-another-filter-id-moves-the-alarm"
GROUP = "alarm-on-filter-metric"
SERVICES = ["cloudwatch", "s3"]


#: Three metrics-configuration arms: no filter, a prefix filter, and a single-tag filter.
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
    """Re-putting the tag-filter alarm with the prefix arm's FilterId moves it off the tag arm.

    PutMetricAlarm upserts by AlarmName: the old metric stops finding the alarm, the new one finds
    it, one alarm exists, and the history records the creation and the update.
    """

    cw = ctx.client("cloudwatch")
    bucket = _bucket(ctx, "move")
    _put_arms(ctx, bucket)
    tag_dims = [{"Name": "BucketName", "Value": bucket}, {"Name": "FilterId", "Value": "ImportantTag"}]
    pfx_dims = [{"Name": "BucketName", "Value": bucket},
                {"Name": "FilterId", "Value": "ImportantPrefix"}]
    name = _alarm(ctx, bucket, "ImportantTag", label="move")
    indexed = _poll(lambda: _for_metric(ctx, "AllRequests", tag_dims), lambda r: r == [name],
                    description="the alarm is indexed under the tag arm")
    assert indexed == [name], f"before the upsert the alarm watches the tag arm; got {indexed!r}"

    # PutMetricAlarm is an upsert: the same name with the prefix arm's FilterId replaces it.
    _alarm_reput(cw, name, pfx_dims)
    on_pfx = _poll(lambda: _for_metric(ctx, "AllRequests", pfx_dims), lambda r: r == [name],
                   description="the alarm is indexed under the prefix arm")
    assert on_pfx == [name], f"the re-put alarm must watch the prefix arm; got {on_pfx!r}"
    on_tag = _for_metric(ctx, "AllRequests", tag_dims)
    assert on_tag == [], (
        f"after the upsert the tag arm has no consumer; the old index entry must be gone, got "
        f"{on_tag!r}")
    assert _metric_alarm_names(ctx, AlarmNamePrefix=name) == [name], (
        "the upsert must not have created a second alarm")

    history = _poll(
        lambda: [h["HistorySummary"] for h in cw.describe_alarm_history(
            AlarmName=name, HistoryItemType="ConfigurationUpdate")["AlarmHistoryItems"]],
        lambda r: len(r) >= 2, description="both configuration history items are recorded")
    assert sorted(history) == sorted([f'Alarm "{name}" created', f'Alarm "{name}" updated']), (
        f"the history must hold one 'created' and one 'updated' item; got {history!r}")


def _bucket(ctx, label: str) -> str:
    """A fresh bucket in ctx.region, deleted at teardown (its metrics configurations go with it)."""
    s3 = ctx.client("s3")
    name = ctx.unique_name(f"sim2real-tfa-{label}-")
    kwargs: dict = {"Bucket": name}
    # us-east-1 is the one region whose CreateBucket must omit a LocationConstraint.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: ctx.client("s3").delete_bucket(Bucket=name))
    return name

def _alarm(ctx, bucket: str, filter_id: str | None, *, label: str, metric: str = "AllRequests",
           **overrides) -> str:
    """Put a metric alarm on an AWS/S3 metric keyed by BucketName (+ FilterId); return its name.

    The delete is registered before the put; DeleteAlarms of a name that never landed succeeds.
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

def _for_metric(ctx, metric: str, dims: list[dict], **extra) -> list[str]:
    """Names DescribeAlarmsForMetric returns for one AWS/S3 metric and dimension set, sorted."""
    resp = ctx.client("cloudwatch").describe_alarms_for_metric(
        Namespace="AWS/S3", MetricName=metric, Dimensions=dims, **extra)
    return sorted(a["AlarmName"] for a in resp.get("MetricAlarms") or [])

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

def _alarm_reput(cw, name: str, dims: list[dict]) -> None:
    """Re-put an existing alarm under the same name with a different dimension set."""
    cw.put_metric_alarm(
        AlarmName=name, Namespace="AWS/S3", MetricName="AllRequests", Statistic="Sum", Period=60,
        EvaluationPeriods=1, Threshold=100.0, ComparisonOperator="GreaterThanThreshold",
        Dimensions=dims)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
