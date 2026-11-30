"""s3-tagfilter-alarm-set-state-is-recorded-in-alarm-history."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "s3-tagfilter-alarm-set-state-is-recorded-in-alarm-history"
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


@tags("axis:happy-path", "cap:c4", "concern:metrics", "concern:representation", "plane:control")
def run(ctx) -> None:
    """SetAlarmState's forced transition is recorded durably in the alarm's own history.

    The StateUpdate item carries the old/new state and reason verbatim, apart from the
    ConfigurationUpdate creation item, and a sibling alarm with no FilterId dimension never sees it.
    """

    cw = ctx.client("cloudwatch")
    bucket = _bucket(ctx, "hist")
    _put_arms(ctx, bucket)
    name = _alarm(ctx, bucket, "ImportantTag", label="hist")
    sibling = _alarm(ctx, bucket, None, label="hist-sibling")
    reason = "sim2real probe: the tag arm breached"
    cw.set_alarm_state(AlarmName=name, StateValue="ALARM", StateReason=reason)

    # The DURABLE record. The live StateValue is not asserted: with no datapoints the next
    # evaluation moves it back to INSUFFICIENT_DATA, and catching ALARM would be sampling luck.
    items = _poll(
        lambda: cw.describe_alarm_history(AlarmName=name, HistoryItemType="StateUpdate")[
            "AlarmHistoryItems"],
        lambda r: len(r) >= 1, description="the forced transition is in the alarm history")
    first = items[-1]  # newest first; the earliest StateUpdate is the forced one
    assert first["HistorySummary"] == "Alarm updated from INSUFFICIENT_DATA to ALARM", (
        f"the first state update must record INSUFFICIENT_DATA -> ALARM; got {first!r}")
    assert first["AlarmType"] == "MetricAlarm", f"the item names the alarm type; got {first!r}"
    data = json.loads(first["HistoryData"])
    assert data["oldState"]["stateValue"] == "INSUFFICIENT_DATA", f"oldState wrong: {data!r}"
    assert data["newState"] == {"stateValue": "ALARM", "stateReason": reason}, (
        f"newState must carry the forced value and reason verbatim; got {data['newState']!r}")

    created = cw.describe_alarm_history(AlarmName=name, HistoryItemType="ConfigurationUpdate")[
        "AlarmHistoryItems"]
    assert [h["HistorySummary"] for h in created] == [f'Alarm "{name}" created'], (
        f"the HistoryItemType filter must separate the creation item; got {created!r}")

    # Isolation: the sibling alarm shares BucketName, Namespace and MetricName with the forced
    # alarm and carries no FilterId dimension, so a history keyed by metric identity rather than
    # by AlarmName would leak the forced transition onto it.
    sibling_history = cw.describe_alarm_history(
        AlarmName=sibling, HistoryItemType="StateUpdate")["AlarmHistoryItems"]
    assert sibling_history == [], (
        f"a sibling alarm on a different FilterId must see no StateUpdate from the forced alarm; "
        f"got {sibling_history!r}")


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
