"""object-restore-completed-reaches-eventbridge-with-expiry-and-source-class."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "object-restore-completed-reaches-eventbridge-with-expiry-and-source-class"
GROUP = "eventing"
SERVICES = ["events", "s3", "sqs"]

#: An Expedited restore from S3 Glacier Flexible Retrieval completes in 1-5 minutes.
_RESTORE_BUDGET_S = 240.0
#: Once HeadObject reports the restored copy, the completion event has max(floor, 3 x the measured
#: Object Restore Initiated delivery latency) to arrive, capped by the ceiling.
_GRACE_FLOOR_S = 10.0
_GRACE_CEILING_S = 120.0
_KEY = "archive/ledger.csv"
#: EventBridge/S3 delivery is unordered; a fast Expedited restore can deliver Completed before
#: Initiated, so the loop waits for both detail-types rather than stopping on the first one seen.
_WANT_DETAIL_TYPES = {"Object Restore Initiated", "Object Restore Completed"}

def _receive(sqs, url: str) -> list[dict]:
    resp = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=10)
    msgs = resp.get("Messages", [])
    if msgs:
        sqs.delete_message_batch(QueueUrl=url, Entries=[
            {"Id": f"d{i}", "ReceiptHandle": m["ReceiptHandle"]} for i, m in enumerate(msgs)])
    return [json.loads(m["Body"]) for m in msgs]


def _wire(ctx, bucket: str) -> str:
    """A queue receiving every default-bus aws.s3 event for ``bucket``; returns its URL."""
    ev = ctx.client("events")
    sqs = ctx.client("sqs")
    account = ctx.client("sts").get_caller_identity()["Account"]
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-behav-s3eb-"))["QueueUrl"]
    ctx.on_cleanup(lambda: sqs.delete_queue(QueueUrl=url))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": arn,
                       "Condition": {"ArnLike": {
                           "aws:SourceArn": f"arn:aws:events:{ctx.region}:{account}:rule/*"}}}],
    })})
    rule = ctx.unique_name("sim2real-behav-s3eb-")
    ev.put_rule(Name=rule, State="ENABLED", EventPattern=json.dumps({
        "source": ["aws.s3"], "detail": {"bucket": {"name": [bucket]}}}))
    ctx.on_cleanup(lambda: ev.delete_rule(Name=rule))
    resp = ev.put_targets(Rule=rule, Targets=[{"Id": "q", "Arn": arn}])
    ctx.on_cleanup(lambda: ev.remove_targets(Rule=rule, Ids=["q"]))
    assert resp["FailedEntryCount"] == 0, f"put_targets failed: {resp.get('FailedEntries')!r}"
    return url


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _bucket(ctx, s3, prefix: str) -> str:
    bucket = ctx.unique_name(prefix)
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, bucket))
    return bucket


@tags("axis:happy-path", "cap:c4", "concern:eventing", "dp:api", "plane:data")
def run(ctx) -> None:
    """With EventBridge enabled, a completed restore of a GLACIER object reaches the default bus as
    "Object Restore Completed" carrying restore-expiry-time and source-storage-class GLACIER.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/ev-events.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/ev-mapping-troubleshooting.html
    """
    s3 = ctx.client("s3")
    sqs = ctx.client("sqs")
    bucket = _bucket(ctx, s3, "sim2real-behav-s3rc-")
    url = _wire(ctx, bucket)
    s3.put_bucket_notification_configuration(
        Bucket=bucket, NotificationConfiguration={"EventBridgeConfiguration": {}})
    ctx.on_cleanup(lambda: s3.put_bucket_notification_configuration(
        Bucket=bucket, NotificationConfiguration={}))

    s3.put_object(Bucket=bucket, Key=_KEY, Body=b"id,total\n1,10\n", StorageClass="GLACIER")
    requested_at = time.monotonic()
    s3.restore_object(Bucket=bucket, Key=_KEY, RestoreRequest={
        "Days": 1, "GlacierJobParameters": {"Tier": "Expedited"}})
    envelopes: list[dict] = []
    initiated_latency_s = None
    restored_at = None
    grace_s = _GRACE_CEILING_S
    deadline = time.monotonic() + _RESTORE_BUDGET_S
    while time.monotonic() < deadline:
        envelopes += [e for e in _receive(sqs, url) if e["detail"]["object"]["key"] == _KEY]
        seen_types = {e["detail-type"] for e in envelopes}
        if initiated_latency_s is None and "Object Restore Initiated" in seen_types:
            initiated_latency_s = time.monotonic() - requested_at
            grace_s = min(max(_GRACE_FLOOR_S, 3.0 * initiated_latency_s), _GRACE_CEILING_S)
        if restored_at is None and 'ongoing-request="false"' in s3.head_object(
                Bucket=bucket, Key=_KEY).get("Restore", ""):
            restored_at = time.monotonic()
        if restored_at is not None:
            deadline = min(deadline, restored_at + grace_s)
        if _WANT_DETAIL_TYPES <= seen_types:
            break
    types = [e["detail-type"] for e in envelopes]
    assert "Object Restore Initiated" in types, f"no Object Restore Initiated arrived; saw {types!r}"
    restore = s3.head_object(Bucket=bucket, Key=_KEY).get("Restore", "")
    completed = [e for e in envelopes if e["detail-type"] == "Object Restore Completed"]
    assert completed, (
        f"no Object Restore Completed arrived within {grace_s:.0f}s of the restore completing (3 x the "
        f"Object Restore Initiated latency of {initiated_latency_s}s, floor {_GRACE_FLOOR_S}s); HeadObject Restore is "
        f"{restore!r}; detail-types seen {types!r}"
    )
    detail = completed[0]["detail"]
    assert detail.get("source-storage-class") == "GLACIER", f"source-storage-class in {detail!r}"
    assert detail.get("restore-expiry-time"), f"restore-expiry-time missing from {detail!r}"
    assert 'ongoing-request="false"' in restore, f"HeadObject Restore after completion is {restore!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
