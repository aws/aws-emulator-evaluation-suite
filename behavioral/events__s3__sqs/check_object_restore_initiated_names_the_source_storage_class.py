"""object-restore-initiated-names-the-source-storage-class."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "object-restore-initiated-names-the-source-storage-class"
GROUP = "eventing"
SERVICES = ["events", "s3", "sqs"]

_DELIVERY_BUDGET_S = 300.0
_WARMUP_BUDGET_S = 120.0
_WARMUP_ROUND_S = 15.0
_KEY = "archive/data.csv"
_RESTORE_INITIATED = "Object Restore Initiated"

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


def _collect_until(sqs, url: str, key: str, done, budget_s: float) -> list[dict]:
    """Envelopes naming ``key`` until ``done(envelopes)`` holds or ``budget_s`` runs out."""
    got: list[dict] = []
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline and not done(got):
        got += [e for e in _receive(sqs, url) if e["detail"]["object"]["key"] == key]
    return got

def _prove_route_live(s3, sqs, url: str, bucket: str, budget_s: float) -> None:
    """A rule just attached, and a queue policy just set, are eventually consistent: an object
    created before either has propagated never reaches the queue. Puts disposable objects on
    throwaway keys until one's "Object Created" envelope turns up, so the measured action below
    runs only once the route is actually live."""
    deadline = time.monotonic() + budget_s
    attempt = 0
    while time.monotonic() < deadline:
        probe_key = f"route-check/{attempt}"
        attempt += 1
        s3.put_object(Bucket=bucket, Key=probe_key, Body=b"route-check")
        round_deadline = min(deadline, time.monotonic() + _WARMUP_ROUND_S)
        while time.monotonic() < round_deadline:
            hits = [e for e in _receive(sqs, url) if e.get("detail-type") == "Object Created"
                    and e.get("detail", {}).get("object", {}).get("key") == probe_key]
            if hits:
                return
    raise AssertionError(
        f"no warm-up Object Created reached the queue within {budget_s:.0f}s of attaching the rule")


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


@tags("axis:happy-path", "cap:c4", "concern:eventing", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """An "Object Restore Initiated" event for a GLACIER object names the storage class being
    restored from in detail.source-storage-class.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/ev-events.html
    """
    s3 = ctx.client("s3")
    sqs = ctx.client("sqs")
    bucket = _bucket(ctx, s3, "sim2real-behav-s3ri-")
    url = _wire(ctx, bucket)
    s3.put_bucket_notification_configuration(
        Bucket=bucket, NotificationConfiguration={"EventBridgeConfiguration": {}})
    ctx.on_cleanup(lambda: s3.put_bucket_notification_configuration(
        Bucket=bucket, NotificationConfiguration={}))
    _prove_route_live(s3, sqs, url, bucket, _WARMUP_BUDGET_S)

    key = f"glacier/{_KEY}"
    s3.put_object(Bucket=bucket, Key=key, Body=b"id\n1\n", StorageClass="GLACIER")
    s3.restore_object(Bucket=bucket, Key=key, RestoreRequest={
        "Days": 1, "GlacierJobParameters": {"Tier": "Expedited"}})
    # EventBridge does not guarantee delivery order, and an Expedited restore can finish fast
    # enough that "Completed" is delivered before "Initiated"; keep receiving past any earlier
    # "Completed" and stop as soon as this restore's "Initiated" has turned up.
    envelopes = _collect_until(
        sqs, url, key,
        lambda got: any(e["detail-type"] == _RESTORE_INITIATED for e in got),
        _DELIVERY_BUDGET_S)
    initiated = [e for e in envelopes if e["detail-type"] == _RESTORE_INITIATED]
    assert initiated, (
        f"no {_RESTORE_INITIATED!r} for the GLACIER object within {_DELIVERY_BUDGET_S}s; "
        f"saw {[e['detail-type'] for e in envelopes]!r}"
    )
    source = initiated[0]["detail"].get("source-storage-class")
    assert source == "GLACIER", f"source-storage-class was {source!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
