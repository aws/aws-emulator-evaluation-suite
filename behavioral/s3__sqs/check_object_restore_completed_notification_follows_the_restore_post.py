"""object-restore-completed-notification-follows-the-restore-post."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "object-restore-completed-notification-follows-the-restore-post"
GROUP = "eventing"
SERVICES = ["s3", "sqs"]

#: An Expedited restore from S3 Glacier Flexible Retrieval completes in 1-5 minutes.
_RESTORE_BUDGET_S = 240.0
#: Once HeadObject reports the restored copy, the completion notification has max(floor, 3 x the
#: measured ObjectRestore:Post delivery latency) to arrive, capped by the ceiling.
_GRACE_FLOOR_S = 10.0
_GRACE_CEILING_S = 120.0
_KEY = "archive/report.csv"


def _receive(sqs, url: str) -> list[dict]:
    resp = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=10)
    msgs = resp.get("Messages", [])
    if msgs:
        sqs.delete_message_batch(QueueUrl=url, Entries=[
            {"Id": f"d{i}", "ReceiptHandle": m["ReceiptHandle"]} for i, m in enumerate(msgs)])
    return [json.loads(m["Body"]) for m in msgs]


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


@tags("axis:happy-path", "cap:c4", "concern:eventing", "dp:api", "plane:data")
def run(ctx) -> None:
    """A queue subscribed to s3:ObjectRestore:* receives ObjectRestore:Post when the restore is
    requested and ObjectRestore:Completed, with its restore expiry, once HeadObject reports the
    restored copy.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/notification-how-to-event-types-and-destinations.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/notification-content-structure.html
    """
    s3 = ctx.client("s3")
    sqs = ctx.client("sqs")
    bucket = ctx.unique_name("sim2real-behav-rstq-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, bucket))

    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-behav-rstq-"))["QueueUrl"]
    ctx.on_cleanup(lambda: sqs.delete_queue(QueueUrl=url))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "s3.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": arn,
                       "Condition": {"ArnLike": {"aws:SourceArn": f"arn:aws:s3:::{bucket}"}}}],
    })})
    s3.put_bucket_notification_configuration(Bucket=bucket, NotificationConfiguration={
        "QueueConfigurations": [{"Id": "restore", "QueueArn": arn, "Events": ["s3:ObjectRestore:*"]}]})
    ctx.on_cleanup(lambda: s3.put_bucket_notification_configuration(
        Bucket=bucket, NotificationConfiguration={}))

    s3.put_object(Bucket=bucket, Key=_KEY, Body=b"id,total\n1,10\n", StorageClass="GLACIER")
    requested_at = time.monotonic()
    status = s3.restore_object(Bucket=bucket, Key=_KEY, RestoreRequest={
        "Days": 1, "GlacierJobParameters": {"Tier": "Expedited"}})["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 202, f"the first RestoreObject was answered {status}, expected 202 Accepted"

    records: list[dict] = []
    restored = None
    post_latency_s = None
    restored_at = None
    grace_s = _GRACE_CEILING_S
    deadline = time.monotonic() + _RESTORE_BUDGET_S
    while time.monotonic() < deadline:
        for body in _receive(sqs, url):
            records += [r for r in body.get("Records", []) if r["s3"]["object"]["key"] == _KEY]
        has_post = any(r["eventName"] == "ObjectRestore:Post" for r in records)
        has_completed = any(r["eventName"] == "ObjectRestore:Completed" for r in records)
        if has_post and has_completed:
            break
        if post_latency_s is None and has_post:
            post_latency_s = time.monotonic() - requested_at
            grace_s = min(max(_GRACE_FLOOR_S, 3.0 * post_latency_s), _GRACE_CEILING_S)
        restored = s3.head_object(Bucket=bucket, Key=_KEY).get("Restore")
        if restored_at is None and restored and 'ongoing-request="false"' in restored:
            restored_at = time.monotonic()
        if restored_at is not None:
            deadline = min(deadline, restored_at + grace_s)
    names = [r["eventName"] for r in records]
    assert "ObjectRestore:Post" in names, f"no ObjectRestore:Post arrived; events seen {names!r}"
    completed = [r for r in records if r["eventName"] == "ObjectRestore:Completed"]
    assert completed, (
        f"no ObjectRestore:Completed arrived within {grace_s:.0f}s (3 x the ObjectRestore:Post latency of "
        f"{post_latency_s}s, floor {_GRACE_FLOOR_S}s) of HeadObject reporting "
        f"Restore {restored!r}; events seen {names!r}"
    )
    data = completed[0].get("glacierEventData", {}).get("restoreEventData", {})
    assert data.get("lifecycleRestorationExpiryTime"), (
        f"ObjectRestore:Completed carries no restore expiry: glacierEventData {completed[0].get('glacierEventData')!r}"
    )
    head = s3.head_object(Bucket=bucket, Key=_KEY).get("Restore", "")
    assert 'ongoing-request="false"' in head, f"HeadObject Restore after completion is {head!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
