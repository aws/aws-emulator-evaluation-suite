"""source-ip-deny-on-the-uploader-address-rejects-a-direct-send-yet-admits-the-object-created-event."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "source-ip-deny-on-the-uploader-address-rejects-a-direct-send-yet-admits-the-object-created-event"
GROUP = "access-policy"
SERVICES = ["s3", "sqs"]

_MAX_SENDS = 10
_QUEUE_GONE = "AWS.SimpleQueueService.NonExistentQueue"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_bucket(s3, bucket):
    """Delete every object version and marker in the check's own bucket, then the bucket."""
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                  for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if doomed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _doc(partition, account, queue_arn, bucket, refuse):
    allow = {
        "Sid": "BucketNotifies", "Effect": "Allow",
        "Principal": {"Service": "s3.amazonaws.com"},
        "Action": "sqs:SendMessage", "Resource": queue_arn,
        "Condition": {"ArnLike": {"aws:SourceArn": f"arn:{partition}:s3:::{bucket}"},
                      "StringEquals": {"aws:SourceAccount": account}},
    }
    body = [allow]
    if refuse:
        body.append({
            "Sid": "UploaderAddressRefused", "Effect": "Deny",
            "Principal": {"AWS": f"arn:{partition}:iam::{account}:root",
                          "Service": "s3.amazonaws.com"},
            "Action": "sqs:SendMessage", "Resource": queue_arn,
            "Condition": {"IpAddress": {"aws:SourceIp": refuse}},
        })
    return json.dumps({"Version": "2012-10-17", "Statement": body})


def _probe_sends(sqs, url, label, expect_refusal):
    """Direct sends until the newest queue policy governs them: ``(body, error, accepted)``."""
    passed = []
    for i in range(_MAX_SENDS):
        body = f"{label}-{i}"
        try:
            sqs.send_message(QueueUrl=url, MessageBody=body)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied":
                raise
            if expect_refusal:
                return body, exc, passed
        else:
            passed.append(body)
            if not expect_refusal:
                return body, None, passed
        # The policy write reaches every queue host after a short spread.
        time.sleep(min(2 ** i, 10))
    raise AssertionError(
        f"{_MAX_SENDS} direct sends never found the queue "
        f"{'refusing' if expect_refusal else 'accepting'}; accepted {passed!r}"
    )


def _drain_until(sqs, url, match, budget_s=120.0):
    """Receive and delete until a body satisfies ``match``; return all bodies read."""
    read = []
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        resp = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5)
        for m in resp.get("Messages", []):
            read.append(m["Body"])
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
        if any(match(b) for b in read):
            return read
    raise AssertionError(f"no matching body within {budget_s:.0f}s; read {read!r}")


def _created_keys(body):
    try:
        records = json.loads(body).get("Records", [])
    except ValueError:
        return []
    return [(r.get("eventName"), r["s3"]["object"]["key"]) for r in records if "s3" in r]


def _is_test_event(body):
    try:
        return json.loads(body).get("Event") == "s3:TestEvent"
    except ValueError:
        return False


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:eventing",
      "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """S3 sends its event notifications from its own address: a queue policy denying the uploader's
    address refuses the uploader's direct SendMessage, yet the upload's ObjectCreated event arrives.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html
    """
    s3 = ctx.client("s3")
    sqs = ctx.client("sqs")
    who = ctx.client("sts").get_caller_identity()["Arn"]
    partition = who.split(":")[1]
    uploader = ctx.ingress_cidrs()
    key = f"uploads/{uuid.uuid4().hex}.txt"

    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-xsvc-s3ip-"), tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), _QUEUE_GONE))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    bucket = ctx.unique_name("sim2real-xsvc-s3ip-")
    create = {"Bucket": bucket}
    # us-east-1 is the one Region where CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    sqs.set_queue_attributes(QueueUrl=url, Attributes={
        "Policy": _doc(partition, ctx.account, queue_arn, bucket, uploader)})

    refused, err, early = _probe_sends(sqs, url, "direct", expect_refusal=True)
    code, msg = err.response["Error"]["Code"], err.response["Error"]["Message"]
    assert code == "AccessDenied", f"the uploader's direct send got {(code, msg)!r}, expected AccessDenied"
    # The principal and queue ARNs in the message are run-specific; only their shape is read.
    assert msg.startswith("User: arn:") and msg.endswith(
        " with an explicit deny in a resource-based policy"), (
        f"the uploader's direct send was not refused by a resource-based explicit deny: {msg!r}")
    assert " is not authorized to perform: sqs:sendmessage on resource: arn:" in msg, (
        f"the uploader's direct send was not refused for sqs:sendmessage on a queue: {msg!r}")

    s3.put_bucket_notification_configuration(Bucket=bucket, NotificationConfiguration={
        "QueueConfigurations": [{"QueueArn": queue_arn, "Events": ["s3:ObjectCreated:Put"]}]})
    ctx.on_cleanup(_teardown(lambda: s3.put_bucket_notification_configuration(
        Bucket=bucket, NotificationConfiguration={}), "NoSuchBucket"))

    s3.put_object(Bucket=bucket, Key=key, Body=b"address deny")
    read = _drain_until(sqs, url, lambda b: ("ObjectCreated:Put", key) in _created_keys(b))
    events = [b for b in read if ("ObjectCreated:Put", key) in _created_keys(b)]
    assert len(events) == 1, f"expected one ObjectCreated:Put for {key!r}, read {read!r}"
    assert refused not in read, f"the refused direct body {refused!r} was delivered: {read!r}"
    unexplained = [b for b in read if b not in events and b not in early
                   and not _is_test_event(b)]
    assert unexplained == [], f"the queue held bodies no open path sent: {unexplained!r}"

    # Lifting only the address deny lets the identical direct send through.
    sqs.set_queue_attributes(QueueUrl=url, Attributes={
        "Policy": _doc(partition, ctx.account, queue_arn, bucket, [])})
    accepted, _, _ = _probe_sends(sqs, url, "after", expect_refusal=False)
    _drain_until(sqs, url, lambda b: b == accepted)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
