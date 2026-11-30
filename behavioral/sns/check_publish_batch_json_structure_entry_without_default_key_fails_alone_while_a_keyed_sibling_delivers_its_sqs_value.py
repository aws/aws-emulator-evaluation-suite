"""publish-batch-json-structure-entry-without-default-key-fails-alone-while-a-keyed-sibling-delivers-its-sqs-value."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = ("publish-batch-json-structure-entry-without-default-key-fails-alone-while-a-keyed-"
         "sibling-delivers-its-sqs-value")
GROUP = "publish-batch-partial-failure"
SERVICES = ["sns"]

_LABEL = "sns-batch-structure-entry"
_MESSAGE_ID = re.compile(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}")


def _ignore_missing(delete, *missing: str):
    """A cleanup that tolerates only the listed not-found codes and raises any other failure."""

    def go() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return go


def _subscribed_queue(ctx, sns, sqs, topic_arn: str) -> str:
    """Create a queue only this topic may send to and subscribe it; returns the queue URL."""
    q_url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-structq-"),
                             tags={"sim2real": _LABEL})["QueueUrl"]
    ctx.on_cleanup(_ignore_missing(lambda: sqs.delete_queue(QueueUrl=q_url),
                                   "AWS.SimpleQueueService.NonExistentQueue",
                                   "QueueDoesNotExist"))
    q_arn = sqs.get_queue_attributes(
        QueueUrl=q_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    statement = {"Sid": "TopicOnly", "Effect": "Allow",
                 "Principal": {"Service": "sns.amazonaws.com"}, "Action": "sqs:SendMessage",
                 "Resource": q_arn, "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}}}
    sqs.set_queue_attributes(QueueUrl=q_url, Attributes={
        "Policy": json.dumps({"Version": "2012-10-17", "Statement": [statement]})})
    sub_arn = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=q_arn,
                            ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_ignore_missing(lambda: sns.unsubscribe(SubscriptionArn=sub_arn), "NotFound"))
    return q_url


def _take(sqs, q_url: str) -> list[dict]:
    """Read and delete up to ten notifications from the queue."""
    batch = sqs.receive_message(QueueUrl=q_url, MaxNumberOfMessages=10,
                                WaitTimeSeconds=2).get("Messages", [])
    for msg in batch:
        sqs.delete_message(QueueUrl=q_url, ReceiptHandle=msg["ReceiptHandle"])
    return [json.loads(msg["Body"]) for msg in batch]


def _remaining(sqs, q_url: str) -> list[str]:
    """Visible and in-flight counts as strings; re-read at most ten times while either is nonzero."""
    fields = ["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"]
    for i in range(10):
        got = sqs.get_queue_attributes(QueueUrl=q_url, AttributeNames=fields)["Attributes"]
        vals = [got[f] for f in fields]
        if vals == ["0", "0"]:
            break
        time.sleep(2 + i)
    return vals


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:eventing",
      "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A json-structured PublishBatch entry lacking the "default" key is listed in Failed with
    InvalidParameter; a sibling with "default" and "sqs" keys is accepted and the queue gets "sqs".
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    topic_arn = sns.create_topic(Name=ctx.unique_name("sim2real-structt-"),
                                 Tags=[{"Key": "sim2real", "Value": _LABEL}])["TopicArn"]
    ctx.on_cleanup(_ignore_missing(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))
    q_url = _subscribed_queue(ctx, sns, sqs, topic_arn)

    marker = ctx.unique_name("sim2real-struct-")
    queue_text = f"{marker} for queues"
    keyed = json.dumps({"default": f"{marker} fallback", "sqs": queue_text})
    unkeyed = json.dumps({"sqs": f"{marker} orphan"})

    out = sns.publish_batch(TopicArn=topic_arn, PublishBatchRequestEntries=[
        {"Id": "keyed", "Message": keyed, "MessageStructure": "json"},
        {"Id": "no-default", "Message": unkeyed, "MessageStructure": "json"},
    ])
    expected_row = {
        "Id": "no-default", "Code": "InvalidParameter", "SenderFault": True,
        "Message": "Invalid parameter: Message Structure - No default entry in JSON message body",
    }
    assert out["Failed"] == [expected_row], (
        f"expected Failed to hold exactly {expected_row!r}, got {out['Failed']!r}"
    )
    assert [row["Id"] for row in out["Successful"]] == ["keyed"], (
        f"expected only the entry with a default key in Successful, got {out['Successful']!r}"
    )
    keyed_id = out["Successful"][0]["MessageId"]
    assert _MESSAGE_ID.fullmatch(keyed_id), (
        f"the keyed entry was accepted with a MessageId of length {len(keyed_id)} that is not "
        f"a lowercase UUID"
    )

    # Delivery of the keyed entry proves the wiring; its latency bounds the absence hold below.
    notes: list[dict] = []
    began = time.monotonic()
    while keyed_id not in {n.get("MessageId") for n in notes}:
        assert time.monotonic() - began < 120, (
            f"no notification for the keyed entry within 120 s; got {notes!r}"
        )
        notes.extend(_take(sqs, q_url))
    took = time.monotonic() - began
    texts = {n.get("Message") for n in notes if n.get("MessageId") == keyed_id}
    assert texts == {queue_text}, (
        f"the queue should receive the 'sqs' value {queue_text!r}, got {texts!r}"
    )

    hold_until = time.monotonic() + max(10.0, 3 * took)
    while time.monotonic() < hold_until:
        notes.extend(_take(sqs, q_url))
    stray = sorted({n.get("Message") for n in notes if n.get("MessageId") != keyed_id})
    assert stray == [], f"notifications other than the keyed entry arrived: {stray!r}"
    # All receipts were deleted; an unkeyed entry delivered after the hold would remain counted.
    vals = _remaining(sqs, q_url)
    assert vals == ["0", "0"], f"queue counts [visible, in flight] read {vals!r}, expected zeros"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
