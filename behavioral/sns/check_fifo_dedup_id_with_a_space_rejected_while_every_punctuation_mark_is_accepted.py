"""fifo-dedup-id-with-a-space-rejected-while-every-punctuation-mark-is-accepted."""
from __future__ import annotations

import json
import re
import string
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-dedup-id-with-a-space-rejected-while-every-punctuation-mark-is-accepted"
GROUP = "fifo-deduplication"
SERVICES = ["sns"]
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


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


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the publish was expected to be refused but was accepted: {answer!r}")


def _topic_and_queue(ctx, sns, sqs):
    """A FIFO topic with explicit deduplication and a confirmed FIFO queue subscription."""
    topic_arn = sns.create_topic(
        Name=ctx.unique_name("sim2real-sns-dedupchars-") + ".fifo",
        Attributes={"FifoTopic": "true"},
        Tags=[{"Key": "sim2real", "Value": "dedup-charset"}],
    )["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))

    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-sns-dedupchars-q-") + ".fifo",
        Attributes={"FifoQueue": "true"}, tags={"sim2real": "dedup-charset"},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    statement = {
        "Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
        "Action": "sqs:SendMessage", "Resource": queue_arn,
        "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}},
    }
    sqs.set_queue_attributes(QueueUrl=url, Attributes={
        "Policy": json.dumps({"Version": "2012-10-17", "Statement": [statement]})})

    sub_arn = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn,
                            ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=sub_arn), "NotFound"))
    deadline = time.monotonic() + 60
    while sns.get_subscription_attributes(
            SubscriptionArn=sub_arn)["Attributes"].get("PendingConfirmation") != "false":
        if time.monotonic() > deadline:
            raise AssertionError("the FIFO queue subscription was not confirmed within 60 s")
        time.sleep(1)
    return topic_arn, url


def _received(sqs, url: str, through: str) -> list:
    """``(body, dedup id)`` pairs in receive order up to and including the body ``through``."""
    out: list = []
    deadline = time.monotonic() + 120
    while not out or out[-1][0] != through:
        if time.monotonic() > deadline:
            raise AssertionError(f"{through!r} was not delivered within 120 s; received {out!r}")
        resp = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2,
                                   AttributeNames=["MessageDeduplicationId"])
        for m in resp.get("Messages", []):
            out.append((json.loads(m["Body"])["Message"],
                        m.get("Attributes", {}).get("MessageDeduplicationId")))
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return out


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A FIFO Publish whose MessageDeduplicationId holds a space is refused and delivers nothing,
    while a 128-character id using every allowed punctuation mark is accepted and delivered as sent.

    Reference: https://docs.aws.amazon.com/sns/latest/api/API_Publish.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    topic_arn, url = _topic_and_queue(ctx, sns, sqs)

    tag = ctx.unique_name("sim2real-chars-")
    punctuated = (tag + string.punctuation + "z" * 128)[:128]
    assert len(punctuated) == 128 and set(string.punctuation) <= set(punctuated), (
        f"the legal id must be 128 characters holding every punctuation mark: {punctuated!r}"
    )
    # The refused id differs from the accepted one in a single character, a space.
    spaced = punctuated[:-2] + " z"

    refused_body = f"{tag}-refused"
    code, message = _refusal(lambda: sns.publish(
        TopicArn=topic_arn, Message=refused_body, MessageGroupId="g",
        MessageDeduplicationId=spaced))
    assert (code, message) == (
        "InvalidParameter",
        "Invalid parameter: The MessageDeduplicationId parameter can only include "
        "alphanumeric and punctuation characters. 1 to 128 in length",
    ), f"a MessageDeduplicationId with a space gave {code!r}: {message!r}"

    accepted_body = f"{tag}-accepted"
    accepted = sns.publish(TopicArn=topic_arn, Message=accepted_body, MessageGroupId="g",
                           MessageDeduplicationId=punctuated)
    assert _UUID.fullmatch(accepted["MessageId"]) and accepted["SequenceNumber"].isdigit(), (
        f"the publish under the punctuated id did not answer a UUID MessageId and a decimal SequenceNumber: {accepted!r}"
    )

    sentinel = f"{tag}-sentinel"
    sns.publish(TopicArn=topic_arn, Message=sentinel, MessageGroupId="g",
                MessageDeduplicationId=f"{tag}-sentinel-id")

    got = _received(sqs, url, sentinel)
    assert got == [(accepted_body, punctuated), (sentinel, f"{tag}-sentinel-id")], (
        f"expected only the punctuated publish, under its own id, before the sentinel; got {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
