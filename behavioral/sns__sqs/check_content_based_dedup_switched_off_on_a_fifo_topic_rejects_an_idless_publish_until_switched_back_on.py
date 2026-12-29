"""content-based-dedup-switched-off-on-a-fifo-topic-rejects-an-idless-publish-until-switched-back-on."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "content-based-dedup-switched-off-on-a-fifo-topic-rejects-an-idless-publish-until-switched-back-on"
GROUP = "fifo"
SERVICES = ["sns", "sqs"]

_QUEUE_GONE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")
_ACCEPTED = "<accepted>"
_NEEDS_ID = (
    "InvalidParameter",
    "Invalid parameter: The topic should either have ContentBasedDeduplication enabled "
    "or MessageDeduplicationId provided explicitly",
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _publish_outcome(sns, topic_arn: str, body: str):
    """The refusal (code, message) of an id-less publish, or ``(_ACCEPTED, sequence number)``."""
    try:
        sent = sns.publish(TopicArn=topic_arn, Message=body, MessageGroupId="ledger")
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    return _ACCEPTED, sent["SequenceNumber"]


def _until_outcome(sns, topic_arn: str, body: str, want: str) -> None:
    """Re-publish ``body`` until the topic answers code ``want``; a setting change may land late.

    ``body`` repeats one already delivered, so each accepted attempt is a deduplicated no-op.
    """
    seen = []
    for attempt in range(10):
        got = _publish_outcome(sns, topic_arn, body)
        if got[0] == want:
            if want != _ACCEPTED:
                assert got == _NEEDS_ID, f"the id-less publish was refused with {got!r}"
            return
        seen.append(got)
        time.sleep(min(2.0 * (attempt + 1), 8.0))
    raise AssertionError(f"the id-less publish never answered {want!r}; it answered {seen!r}")


def _fifo_queue_for(ctx, sqs, topic_arn: str) -> tuple[str, str]:
    """A FIFO queue that admits deliveries from ``topic_arn`` only; returns (url, arn)."""
    name = ctx.unique_name("sim2real-xsvc-cbdoffq-") + ".fifo"
    url = sqs.create_queue(
        QueueName=name,
        Attributes={"FifoQueue": "true", "VisibilityTimeout": "120"},
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), *_QUEUE_GONE))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    assert re.fullmatch(
        rf"arn:[^:]+:sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(name)}", arn
    ), f"queue ARN {arn!r} does not name the queue just created"
    statement = {
        "Effect": "Allow",
        "Principal": {"Service": "sns.amazonaws.com"},
        "Action": "sqs:SendMessage",
        "Resource": arn,
        "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}},
    }
    sqs.set_queue_attributes(
        QueueUrl=url,
        Attributes={"Policy": json.dumps({"Version": "2012-10-17", "Statement": [statement]})},
    )
    return url, arn


def _bodies_through(ctx, sqs, url: str, last_body: str) -> list[str]:
    """Every body received (and deleted) until ``last_body`` arrives, bounded by the budget."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + max(5.0, min(180.0, left - 60.0))
    bodies: list[str] = []
    while last_body not in bodies:
        if time.monotonic() > deadline:
            raise AssertionError(f"{last_body!r} never reached the queue; received {bodies!r}")
        for msg in sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2
        ).get("Messages", []):
            bodies.append(msg["Body"])
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return bodies


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:eventing",
      "concern:data-plane", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A FIFO topic created with ContentBasedDeduplication refuses a publish without a
    MessageDeduplicationId once the attribute is set to false, delivers nothing for it, and
    accepts id-less publishes again when it is set back to true.

    Reference: https://docs.aws.amazon.com/sns/latest/api/API_SetTopicAttributes.html
    Reference: https://docs.aws.amazon.com/sns/latest/dg/fifo-message-dedup.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")

    name = ctx.unique_name("sim2real-xsvc-cbdoff-") + ".fifo"
    topic_arn = sns.create_topic(
        Name=name,
        Attributes={"FifoTopic": "true", "ContentBasedDeduplication": "true"},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TopicArn"]
    ctx.on_cleanup(_teardown(lambda a=topic_arn: sns.delete_topic(TopicArn=a), "NotFound"))
    assert re.fullmatch(
        rf"arn:[^:]+:sns:{re.escape(ctx.region)}:{ctx.account}:{re.escape(name)}", topic_arn
    ), f"topic ARN {topic_arn!r} does not name the topic just created"

    url, queue_arn = _fifo_queue_for(ctx, sqs, topic_arn)
    sub_arn = sns.subscribe(
        TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn,
        Attributes={"RawMessageDelivery": "true"}, ReturnSubscriptionArn=True,
    )["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda s=sub_arn: sns.unsubscribe(SubscriptionArn=s), "NotFound"))
    assert sub_arn.startswith(topic_arn + ":"), f"subscription ARN {sub_arn!r} is not under the topic"

    opening = json.dumps({"entry": "opening", "check": CHECK})
    accepted = _publish_outcome(sns, topic_arn, opening)
    assert accepted[0] == _ACCEPTED, f"an id-less publish with content dedup on was refused: {accepted!r}"
    assert _bodies_through(ctx, sqs, url, opening) == [opening], "the opening body arrived with others"

    sns.set_topic_attributes(
        TopicArn=topic_arn, AttributeName="ContentBasedDeduplication", AttributeValue="false"
    )
    off = sns.get_topic_attributes(TopicArn=topic_arn)["Attributes"]
    assert off.get("ContentBasedDeduplication") == "false", (
        f"ContentBasedDeduplication should read back 'false', got {off.get('ContentBasedDeduplication')!r}"
    )
    _until_outcome(sns, topic_arn, opening, _NEEDS_ID[0])

    refused_body = json.dumps({"entry": "refused", "check": CHECK})
    got = _publish_outcome(sns, topic_arn, refused_body)
    assert got == _NEEDS_ID, f"an id-less publish of a new body should be refused, got {got!r}"

    explicit = json.dumps({"entry": "explicit", "check": CHECK})
    sns.publish(
        TopicArn=topic_arn, Message=explicit, MessageGroupId="ledger",
        MessageDeduplicationId="explicit-entry",
    )
    after_off = _bodies_through(ctx, sqs, url, explicit)
    assert after_off == [explicit], (
        f"only the explicitly identified publish should arrive while dedup is off, got {after_off!r}"
    )

    sns.set_topic_attributes(
        TopicArn=topic_arn, AttributeName="ContentBasedDeduplication", AttributeValue="true"
    )
    _until_outcome(sns, topic_arn, opening, _ACCEPTED)
    again = _publish_outcome(sns, topic_arn, refused_body)
    assert again[0] == _ACCEPTED, f"the once-refused body should be accepted with dedup back on, got {again!r}"
    after_on = _bodies_through(ctx, sqs, url, refused_body)
    assert after_on == [refused_body], (
        f"with dedup back on, the once-refused body should arrive alone, got {after_on!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
