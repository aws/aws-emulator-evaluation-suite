"""fifo-publish-one-byte-over-256-kib-refused-without-consuming-its-deduplication-id."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-publish-one-byte-over-256-kib-refused-without-consuming-its-deduplication-id"
GROUP = "validation"
SERVICES = ["sns"]

_LIMIT = 262144
_LABEL = "sns-fifo-publish-size-dedup"


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A FIFO topic refuses a 262145-byte Publish as too long and stores nothing, so a 262144-byte
    Publish that reuses its group and deduplication ids is accepted and is the only body delivered.

    Reference: https://docs.aws.amazon.com/sns/latest/api/API_Publish.html
    Reference: https://docs.aws.amazon.com/sns/latest/dg/fifo-message-dedup.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    topic_arn = _fifo_topic(ctx, sns)
    queue_url = _fifo_queue_subscribed(ctx, sns, sqs, topic_arn)

    group_id = "size-edge"
    dedup_id = ctx.unique_name("dedup-")
    oversize = "o" * (_LIMIT + 1)
    at_limit = "k" * _LIMIT
    assert (len(oversize.encode()), len(at_limit.encode())) == (_LIMIT + 1, _LIMIT), (
        f"body construction gave {len(oversize.encode())} and {len(at_limit.encode())} bytes")

    code, message = _refusal(lambda: sns.publish(
        TopicArn=topic_arn, Message=oversize, MessageGroupId=group_id,
        MessageDeduplicationId=dedup_id))
    assert (code, message) == ("InvalidParameter", "Invalid parameter: Message too long"), (
        f"a {_LIMIT + 1}-byte FIFO publish must be refused with InvalidParameter "
        f"'Invalid parameter: Message too long', got {code!r} {message!r}")

    accepted = sns.publish(TopicArn=topic_arn, Message=at_limit, MessageGroupId=group_id,
                           MessageDeduplicationId=dedup_id)
    assert accepted.get("MessageId") and str(accepted.get("SequenceNumber", "")).isdigit(), (
        f"a {_LIMIT}-byte FIFO publish must return a MessageId and a numeric SequenceNumber, got "
        f"{ {k: v for k, v in accepted.items() if k != 'ResponseMetadata'}!r}")

    started = time.monotonic()
    first = _wait_for_messages(sqs, queue_url, budget_s=120.0)
    latency = time.monotonic() - started
    later = _collect_for(sqs, queue_url, max(10.0, 3 * latency))
    delivered = first + later
    shapes = [(len(m["Body"].encode()), m["Body"][:1], m["Attributes"].get("MessageGroupId"))
              for m in delivered]
    assert shapes == [(_LIMIT, "k", group_id)], (
        "the queue must receive exactly the accepted 262144-byte body in its group and nothing of "
        f"the refused one; got (bytes, first char, group) {shapes!r}")
    assert delivered[0]["Body"] == at_limit, "the delivered body differs from the accepted one"


def _fifo_topic(ctx, sns) -> str:
    arn = sns.create_topic(
        Name=ctx.unique_name("sim2real-fifo-size-") + ".fifo",
        Attributes={"FifoTopic": "true", "ContentBasedDeduplication": "false"},
        Tags=[{"Key": "sim2real", "Value": _LABEL}],
    )["TopicArn"]
    ctx.on_cleanup(_teardown(lambda a=arn: sns.delete_topic(TopicArn=a), "NotFound"))
    return arn


def _fifo_queue_subscribed(ctx, sns, sqs, topic_arn: str) -> str:
    """A FIFO queue only this topic may send to, subscribed with raw delivery and confirmed."""
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-fifo-size-q-") + ".fifo",
        Attributes={"FifoQueue": "true"},
        tags={"sim2real": _LABEL},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
        "Action": "sqs:SendMessage", "Resource": queue_arn,
        "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}}}]}
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})
    sub_arn = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn,
                            Attributes={"RawMessageDelivery": "true"},
                            ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda s=sub_arn: sns.unsubscribe(SubscriptionArn=s), "NotFound"))
    deadline = time.monotonic() + 60.0
    while True:
        pending = sns.get_subscription_attributes(
            SubscriptionArn=sub_arn)["Attributes"].get("PendingConfirmation")
        if pending == "false":
            return url
        if time.monotonic() > deadline:
            raise AssertionError(f"the queue subscription stayed PendingConfirmation={pending!r}")
        time.sleep(1.0)


def _receive(sqs, url: str, wait_s: int) -> list[dict]:
    """One long poll; every message returned is deleted so the group's next one can follow."""
    msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=wait_s,
                               AttributeNames=["All"]).get("Messages", [])
    for m in msgs:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return msgs


def _wait_for_messages(sqs, url: str, *, budget_s: float) -> list[dict]:
    deadline = time.monotonic() + budget_s
    while True:
        msgs = _receive(sqs, url, 5)
        if msgs:
            return msgs
        if time.monotonic() > deadline:
            raise AssertionError(f"nothing reached the queue within {budget_s}s of the publish")


def _collect_for(sqs, url: str, window_s: float) -> list[dict]:
    """Every message the queue yields over the whole window, so a late arrival is quoted."""
    deadline = time.monotonic() + window_s
    seen: list[dict] = []
    while time.monotonic() < deadline:
        seen.extend(_receive(sqs, url, 2))
    return seen


def _refusal(fn) -> tuple[str, str]:
    """(Code, Message) of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes are tolerated."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
