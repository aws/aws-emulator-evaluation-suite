"""fifo-dedup-id-with-a-space-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-dedup-id-with-a-space-rejected"
GROUP = "fifo-topic"
SERVICES = ["sns"]

_TAG = "fifo-dedup-id-charset"


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a call that succeeds raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _make_topic(ctx, sns, name: str) -> str:
    """A FIFO topic without content-based deduplication, so every publish names its own id."""
    arn = sns.create_topic(
        Name=name,
        Attributes={"FifoTopic": "true"},
        Tags=[{"Key": "sim2real", "Value": _TAG}],
    )["TopicArn"]
    ctx.on_cleanup(_teardown(lambda a=arn: sns.delete_topic(TopicArn=a), "NotFound"))
    return arn


def _make_queue(ctx, sqs, name: str, topic_arn: str) -> tuple[str, str]:
    """A FIFO queue that admits SendMessage only from ``topic_arn``; returns (url, arn)."""
    url = sqs.create_queue(
        QueueName=name, Attributes={"FifoQueue": "true"}, tags={"sim2real": _TAG}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    qarn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"]
    grant = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "sns.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": qarn,
            "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}},
        }],
    }
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(grant)})
    return url, qarn


def _subscribe_raw(ctx, sns, topic_arn: str, queue_arn: str) -> None:
    """Subscribe the queue with raw delivery and wait until the subscription is confirmed."""
    sub = sns.subscribe(
        TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn,
        Attributes={"RawMessageDelivery": "true"}, ReturnSubscriptionArn=True,
    )["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda s=sub: sns.unsubscribe(SubscriptionArn=s), "NotFound"))
    state = None
    for _ in range(30):
        state = sns.get_subscription_attributes(SubscriptionArn=sub)["Attributes"].get(
            "PendingConfirmation")
        if state == "false":
            return
        time.sleep(1)
    raise AssertionError(f"queue subscription still PendingConfirmation={state!r} after 30 reads")


def _collect_until(sqs, url: str, last_body: str, budget_s: float = 120.0) -> list[tuple]:
    """(body, dedup id) of every message received before ``last_body``, in receive order."""
    got: list[tuple] = []
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        batch = sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5,
            MessageSystemAttributeNames=["MessageDeduplicationId"],
        ).get("Messages", [])
        for m in batch:
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
            if m["Body"] == last_body:
                return got
            got.append((m["Body"], m.get("Attributes", {}).get("MessageDeduplicationId")))
    raise AssertionError(f"closing message never reached the queue in {budget_s}s; got {got!r}")


# Every punctuation character the MessageDeduplicationId grammar admits, plus alphanumerics.
_PUNCTUATION = "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A FIFO Publish whose MessageDeduplicationId holds a space is refused InvalidParameter and
    delivers nothing; the same id with the space replaced by punctuation is delivered under it.

    Reference: https://docs.aws.amazon.com/sns/latest/api/API_Publish.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    base = ctx.unique_name("sim2real-snsdedupchr-")
    topic = _make_topic(ctx, sns, base + ".fifo")
    url, qarn = _make_queue(ctx, sqs, base + "-q.fifo", topic)
    _subscribe_raw(ctx, sns, topic, qarn)

    group = "ids"
    legal = "Aa0" + _PUNCTUATION
    accepted = sns.publish(TopicArn=topic, Message="legal id", MessageGroupId=group,
                           MessageDeduplicationId=legal)
    assert accepted.get("SequenceNumber"), (
        f"a dedup id of alphanumerics and every listed punctuation mark was not sequenced: "
        f"{accepted!r}")

    spaced = "Aa0 " + _PUNCTUATION
    got = _refusal(lambda: sns.publish(TopicArn=topic, Message="spaced id",
                                       MessageGroupId=group, MessageDeduplicationId=spaced))
    expected = ("InvalidParameter", "Invalid parameter: The MessageDeduplicationId parameter "
                "can only include alphanumeric and punctuation characters. 1 to 128 in length")
    assert got == expected, f"a dedup id containing a space gave {got!r}, expected {expected!r}"

    closing = "closing " + base
    sns.publish(TopicArn=topic, Message=closing, MessageGroupId=group,
                MessageDeduplicationId=base + "-closing")
    delivered = _collect_until(sqs, url, closing)
    assert delivered == [("legal id", legal)], (
        f"only the legal-id publish may reach the queue, under its own id; got {delivered!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
