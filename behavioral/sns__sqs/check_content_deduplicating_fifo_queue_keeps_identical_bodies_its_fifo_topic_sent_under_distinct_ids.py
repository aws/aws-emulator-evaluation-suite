"""content-deduplicating-fifo-queue-keeps-identical-bodies-its-fifo-topic-sent-under-distinct-ids."""
from __future__ import annotations

import hashlib
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "content-deduplicating-fifo-queue-keeps-identical-bodies-its-fifo-topic-sent-under-distinct-ids"
GROUP = "fifo"
SERVICES = ["sns", "sqs"]

_QUEUE_GONE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")


def _undo(fn, *gone_codes: str):
    """A teardown that treats only ``gone_codes`` as already deleted and raises anything else."""

    def run_it() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return run_it


def _arn_shaped(ctx, service: str, name: str, arn: str) -> None:
    """Assert ``arn`` is this Region's and account's ARN for the resource named ``name``."""
    pattern = rf"arn:aws:{service}:{re.escape(ctx.region)}:{ctx.account}:{re.escape(name)}"
    assert re.fullmatch(pattern, arn), f"{service} ARN of an unexpected shape for {name!r}: {arn!r}"


def _drain_until(ctx, sqs, url: str, sentinels: set[str]) -> list[dict]:
    """Every message received, deleted as read, until each sentinel body has arrived."""
    seen: list[dict] = []
    deadline = time.monotonic() + min(120.0, (ctx.time_left() or 900.0) - 60.0)
    while not sentinels <= {m["Body"] for m in seen}:
        if time.monotonic() > deadline:
            raise AssertionError(
                f"sentinels {sorted(sentinels)} not all delivered in time; got "
                f"{[m['Body'] for m in seen]!r}"
            )
        batch = sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2,
            MessageSystemAttributeNames=["All"],
        ).get("Messages", [])
        for msg in batch:
            seen.append(msg)
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return seen


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:eventing", "dp:api", "plane:data")
def run(ctx) -> None:
    """SNS hands a FIFO queue the deduplication id of each publish, so a content-deduplicating queue
    keeps two identical raw bodies sent under distinct ids, while a content-based topic drops one.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/fifo-message-dedup.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    tagset = [{"Key": "sim2real", "Value": CHECK}]

    explicit_name = ctx.unique_name("sim2real-xsvc-cbdoff-") + ".fifo"
    explicit_arn = sns.create_topic(
        Name=explicit_name,
        Attributes={"FifoTopic": "true", "ContentBasedDeduplication": "false"}, Tags=tagset,
    )["TopicArn"]
    ctx.on_cleanup(_undo(lambda a=explicit_arn: sns.delete_topic(TopicArn=a), "NotFound"))
    _arn_shaped(ctx, "sns", explicit_name, explicit_arn)
    hashed_name = ctx.unique_name("sim2real-xsvc-cbdon-") + ".fifo"
    hashed_arn = sns.create_topic(
        Name=hashed_name,
        Attributes={"FifoTopic": "true", "ContentBasedDeduplication": "true"}, Tags=tagset,
    )["TopicArn"]
    ctx.on_cleanup(_undo(lambda a=hashed_arn: sns.delete_topic(TopicArn=a), "NotFound"))
    _arn_shaped(ctx, "sns", hashed_name, hashed_arn)
    assert explicit_arn != hashed_arn, "the two FIFO topics must have distinct TopicArns"

    queue_name = ctx.unique_name("sim2real-xsvc-cbdq-") + ".fifo"
    url = sqs.create_queue(
        QueueName=queue_name,
        Attributes={"FifoQueue": "true", "ContentBasedDeduplication": "true",
                    "VisibilityTimeout": "120"},
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_undo(lambda u=url: sqs.delete_queue(QueueUrl=u), *_QUEUE_GONE))
    url_pattern = rf"https?://[^/]+/{re.escape(ctx.account)}/{re.escape(queue_name)}"
    assert re.fullmatch(url_pattern, url), (
        f"CreateQueue: expected a QueueUrl ending /<account>/{queue_name}, got {url!r}"
    )
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]
    _arn_shaped(ctx, "sqs", queue_name, queue_arn)
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
            "Action": "sqs:SendMessage", "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": [explicit_arn, hashed_arn]}},
        }],
    })})

    for topic in (explicit_arn, hashed_arn):
        sub = sns.subscribe(
            TopicArn=topic, Protocol="sqs", Endpoint=queue_arn,
            Attributes={"RawMessageDelivery": "true"}, ReturnSubscriptionArn=True,
        )["SubscriptionArn"]
        ctx.on_cleanup(_undo(lambda s=sub: sns.unsubscribe(SubscriptionArn=s), "NotFound"))

    stored = {
        arn: sns.get_topic_attributes(TopicArn=arn)["Attributes"].get("ContentBasedDeduplication")
        for arn in (explicit_arn, hashed_arn)
    }
    assert (stored[explicit_arn], stored[hashed_arn]) == ("false", "true"), (
        f"ContentBasedDeduplication read back as {stored[explicit_arn]!r} and "
        f"{stored[hashed_arn]!r}, expected 'false' and 'true'"
    )

    same_body = ctx.unique_name("identical-body-")
    for dedup_id in ("explicit-1", "explicit-2"):
        sns.publish(TopicArn=explicit_arn, Message=same_body, MessageGroupId="explicit",
                    MessageDeduplicationId=dedup_id)
    sns.publish(TopicArn=explicit_arn, Message="explicit-end", MessageGroupId="explicit",
                MessageDeduplicationId="explicit-3")
    hashed_body = ctx.unique_name("hashed-body-")
    for _ in range(2):
        sns.publish(TopicArn=hashed_arn, Message=hashed_body, MessageGroupId="hashed")
    sns.publish(TopicArn=hashed_arn, Message="hashed-end", MessageGroupId="hashed")

    received = _drain_until(ctx, sqs, url, {"explicit-end", "hashed-end"})

    def group(name: str) -> list[tuple[str, str]]:
        return [
            (m["Body"], m["Attributes"].get("MessageDeduplicationId"))
            for m in received if m["Attributes"].get("MessageGroupId") == name
        ]

    # Within a group FIFO order holds, so a duplicate not ahead of the sentinel never arrives.
    want_explicit = [(same_body, "explicit-1"), (same_body, "explicit-2"),
                     ("explicit-end", "explicit-3")]
    assert group("explicit") == want_explicit, (
        f"explicit-id group at the content-deduplicating queue: expected {want_explicit!r}, "
        f"got {group('explicit')!r}"
    )
    want_hashed = [(hashed_body, hashlib.sha256(hashed_body.encode()).hexdigest()),
                   ("hashed-end", hashlib.sha256(b"hashed-end").hexdigest())]
    assert group("hashed") == want_hashed, (
        f"content-based topic group: expected one copy of the repeated body with the body's "
        f"SHA-256 as its deduplication id, {want_hashed!r}, got {group('hashed')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
