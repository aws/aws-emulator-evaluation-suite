"""refused-queue-delivery-dead-letters-the-notification-its-sibling-received."""
from __future__ import annotations

import json
import re
import time
from urllib.parse import parse_qs, urlparse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refused-queue-delivery-dead-letters-the-notification-its-sibling-received"
GROUP = "event-propagation"
SERVICES = ["sns", "sqs"]

_LABEL = "sns-refused-queue-dlq-copy"
_QUEUE_GONE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")
_SHARED_FIELDS = ("Type", "MessageId", "TopicArn", "Subject", "Message", "Timestamp",
                  "MessageAttributes")
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


@tags("axis:negative-delivery", "cap:c7", "concern:data-plane", "concern:eventing",
      "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A queue whose policy refuses SNS gets nothing; its subscription's RedrivePolicy queue gets the
    same notification a permitted sibling subscription received, naming the refused subscription.
    Once the queue grants SNS, delivery reaches it and nothing more is dead-lettered.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/sns-dead-letter-queues.html
    Reference: https://docs.aws.amazon.com/sns/latest/dg/sns-configure-dead-letter-queue.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")

    topic_name = ctx.unique_name("sim2real-xsvc-refdlq-")
    topic = sns.create_topic(Name=topic_name,
                             Tags=[{"Key": "sim2real", "Value": _LABEL}])["TopicArn"]
    ctx.on_cleanup(lambda t=topic: sns.delete_topic(TopicArn=t))
    expected_topic = f"arn:aws:sns:{ctx.region}:{ctx.account}:{topic_name}"
    assert topic == expected_topic, (
        f"CreateTopic must return arn:aws:sns:<region>:<account>:<name> for this region, account "
        f"and name; got a TopicArn of {len(topic.split(':'))} colon-separated parts"
    )

    dlq_url, dlq_arn = _make_queue(ctx, sqs, "dlq")
    _grant_topic(sqs, dlq_url, dlq_arn, topic)
    peer_url, peer_arn = _make_queue(ctx, sqs, "peer")
    _grant_topic(sqs, peer_url, peer_arn, topic)
    # No policy at all: only the owning account may send, so SNS's delivery is refused.
    shut_url, shut_arn = _make_queue(ctx, sqs, "shut")

    peer_sub = _subscribe(ctx, sns, topic, peer_arn)
    shut_sub = _subscribe(ctx, sns, topic, shut_arn)
    redrive = {"deadLetterTargetArn": dlq_arn}
    for sub in (peer_sub, shut_sub):
        sns.set_subscription_attributes(SubscriptionArn=sub, AttributeName="RedrivePolicy",
                                        AttributeValue=json.dumps(redrive))
        stored = sns.get_subscription_attributes(SubscriptionArn=sub)["Attributes"]
        assert json.loads(stored.get("RedrivePolicy", "{}")) == redrive, (
            f"GetSubscriptionAttributes must return the RedrivePolicy just set, "
            f"got {stored.get('RedrivePolicy')!r}"
        )

    # Fresh queue policies take a moment to apply on the delivery path, so publish afresh
    # (bounded) until one publish is seen both at the permitted queue and in the DLQ.
    attrs = {"origin": {"DataType": "String", "StringValue": "refused-path"}}
    peer_copy = dead_copy = None
    published_id = ""
    latency = 0.0
    dead_latency = 0.0
    for _ in range(6):
        marker = ctx.unique_name("sim2real-xsvc-refdlq-msg-")
        started = time.monotonic()
        published_id = sns.publish(TopicArn=topic, Message=marker, Subject="refused-delivery",
                                   MessageAttributes=attrs)["MessageId"]
        assert _UUID.fullmatch(published_id), (
            f"Publish must return a UUID MessageId, got one of length {len(published_id)}"
        )
        peer_copy = _await_marker(ctx, sqs, peer_url, marker, wait_s=40.0)
        if peer_copy is None:
            continue
        latency = time.monotonic() - started
        dead_copy = _await_marker(ctx, sqs, dlq_url, marker, wait_s=max(30.0, 3 * latency))
        if dead_copy is not None:
            dead_latency = time.monotonic() - started
            break
    assert peer_copy is not None and dead_copy is not None, (
        "no publish reached both the permitted queue and the dead-letter queue across 6 "
        f"attempts; permitted copy seen={peer_copy is not None}, DLQ copy seen={dead_copy is not None}"
    )

    assert dead_copy["MessageId"] == published_id, (
        f"the dead-lettered notification must carry the Publish MessageId; its MessageId "
        f"is {'a different id' if dead_copy.get('MessageId') else 'absent'}"
    )
    diff = {k: (peer_copy.get(k), dead_copy.get(k)) for k in _SHARED_FIELDS
            if peer_copy.get(k) != dead_copy.get(k)}
    assert diff == {}, (
        f"the dead-lettered notification must equal the one the permitted subscription received "
        f"on {list(_SHARED_FIELDS)!r}; differing fields (permitted, dead-lettered): {diff!r}"
    )
    assert dead_copy.get("MessageAttributes") == {
        "origin": {"Type": "String", "Value": "refused-path"}}, (
        f"the dead-lettered notification must carry the published attribute, got "
        f"{dead_copy.get('MessageAttributes')!r}"
    )
    named = (_unsubscribe_target(dead_copy), _unsubscribe_target(peer_copy))
    assert named == (shut_sub, peer_sub), (
        "each copy's UnsubscribeURL must name its own subscription (dead-lettered: the refused "
        "one, permitted: the sibling); matches were "
        f"{(named[0] == shut_sub, named[1] == peer_sub)!r}"
    )

    # Absence of a late or duplicate copy is held for three times the slower of the two
    # deliveries this publish made (the permitted copy and the retried dead-lettered one).
    window = max(10.0, 3 * max(latency, dead_latency))
    leaked = _collect(ctx, sqs, shut_url, window)
    assert leaked == [], f"the refusing queue must receive nothing, got {leaked!r}"
    depth = sqs.get_queue_attributes(QueueUrl=shut_url,
                                     AttributeNames=["ApproximateNumberOfMessages"])
    count = depth["Attributes"]["ApproximateNumberOfMessages"]
    assert count == "0", f"the refusing queue must hold no message, holds {count!r}"
    extra = [b for b in _collect(ctx, sqs, dlq_url, window) if marker in b]
    assert extra == [], (
        f"only the refused subscription dead-letters, once; further DLQ copies {extra!r}"
    )

    # Restore: grant SNS on the refusing queue; delivery reaches it and the DLQ stays clear.
    _grant_topic(sqs, shut_url, shut_arn, topic)
    restored = None
    late: list[str] = []
    for _ in range(6):
        again = ctx.unique_name("sim2real-xsvc-refdlq-ok-")
        sns.publish(TopicArn=topic, Message=again, Subject="refused-delivery")
        restored = _await_marker(ctx, sqs, shut_url, again, wait_s=40.0)
        if restored is not None:
            late = [b for b in _collect(ctx, sqs, dlq_url, window) if again in b]
            break
    assert restored is not None, (
        "after its policy granted SNS the queue never received a publish across 6 attempts"
    )
    assert restored["Message"] == again and _unsubscribe_target(restored) == shut_sub, (
        f"the restored delivery must be the published message on its own subscription, got "
        f"Message={restored.get('Message')!r}"
    )
    assert late == [], f"a delivered publish must not also be dead-lettered, got {late!r}"


def _make_queue(ctx, sqs, role: str) -> tuple[str, str]:
    """A tagged standard queue, deleted at the end."""
    url = sqs.create_queue(QueueName=ctx.unique_name(f"sim2real-xsvc-refdlq-{role}-"),
                           tags={"sim2real": _LABEL})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), *_QUEUE_GONE))
    arn = sqs.get_queue_attributes(QueueUrl=url,
                                   AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    return url, arn


def _grant_topic(sqs, url: str, arn: str, topic: str) -> None:
    """Let exactly this topic send to the queue."""
    statement = {"Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
                 "Action": "sqs:SendMessage", "Resource": arn,
                 "Condition": {"ArnEquals": {"aws:SourceArn": topic}}}
    policy = {"Version": "2012-10-17", "Statement": [statement]}
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})


def _subscribe(ctx, sns, topic: str, queue_arn: str) -> str:
    """An SQS subscription, removed before either end."""
    sub = sns.subscribe(TopicArn=topic, Protocol="sqs", Endpoint=queue_arn,
                        ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda s=sub: sns.unsubscribe(SubscriptionArn=s), "NotFound"))
    prefix, _, suffix = sub.rpartition(":")
    assert prefix == topic and _UUID.fullmatch(suffix), (
        f"Subscribe must return <TopicArn>:<uuid>; prefix is the topic ARN={prefix == topic}, "
        f"suffix is a UUID={bool(_UUID.fullmatch(suffix))}"
    )
    return sub


def _unsubscribe_target(envelope: dict) -> str | None:
    """The SubscriptionArn an envelope's UnsubscribeURL names."""
    query = parse_qs(urlparse(envelope.get("UnsubscribeURL", "")).query)
    return (query.get("SubscriptionArn") or [None])[0]


def _budget_s(ctx, cap_s: float) -> float:
    """A wait bounded by cap_s and by the runner's remaining time."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 10.0))


def _await_marker(ctx, sqs, url: str, marker: str, *, wait_s: float) -> dict | None:
    """Long-poll a queue for the envelope whose Message is marker; None once wait_s passes."""
    deadline = time.monotonic() + _budget_s(ctx, wait_s)
    while time.monotonic() < deadline:
        got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
        for msg in got.get("Messages", []):
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
            envelope = json.loads(msg["Body"])
            if envelope.get("Message") == marker:
                return envelope
    return None


def _collect(ctx, sqs, url: str, window_s: float) -> list[str]:
    """Every body a queue yields over the full window, for an absence assertion.

    The window is never shortened: a run without time left to hold it fails instead.
    """
    left = ctx.time_left()
    assert left is None or left - 10.0 >= window_s, (
        f"an absence window of {window_s:.0f} s needs that much time left; {left:.0f} s remain"
    )
    deadline = time.monotonic() + window_s
    bodies: list[str] = []
    while (remaining := deadline - time.monotonic()) > 0:
        poll_s = max(1, min(20, int(remaining)))
        got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=poll_s)
        for msg in got.get("Messages", []):
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
            bodies.append(msg["Body"])
    return bodies


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises.

    Only the resource's own ``not_found`` codes mean it is gone.
    """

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
