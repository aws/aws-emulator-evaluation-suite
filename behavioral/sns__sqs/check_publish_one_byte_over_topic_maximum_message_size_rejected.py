"""publish-one-byte-over-topic-maximum-message-size-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "publish-one-byte-over-topic-maximum-message-size-rejected"
GROUP = "message-size"
SERVICES = ["sns", "sqs"]

TOPIC_LIMIT = 1024


def _guarded(undo, *gone: str):
    """Run ``undo``; only the resource's own not-found codes are swallowed."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success is itself a failure."""
    try:
        outcome = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but succeeded: {outcome!r}")


def _drain(sqs, url) -> list[str]:
    """Bodies of the messages one short receive returns, deleted as they are read."""
    out = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
    bodies = []
    for m in out.get("Messages", []):
        bodies.append(m["Body"])
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return bodies


def _await_body(sqs, url, want: str, budget_s: float = 90.0) -> float:
    """Seconds until ``want`` arrives on ``url``; raises naming what came instead."""
    start = time.monotonic()
    seen: list[str] = []
    while time.monotonic() - start < budget_s:
        bodies = _drain(sqs, url)
        if want in bodies:
            return time.monotonic() - start
        seen.extend(b[:40] for b in bodies)
    raise AssertionError(f"a {len(want)}-byte message never reached the queue in {budget_s}s; saw {seen!r}")


def _collect_for(sqs, url, window_s: float) -> list[str]:
    """Every body received over ``window_s`` seconds."""
    deadline = time.monotonic() + window_s
    seen: list[str] = []
    while time.monotonic() < deadline:
        seen.extend(_drain(sqs, url))
    return seen


@tags(
    "axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
    "concern:eventing", "plane:data", "dp:api",
)
def run(ctx) -> None:
    """A topic's MaximumMessageSize bounds Publish: a body of exactly that size is delivered, one
    byte more is refused and never reaches the subscriber, and raising the limit admits it.
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    marker = [{"Key": "sim2real", "Value": CHECK}]

    topic = sns.create_topic(
        Name=ctx.unique_name("sim2real-sns-maxsz-"),
        Attributes={"MaximumMessageSize": str(TOPIC_LIMIT)},
        Tags=marker,
    )["TopicArn"]
    ctx.on_cleanup(_guarded(lambda: sns.delete_topic(TopicArn=topic), "NotFound"))

    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-sqs-maxsz-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_guarded(
        lambda: sqs.delete_queue(QueueUrl=url),
        "AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist",
    ))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "sns.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": topic}},
        }],
    })})

    sub = sns.subscribe(
        TopicArn=topic, Protocol="sqs", Endpoint=queue_arn,
        Attributes={"RawMessageDelivery": "true"}, ReturnSubscriptionArn=True,
    )["SubscriptionArn"]
    ctx.on_cleanup(_guarded(lambda: sns.unsubscribe(SubscriptionArn=sub), "NotFound"))

    fits = "f" * TOPIC_LIMIT
    sns.publish(TopicArn=topic, Message=fits)
    latency = _await_body(sqs, url, fits)

    too_big = "o" * (TOPIC_LIMIT + 1)
    got = _refusal(lambda: sns.publish(TopicArn=topic, Message=too_big))
    assert got == ("InvalidParameter", "Invalid parameter: Message too long"), (
        f"a {TOPIC_LIMIT + 1}-byte publish to a {TOPIC_LIMIT}-byte topic: unexpected refusal {got!r}"
    )
    # Absence is held for three times the delivery latency just measured on the same wiring.
    leaked = [b for b in _collect_for(sqs, url, max(10.0, 3 * latency)) if b == too_big]
    assert leaked == [], f"the refused {TOPIC_LIMIT + 1}-byte message was delivered {len(leaked)} time(s)"

    sns.set_topic_attributes(
        TopicArn=topic, AttributeName="MaximumMessageSize", AttributeValue=str(2 * TOPIC_LIMIT)
    )
    now = sns.get_topic_attributes(TopicArn=topic)["Attributes"].get("MaximumMessageSize")
    assert now == str(2 * TOPIC_LIMIT), f"MaximumMessageSize read back as {now!r} after raising it"
    sns.publish(TopicArn=topic, Message=too_big)
    _await_body(sqs, url, too_big)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
