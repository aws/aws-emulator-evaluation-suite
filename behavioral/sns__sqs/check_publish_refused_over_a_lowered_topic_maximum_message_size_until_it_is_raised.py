"""publish-refused-over-a-lowered-topic-maximum-message-size-until-it-is-raised."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "publish-refused-over-a-lowered-topic-maximum-message-size-until-it-is-raised"
GROUP = "message-size"
SERVICES = ["sns", "sqs"]

_LOWERED = 2048
_RAISED = 4096
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call should have been refused but returned {answer!r}")


def _depth(sqs, url: str) -> tuple[str, str]:
    """(visible, in-flight) message counts the queue reports for itself."""
    attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=[
        "ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"])["Attributes"]
    return (attrs.get("ApproximateNumberOfMessages"),
            attrs.get("ApproximateNumberOfMessagesNotVisible"))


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


def _body(tag: str, size: int) -> str:
    """An ASCII body of exactly ``size`` bytes that starts with ``tag``."""
    return (tag + "#" * size)[:size]


def _collect(sqs, url: str) -> list[str]:
    """One long-poll receive; every body it yields is deleted and returned."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
    bodies = []
    for msg in got.get("Messages", []):
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
        bodies.append(msg["Body"])
    return bodies


def _await_body(sqs, url: str, body: str, *, budget_s: float, seen: list[str]) -> float:
    """Seconds until ``body`` arrives on the queue; everything else received lands in ``seen``."""
    start = time.monotonic()
    while True:
        for got in _collect(sqs, url):
            if got == body:
                return time.monotonic() - start
            seen.append(got)
        if time.monotonic() - start > budget_s:
            raise AssertionError(
                f"a {len(body)}-byte body never reached the subscribed queue in {budget_s}s; "
                f"{len(seen)} other bodies arrived"
            )


def _confirmed(sns, sub: str, budget_s: float = 60.0) -> None:
    """Poll until the queue subscription is no longer pending confirmation."""
    deadline = time.monotonic() + budget_s
    while True:
        pending = sns.get_subscription_attributes(
            SubscriptionArn=sub)["Attributes"].get("PendingConfirmation")
        if pending == "false":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"the queue subscription stayed PendingConfirmation={pending!r}")
        time.sleep(1.0)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Publish is bounded by the topic's MaximumMessageSize, not the 256 KiB default: at 2048 a
    2048-byte body is delivered and 2049 bytes are refused and never delivered, and once the
    attribute is raised the identical 2049-byte publish is accepted and delivered.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/large-message-payloads.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    marker = ctx.unique_name("sim2real-sns-lowmax-")

    topic = sns.create_topic(
        Name=marker,
        Attributes={"MaximumMessageSize": str(_LOWERED)},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic), "NotFound"))

    url = sqs.create_queue(QueueName=marker, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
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
    sub = sns.subscribe(TopicArn=topic, Protocol="sqs", Endpoint=queue_arn,
                        Attributes={"RawMessageDelivery": "true"},
                        ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=sub), "NotFound"))
    _confirmed(sns, sub)

    attrs = sns.get_topic_attributes(TopicArn=topic)["Attributes"]
    assert attrs.get("MaximumMessageSize") == str(_LOWERED), (
        f"the topic was created with MaximumMessageSize {_LOWERED}, it reads "
        f"{attrs.get('MaximumMessageSize')!r}"
    )

    at_limit = _body(f"{marker}-at-", _LOWERED)
    over = _body(f"{marker}-over-", _LOWERED + 1)
    assert (len(at_limit.encode()), len(over.encode())) == (_LOWERED, _LOWERED + 1), (
        f"body sizes were {len(at_limit.encode())} and {len(over.encode())}"
    )

    accepted = sns.publish(TopicArn=topic, Message=at_limit)
    assert _UUID.match(accepted.get("MessageId", "")), (
        f"a {_LOWERED}-byte body on a topic capped at {_LOWERED} must be accepted, got {accepted!r}"
    )
    got = _refusal(lambda: sns.publish(TopicArn=topic, Message=over))
    assert got == ("InvalidParameter", "Invalid parameter: Message too long"), (
        f"a {_LOWERED + 1}-byte body on a topic capped at {_LOWERED} must be refused "
        f"InvalidParameter 'Invalid parameter: Message too long', got {got!r}"
    )

    stray: list[str] = []
    latency = _await_body(sqs, url, at_limit, budget_s=120.0, seen=stray)
    window = max(10.0, 3 * latency)
    deadline = time.monotonic() + window
    while time.monotonic() < deadline:
        stray.extend(_collect(sqs, url))
    assert stray == [], (
        f"the refused publish must deliver nothing; within {window:.0f}s the queue received "
        f"bodies of sizes {[len(b) for b in stray]!r}"
    )
    depth = _depth(sqs, url)
    assert depth == ("0", "0"), (
        f"after the refused publish the queue must hold no message, visible or in flight; "
        f"it reports (visible, in flight) {depth!r}"
    )

    sns.set_topic_attributes(TopicArn=topic, AttributeName="MaximumMessageSize",
                             AttributeValue=str(_RAISED))
    attrs = sns.get_topic_attributes(TopicArn=topic)["Attributes"]
    assert attrs.get("MaximumMessageSize") == str(_RAISED), (
        f"MaximumMessageSize must read {_RAISED} after it is raised, got "
        f"{attrs.get('MaximumMessageSize')!r}"
    )
    retried = sns.publish(TopicArn=topic, Message=over)
    assert _UUID.match(retried.get("MessageId", "")), (
        f"the same {_LOWERED + 1}-byte body must be accepted once the cap is {_RAISED}, "
        f"got {retried!r}"
    )
    _await_body(sqs, url, over, budget_s=120.0, seen=[])


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
