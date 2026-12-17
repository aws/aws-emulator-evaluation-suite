"""publish-to-a-topic-and-a-phone-number-refused-and-never-delivered."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'publish-to-a-topic-and-a-phone-number-refused-and-never-delivered'
GROUP = 'publish-destinations'
SERVICES = ['sns']

# A simulator-range number; SNS refuses the request before any SMS is attempted.
_PHONE = "+15555550142"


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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the publish to be refused, but it succeeded: {result!r}")


def _drain(sqs, url: str) -> list[str]:
    """Bodies of the messages one receive returns, each deleted once read."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
    bodies = []
    for msg in got.get("Messages", []):
        bodies.append(msg["Body"])
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return bodies


def _wait_for(sqs, url: str, body: str, seen: list[str], budget_s: float = 90.0) -> float:
    """Seconds until ``body`` arrives at the queue; every body read on the way lands in ``seen``."""
    start = time.monotonic()
    while body not in seen:
        if time.monotonic() - start > budget_s:
            raise AssertionError(f"{body!r} never reached the queue in {budget_s}s; saw {seen!r}")
        seen.extend(_drain(sqs, url))
    return time.monotonic() - start


def _assert_queue_empty(ctx, sqs, url: str, budget_s: float = 60.0) -> None:
    """The queue's own counters settle at no visible and no in-flight message."""
    names = ["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"]
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + min(budget_s, max(left - 30.0, 5.0))
    while True:
        attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=names)["Attributes"]
        counts = {name: int(attrs[name]) for name in names}
        if not any(counts.values()):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"the queue still counts messages after the drain: {counts!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Publish naming both a topic and a phone number is refused, and the topic's queue never
    receives that message, while the same body addressed to the topic alone is delivered.

    Reference: https://docs.aws.amazon.com/sns/latest/api/API_Publish.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    topic_arn = sns.create_topic(Name=ctx.unique_name("sim2real-behav-sns-dest-"), Tags=tag)["TopicArn"]
    ctx.on_cleanup(lambda a=topic_arn: sns.delete_topic(TopicArn=a))

    queue_url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-behav-sns-destq-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=queue_url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=queue_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    sqs.set_queue_attributes(QueueUrl=queue_url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "sns.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}},
        }],
    })})

    sub_arn = sns.subscribe(
        TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn,
        Attributes={"RawMessageDelivery": "true"}, ReturnSubscriptionArn=True,
    )["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda s=sub_arn: sns.unsubscribe(SubscriptionArn=s), "NotFound"))

    refused_body = f"both-destinations-{uuid.uuid4()}"
    code, message = _refusal(lambda: sns.publish(
        TopicArn=topic_arn, PhoneNumber=_PHONE, Message=refused_body))
    assert code == "InvalidParameter", f"a topic plus a phone number was refused as {code!r}"
    expected = ("Invalid parameter: TopicArn Reason: Both TopicArn and PhoneNumber specified. "
                "Use only one or the other.")
    assert message == expected, f"refusal message was {message!r}, expected {expected!r}"

    seen: list[str] = []
    control_body = f"topic-only-control-{uuid.uuid4()}"
    sns.publish(TopicArn=topic_arn, Message=control_body)
    latency = _wait_for(sqs, queue_url, control_body, seen)

    # "Never delivered" has no completion event to wait on, so absence is held for three times
    # the control's measured delivery latency on the same subscription, then confirmed twice.
    window = max(10.0, 3 * latency)
    deadline = time.monotonic() + window
    while time.monotonic() < deadline:
        seen.extend(_drain(sqs, queue_url))
    assert refused_body not in seen, (
        f"the refused publish was delivered anyway; the queue received {seen!r}"
    )
    assert set(seen) == {control_body}, f"expected only the control at the queue, got {seen!r}"
    _assert_queue_empty(ctx, sqs, queue_url)

    resent = sns.publish(TopicArn=topic_arn, Message=refused_body)
    assert resent.get("MessageId"), f"the same body to the topic alone was not accepted: {resent!r}"
    after: list[str] = []
    _wait_for(sqs, queue_url, refused_body, after)
    assert set(after) == {refused_body}, f"after resending to the topic alone the queue got {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
