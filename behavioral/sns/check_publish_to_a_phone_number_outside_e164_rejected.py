"""publish-to-a-phone-number-outside-e164-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "publish-to-a-phone-number-outside-e164-rejected"
GROUP = "publish-validation"
SERVICES = ["sns"]

_TAG = {"Key": "sim2real", "Value": "publish-phone-e164"}

# Values that no E.164 reading can turn into a dialable number.
_NOT_E164 = ("sim2real-not-a-number", "+1206555O142")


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
    """The (code, message) ``fn`` is refused with; a success raises naming its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {answer!r}")


def _wired_queue(ctx, sns, sqs, topic_arn: str) -> str:
    """A queue that only this topic may send to, subscribed with raw delivery; returns its URL."""
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-e164-q-"), tags={_TAG["Key"]: _TAG["Value"]}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    statement = {
        "Effect": "Allow",
        "Principal": {"Service": "sns.amazonaws.com"},
        "Action": "sqs:SendMessage",
        "Resource": arn,
        "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}},
    }
    sqs.set_queue_attributes(QueueUrl=url, Attributes={
        "Policy": json.dumps({"Version": "2012-10-17", "Statement": [statement]})})
    sub = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=arn,
                        Attributes={"RawMessageDelivery": "true"},
                        ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda s=sub: sns.unsubscribe(SubscriptionArn=s), "NotFound"))
    return url


def _drain(sqs, url: str) -> set:
    """One short receive; deletes and returns the bodies it got."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1)
    bodies = set()
    for msg in got.get("Messages", []):
        bodies.add(msg["Body"])
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return bodies


def _bodies_until(ctx, sqs, url: str, wanted: str, budget_s: float = 90.0) -> tuple[float, set]:
    """Seconds until ``wanted`` arrives, and every body seen on the way."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    start = time.monotonic()
    cap = max(10.0, min(budget_s, left - 60.0))
    seen: set = set()
    while wanted not in seen:
        if time.monotonic() - start > cap:
            raise AssertionError(f"{wanted!r} never reached the queue; bodies seen: {sorted(seen)!r}")
        seen |= _drain(sqs, url)
    return time.monotonic() - start, seen


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Publish to a PhoneNumber that is not in E.164 form is refused with InvalidParameter,
    while the same Publish addressed to a topic is accepted and delivered.

    Reference: https://docs.aws.amazon.com/sns/latest/api/API_Publish.html
    Reference: https://docs.aws.amazon.com/sns/latest/dg/sms_sending-overview.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    topic_arn = sns.create_topic(Name=ctx.unique_name("sim2real-e164-"), Tags=[_TAG])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda a=topic_arn: sns.delete_topic(TopicArn=a), "NotFound"))
    url = _wired_queue(ctx, sns, sqs, topic_arn)

    body = ctx.unique_name("sim2real-e164-body-")
    accepted = sns.publish(TopicArn=topic_arn, Message=body)
    assert accepted.get("MessageId"), f"Publish to the topic returned no MessageId: {accepted!r}"
    latency, seen = _bodies_until(ctx, sqs, url, body)

    refused = ctx.unique_name("sim2real-e164-refused-")
    for number in _NOT_E164:
        got = _refusal(lambda n=number: sns.publish(PhoneNumber=n, Message=refused))
        expected = ("InvalidParameter",
                    f"Invalid parameter: PhoneNumber Reason: {number} is not valid to publish to")
        assert got == expected, f"Publish to PhoneNumber {number!r} answered {got!r}, expected {expected!r}"

    # Delivery is unordered: the refused body is held absent for at least three times the
    # control's measured latency on the same wiring.
    deadline = time.monotonic() + max(10.0, 3.0 * latency)
    while time.monotonic() < deadline:
        seen |= _drain(sqs, url)
    assert refused not in seen, f"a refused PhoneNumber publish reached the topic's subscriber: {sorted(seen)!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
