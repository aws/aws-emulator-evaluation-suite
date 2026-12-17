"""cidr-attribute-policy-past-32-bits-is-rejected-and-a-24-block-matches-array-members."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cidr-attribute-policy-past-32-bits-is-rejected-and-a-24-block-matches-array-members"
GROUP = "filter-policy"
SERVICES = ["sns", "sqs"]

_REFUSED = {"origin": [{"cidr": "10.20.30.0/33"}]}
_BLOCK = {"origin": [{"cidr": "10.20.30.0/24"}]}

# label -> (DataType, StringValue) of the "origin" attribute.
_CASES = {
    "inside-first": ("String", "10.20.30.0"),
    "inside-last": ("String", "10.20.30.255"),
    "array-one-inside": ("String.Array", json.dumps(["192.0.2.10", "10.20.30.77"])),
    "neighbour-block": ("String", "10.20.31.0"),
    "array-none-inside": ("String.Array", json.dumps(["192.0.2.10", "10.20.29.255"])),
    "not-an-address": ("String", "10.20.30.x"),
}
_PASSES = {"inside-first", "inside-last", "array-one-inside"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes are swallowed."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _queue_for(ctx, sqs, topic_arn: str, role: str) -> tuple[str, str]:
    """A queue SNS may deliver to from this topic alone: (url, arn)."""
    url = sqs.create_queue(
        QueueName=ctx.unique_name(f"sim2real-xsvc-cidr-{role}-"),
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "sns.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}},
        }],
    }
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})
    return url, arn


def _drain(sqs, url: str) -> list[str]:
    """Bodies received in one long poll, deleted as they are read."""
    msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2).get("Messages", [])
    for m in msgs:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return [m["Body"] for m in msgs]


def _collect(sqs, url: str, want: set[str], budget_s: float = 90.0) -> tuple[float, list[str]]:
    """(seconds, bodies) once every label in ``want`` has arrived; raises when the budget runs out."""
    start = time.monotonic()
    seen: list[str] = []
    while not want <= set(seen):
        if time.monotonic() - start > budget_s:
            raise AssertionError(f"after {budget_s}s only {sorted(set(seen))!r} of {sorted(want)!r} arrived")
        seen.extend(_drain(sqs, url))
    return time.monotonic() - start, seen


def _absent_for(sqs, url: str, latency_s: float) -> list[str]:
    """Everything the queue yields over ``max(10 s, 3 L)``."""
    deadline = time.monotonic() + max(10.0, 3.0 * latency_s)
    seen: list[str] = []
    while time.monotonic() < deadline:
        seen.extend(_drain(sqs, url))
    return seen


def _subscriptions(sns, topic_arn: str) -> list[dict]:
    pages = sns.get_paginator("list_subscriptions_by_topic").paginate(TopicArn=topic_arn)
    return [s for page in pages for s in page["Subscriptions"]]


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:eventing", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """Subscribe refuses a `cidr` filter with a /33 prefix and creates no subscription; the same
    block at /24 is accepted and delivers addresses inside it, String.Array members included.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/string-value-matching.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")

    topic_arn = sns.create_topic(
        Name=ctx.unique_name("sim2real-xsvc-cidr-"), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))

    filtered_url, filtered_arn = _queue_for(ctx, sqs, topic_arn, "f")
    control_url, control_arn = _queue_for(ctx, sqs, topic_arn, "c")

    refused_policy = json.dumps(_REFUSED)
    code, message = _error(lambda: sns.subscribe(
        TopicArn=topic_arn, Protocol="sqs", Endpoint=filtered_arn, ReturnSubscriptionArn=True,
        Attributes={"RawMessageDelivery": "true", "FilterPolicy": refused_policy},
    ))
    assert code == "InvalidParameter", f"a /33 cidr filter was refused with {code!r}: {message!r}"
    expected_message = "Invalid parameter: Attributes Reason: FilterPolicy: IPv4 mask bits must be < 32"
    assert message == expected_message, f"refusal message {message!r}, expected {expected_message!r}"
    assert _subscriptions(sns, topic_arn) == [], "the refused Subscribe left a subscription on the topic"

    filtered_sub = sns.subscribe(
        TopicArn=topic_arn, Protocol="sqs", Endpoint=filtered_arn, ReturnSubscriptionArn=True,
        Attributes={"RawMessageDelivery": "true", "FilterPolicy": json.dumps(_BLOCK)},
    )["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=filtered_sub), "NotFound"))
    control_sub = sns.subscribe(
        TopicArn=topic_arn, Protocol="sqs", Endpoint=control_arn, ReturnSubscriptionArn=True,
        Attributes={"RawMessageDelivery": "true"},
    )["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=control_sub), "NotFound"))

    for label, (dtype, value) in _CASES.items():
        sns.publish(TopicArn=topic_arn, Message=label, MessageAttributes={
            "case": {"DataType": "String", "StringValue": label},
            "origin": {"DataType": dtype, "StringValue": value},
        })

    latency, control_seen = _collect(sqs, control_url, set(_CASES))
    assert sorted(set(control_seen)) == sorted(_CASES), (
        f"the unfiltered subscription received {sorted(set(control_seen))!r}, expected every case"
    )

    _, filtered_seen = _collect(sqs, filtered_url, _PASSES)
    filtered_seen.extend(_absent_for(sqs, filtered_url, latency))
    assert sorted(set(filtered_seen)) == sorted(_PASSES), (
        f"cidr 10.20.30.0/24 subscription received {sorted(set(filtered_seen))!r}, "
        f"expected exactly {sorted(_PASSES)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
