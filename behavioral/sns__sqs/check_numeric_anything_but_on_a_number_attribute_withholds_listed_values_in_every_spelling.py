"""numeric-anything-but-on-a-number-attribute-withholds-listed-values-in-every-spelling."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "numeric-anything-but-on-a-number-attribute-withholds-listed-values-in-every-spelling"
GROUP = "filter-policy"
SERVICES = ["sns", "sqs"]

_POLICY = {"price": [{"anything-but": [100, 500]}]}

# label -> the Number attribute value published, or None for a publish without the attribute.
_CASES = {
    "just-above": "101",
    "fraction-above": "100.1",
    "listed": "100",
    "listed-exponent": "5e2",
    "listed-trailing-zero": "500.0",
    "no-price": None,
}
_PASSES = {"just-above", "fraction-above"}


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


def _queue_for(ctx, sqs, topic_arn: str, role: str) -> tuple[str, str]:
    """A queue SNS may deliver to from this topic alone: (url, arn)."""
    url = sqs.create_queue(
        QueueName=ctx.unique_name(f"sim2real-xsvc-nab-{role}-"),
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


@tags("axis:negative-delivery", "cap:c7", "concern:eventing", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """`anything-but [100, 500]` on a Number attribute delivers 101 and 100.1 but withholds 100,
    5e2 and 500.0, matching by numeric value rather than text, and a publish lacking the key.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/numeric-value-matching.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")

    topic_arn = sns.create_topic(
        Name=ctx.unique_name("sim2real-xsvc-nab-"), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))

    filtered_url, filtered_arn = _queue_for(ctx, sqs, topic_arn, "f")
    control_url, control_arn = _queue_for(ctx, sqs, topic_arn, "c")

    filtered_sub = sns.subscribe(
        TopicArn=topic_arn, Protocol="sqs", Endpoint=filtered_arn, ReturnSubscriptionArn=True,
        Attributes={"RawMessageDelivery": "true", "FilterPolicy": json.dumps(_POLICY)},
    )["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=filtered_sub), "NotFound"))
    control_sub = sns.subscribe(
        TopicArn=topic_arn, Protocol="sqs", Endpoint=control_arn, ReturnSubscriptionArn=True,
        Attributes={"RawMessageDelivery": "true"},
    )["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=control_sub), "NotFound"))

    stored = sns.get_subscription_attributes(SubscriptionArn=filtered_sub)["Attributes"]
    assert json.loads(stored.get("FilterPolicy", "null")) == _POLICY, (
        f"stored FilterPolicy {stored.get('FilterPolicy')!r}, expected {_POLICY!r}"
    )

    for label, value in _CASES.items():
        attrs = {"case": {"DataType": "String", "StringValue": label}}
        if value is not None:
            attrs["price"] = {"DataType": "Number", "StringValue": value}
        sns.publish(TopicArn=topic_arn, Message=label, MessageAttributes=attrs)

    latency, control_seen = _collect(sqs, control_url, set(_CASES))
    assert sorted(set(control_seen)) == sorted(_CASES), (
        f"the unfiltered subscription received {sorted(set(control_seen))!r}, expected every case"
    )

    _, filtered_seen = _collect(sqs, filtered_url, _PASSES)
    filtered_seen.extend(_absent_for(sqs, filtered_url, latency))
    assert sorted(set(filtered_seen)) == sorted(_PASSES), (
        f"anything-but [100, 500] subscription received {sorted(set(filtered_seen))!r}, "
        f"expected exactly {sorted(_PASSES)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
