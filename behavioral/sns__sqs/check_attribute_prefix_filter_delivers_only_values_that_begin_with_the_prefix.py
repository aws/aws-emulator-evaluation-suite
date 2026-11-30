"""attribute-prefix-filter-delivers-only-values-that-begin-with-the-prefix."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "attribute-prefix-filter-delivers-only-values-that-begin-with-the-prefix"
GROUP = "filter-policy"
SERVICES = ["sns", "sqs"]

_POLICY = {"event": [{"prefix": "order-"}]}
# attribute value -> whether the prefix operator must deliver it
_CASES = {
    "order-placed": True,
    "order-": True,
    "Order-placed": False,
    "reorder-placed": False,
}


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the named not-found codes count as already gone, anything else raises."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return go


def _own_queue(ctx, sqs, label: str, topic_arn: str) -> tuple[str, str]:
    """A tagged queue whose policy admits SendMessage from this one topic only."""
    url = sqs.create_queue(
        QueueName=ctx.unique_name(f"sim2real-xsvc-pfx-{label}-"),
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist"))
    arn = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    statement = {
        "Effect": "Allow",
        "Principal": {"Service": "sns.amazonaws.com"},
        "Action": "sqs:SendMessage",
        "Resource": arn,
        "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}},
    }
    sqs.set_queue_attributes(QueueUrl=url, Attributes={
        "Policy": json.dumps({"Version": "2012-10-17", "Statement": [statement]})})
    return url, arn


def _subscribe(ctx, sns, topic_arn: str, queue_arn: str, extra: dict) -> str:
    attrs = {"RawMessageDelivery": "true", **extra}
    sub = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn,
                        Attributes=attrs, ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda s=sub: sns.unsubscribe(SubscriptionArn=s), "NotFound"))
    return sub


def _publish(sns, topic_arn: str, marker: str, value: str) -> None:
    sns.publish(TopicArn=topic_arn, Message=marker,
                MessageAttributes={"event": {"DataType": "String", "StringValue": value}})


def _take(sqs, url: str) -> list[str]:
    """One long poll; every body received is deleted and returned."""
    msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2,
                               MessageAttributeNames=["All"]).get("Messages", [])
    if msgs:
        sqs.delete_message_batch(QueueUrl=url, Entries=[
            {"Id": str(i), "ReceiptHandle": m["ReceiptHandle"]} for i, m in enumerate(msgs)])
    return [m["Body"] for m in msgs]


def _prime(sns, sqs, topic_arn: str, filtered_url: str, marker: str) -> None:
    """Publish a matching marker until the filtered subscription delivers it, so it is live."""
    for _ in range(5):
        _publish(sns, topic_arn, marker, "order-warmup")
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            if marker in _take(sqs, filtered_url):
                return
    raise AssertionError("the filtered subscription never delivered a matching warm-up")


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An attribute filter `{"prefix": "order-"}` delivers a value beginning with `order-`, the bare
    prefix included, and withholds one differing only in case or with a leading character.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/string-value-matching.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")

    topic_arn = sns.create_topic(Name=ctx.unique_name("sim2real-xsvc-pfx-"),
                                 Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))

    filtered_url, filtered_arn = _own_queue(ctx, sqs, "f", topic_arn)
    control_url, control_arn = _own_queue(ctx, sqs, "c", topic_arn)
    filtered_sub = _subscribe(ctx, sns, topic_arn, filtered_arn,
                              {"FilterPolicy": json.dumps(_POLICY)})
    _subscribe(ctx, sns, topic_arn, control_arn, {})

    stored = sns.get_subscription_attributes(SubscriptionArn=filtered_sub)["Attributes"]
    assert json.loads(stored["FilterPolicy"]) == _POLICY, (
        f"the subscription stored FilterPolicy {stored['FilterPolicy']!r}, expected {_POLICY!r}")
    assert stored["FilterPolicyScope"] == "MessageAttributes", (
        f"an unscoped policy reported scope {stored['FilterPolicyScope']!r}")

    _prime(sns, sqs, topic_arn, filtered_url, ctx.unique_name("warm-"))

    markers = {ctx.unique_name("m-"): value for value in _CASES}
    expected = {m for m, value in markers.items() if _CASES[value]}
    start = time.monotonic()
    for marker, value in markers.items():
        _publish(sns, topic_arn, marker, value)

    control_seen: set[str] = set()
    filtered_seen: set[str] = set()
    deadline = start + 120
    while control_seen != set(markers) or not expected <= filtered_seen:
        if time.monotonic() > deadline:
            raise AssertionError(
                f"after 120 s the control queue held {len(control_seen)}/{len(markers)} markers, "
                f"the filtered queue {len(filtered_seen & expected)}/{len(expected)} expected ones")
        control_seen |= set(_take(sqs, control_url)) & set(markers)
        filtered_seen |= set(_take(sqs, filtered_url)) & set(markers)
    latency = time.monotonic() - start

    # Hold the filtered queue open for longer than the control path took, so a late leak is seen.
    hold_until = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < hold_until:
        filtered_seen |= set(_take(sqs, filtered_url)) & set(markers)

    delivered = sorted(markers[m] for m in filtered_seen)
    want = sorted(v for v, ok in _CASES.items() if ok)
    assert delivered == want, (
        f"the prefix filter delivered values {delivered!r}; expected exactly {want!r}")
    assert control_seen == set(markers), (
        f"the unfiltered subscription received {len(control_seen)} of {len(markers)} messages")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
