"""numeric-filter-matches-a-string-array-attribute-by-any-numeric-element."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "numeric-filter-matches-a-string-array-attribute-by-any-numeric-element"
GROUP = "filter-policy"
SERVICES = ["sns", "sqs"]

_POLICY = {"score": [{"numeric": [">=", 10]}]}
# label -> ((DataType, StringValue) of the `score` attribute, or None to omit it; must it deliver)
_CASES = {
    "array-one-above": (("String.Array", "[5, 12]"), True),
    "array-at-bound": (("String.Array", "[10]"), True),
    "array-all-below": (("String.Array", "[1, 9.5]"), False),
    "array-quoted": (("String.Array", '["12", "40"]'), False),
    "number-above": (("Number", "12"), True),
    "number-below": (("Number", "9"), False),
    "no-attribute": (None, False),
}
_QUEUE_GONE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _topic_queue(ctx, sqs, topic_arn: str, stem: str) -> tuple[str, str]:
    """A tagged queue that accepts SendMessage from ``topic_arn`` alone; returns (url, arn)."""
    url = sqs.create_queue(QueueName=ctx.unique_name(stem), tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), *_QUEUE_GONE))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
        "Action": "sqs:SendMessage", "Resource": arn,
        "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}}}]}
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(grant)})
    return url, arn


def _attach(ctx, sns, topic_arn: str, queue_arn: str, attributes: dict) -> str:
    sub = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn,
                        Attributes=attributes, ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda s=sub: sns.unsubscribe(SubscriptionArn=s), "NotFound"))
    return sub


def _publish(sns, topic_arn: str, label: str, score) -> None:
    attrs = {"label": {"DataType": "String", "StringValue": label}}
    if score is not None:
        attrs["score"] = {"DataType": score[0], "StringValue": score[1]}
    sns.publish(TopicArn=topic_arn, Message=label, MessageAttributes=attrs)


def _drain(sqs, url: str) -> list[str]:
    """Bodies of one short receive; each received message is deleted."""
    msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                               WaitTimeSeconds=1).get("Messages", [])
    if msgs:
        sqs.delete_message_batch(QueueUrl=url, Entries=[
            {"Id": str(i), "ReceiptHandle": m["ReceiptHandle"]} for i, m in enumerate(msgs)])
    return [m["Body"] for m in msgs]


def _until_live(sns, sqs, topic_arn: str, url: str) -> None:
    """Publish a value the filter admits until the filtered queue receives one."""
    for attempt in range(8):
        _publish(sns, topic_arn, f"warm-{attempt}", ("Number", "50"))
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            if any(b.startswith("warm-") for b in _drain(sqs, url)):
                return
    raise AssertionError("the filtered subscription never delivered an admitted warm-up publish")


@tags("axis:negative-delivery", "cap:c1", "concern:data-plane", "concern:eventing",
      "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A policy `numeric [">=", 10]` delivers a String.Array attribute when any numeric element
    meets the bound and withholds arrays whose numbers all fall short or that hold only quoted
    strings, as it does for Number attributes; an unfiltered subscription receives every publish.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/numeric-value-matching.html
    Reference: https://docs.aws.amazon.com/sns/latest/dg/sns-message-attributes.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    topic_arn = sns.create_topic(Name=ctx.unique_name("sim2real-xsvc-nsa-"),
                                 Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))

    filtered_url, filtered_arn = _topic_queue(ctx, sqs, topic_arn, "sim2real-xsvc-nsa-f-")
    every_url, every_arn = _topic_queue(ctx, sqs, topic_arn, "sim2real-xsvc-nsa-a-")
    sub = _attach(ctx, sns, topic_arn, filtered_arn,
                  {"RawMessageDelivery": "true", "FilterPolicy": json.dumps(_POLICY)})
    _attach(ctx, sns, topic_arn, every_arn, {"RawMessageDelivery": "true"})

    stored = sns.get_subscription_attributes(SubscriptionArn=sub)["Attributes"]
    assert json.loads(stored["FilterPolicy"]) == _POLICY, (
        f"the subscription stored FilterPolicy {stored['FilterPolicy']!r}, expected {_POLICY!r}")

    _until_live(sns, sqs, topic_arn, filtered_url)

    start = time.monotonic()
    for label, (score, _) in _CASES.items():
        _publish(sns, topic_arn, label, score)

    every: set[str] = set()
    filtered: set[str] = set()
    deadline = start + 120
    while every < set(_CASES):
        assert time.monotonic() < deadline, (
            f"the unfiltered queue received only {sorted(every)!r} of {sorted(_CASES)!r}")
        every.update(b for b in _drain(sqs, every_url) if not b.startswith("warm-"))
        filtered.update(b for b in _drain(sqs, filtered_url) if not b.startswith("warm-"))
    latency = time.monotonic() - start

    # Withheld publishes are proven absent over a window derived from the control's latency.
    hold_until = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < hold_until:
        filtered.update(b for b in _drain(sqs, filtered_url) if not b.startswith("warm-"))

    want = {label for label, (_, delivered) in _CASES.items() if delivered}
    assert every == set(_CASES), f"the unfiltered queue received {sorted(every)!r}"
    assert filtered == want, (
        f"numeric >= 10 delivered {sorted(filtered)!r}; expected exactly {sorted(want)!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
