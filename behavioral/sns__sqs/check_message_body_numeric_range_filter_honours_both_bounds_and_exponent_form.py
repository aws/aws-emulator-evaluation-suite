"""message-body-numeric-range-filter-honours-both-bounds-and-exponent-form."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "message-body-numeric-range-filter-honours-both-bounds-and-exponent-form"
GROUP = "filter-policy"
SERVICES = ["sns", "sqs"]

_TAG = "sns-body-numeric"

# label -> raw JSON body, written by hand so the number keeps the exact form it is sent in.
_BODIES = {
    "low_edge": '{"label": "low_edge", "order": {"weight": 0}}',
    "just_above": '{"label": "just_above", "order": {"weight": 0.25}}',
    "high_edge": '{"label": "high_edge", "order": {"weight": 40}}',
    "exponent": '{"label": "exponent", "order": {"weight": 4e1}}',
    "past_high": '{"label": "past_high", "order": {"weight": 40.5}}',
    "negative": '{"label": "negative", "order": {"weight": -3}}',
    "quoted": '{"label": "quoted", "order": {"weight": "20"}}',
}
_IN_RANGE = {"just_above", "high_edge", "exponent"}


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _make_queue(ctx, sqs, topic_arn: str, stem: str) -> tuple[str, str]:
    """A queue of the check's own that accepts SendMessage only from ``topic_arn``."""
    url = sqs.create_queue(QueueName=ctx.unique_name(stem), tags={"sim2real": _TAG})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "sns.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}},
        }],
    })})
    return url, arn


def _labels_from(sqs, url: str) -> list[str]:
    """One receive round: the labels of what arrived, each message deleted once read."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1)
    labels = []
    for msg in got.get("Messages", []):
        labels.append(json.loads(msg["Body"])["label"])
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return labels


def _depth(sqs, url: str) -> tuple[int, int]:
    """The queue's (visible, in-flight) message counts."""
    attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=[
        "ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible",
    ])["Attributes"]
    return (int(attrs["ApproximateNumberOfMessages"]),
            int(attrs["ApproximateNumberOfMessagesNotVisible"]))


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A MessageBody `numeric` range `> 0, <= 40` delivers the upper bound in plain and exponent
    form and a fraction above zero, and withholds zero, a value past 40, a negative and a quoted
    number string.
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")

    topic_arn = sns.create_topic(
        Name=ctx.unique_name("sim2real-xsvc-numrng-"),
        Tags=[{"Key": "sim2real", "Value": _TAG}],
    )["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))

    all_url, all_arn = _make_queue(ctx, sqs, topic_arn, "sim2real-xsvc-numall-")
    range_url, range_arn = _make_queue(ctx, sqs, topic_arn, "sim2real-xsvc-numflt-")

    plain_sub = sns.subscribe(
        TopicArn=topic_arn, Protocol="sqs", Endpoint=all_arn, ReturnSubscriptionArn=True,
        Attributes={"RawMessageDelivery": "true"},
    )["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=plain_sub), "NotFound"))

    policy = {"order": {"weight": [{"numeric": [">", 0, "<=", 40]}]}}
    range_sub = sns.subscribe(
        TopicArn=topic_arn, Protocol="sqs", Endpoint=range_arn, ReturnSubscriptionArn=True,
        Attributes={"RawMessageDelivery": "true", "FilterPolicyScope": "MessageBody",
                    "FilterPolicy": json.dumps(policy)},
    )["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=range_sub), "NotFound"))

    stored = json.loads(
        sns.get_subscription_attributes(SubscriptionArn=range_sub)["Attributes"]["FilterPolicy"]
    )
    assert stored == policy, f"the stored FilterPolicy reads {stored!r}, expected {policy!r}"

    started = time.monotonic()
    for body in _BODIES.values():
        sns.publish(TopicArn=topic_arn, Message=body)

    # The unfiltered queue is the barrier for the filtered one.
    reached_all: set[str] = set()
    deadline = started + 120
    while reached_all != set(_BODIES):
        assert time.monotonic() < deadline, (
            f"the unfiltered queue received only {sorted(reached_all)!r} of {sorted(_BODIES)!r}"
        )
        reached_all.update(_labels_from(sqs, all_url))
    latency = time.monotonic() - started

    reached_range: list[str] = []
    hold_until = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < hold_until or not _IN_RANGE <= set(reached_range):
        assert time.monotonic() < hold_until + 120, (
            f"the range queue received {sorted(set(reached_range))!r}, "
            f"never all of {sorted(_IN_RANGE)!r}"
        )
        reached_range.extend(_labels_from(sqs, range_url))

    # An in-range publish sent after every out-of-range one has been fanned out must arrive
    # before absence is graded, and the drained queue must then hold nothing visible or in flight.
    sns.publish(TopicArn=topic_arn, Message='{"label": "closer", "order": {"weight": 7}}')
    closer_by = time.monotonic() + 120
    while "closer" not in reached_range:
        assert time.monotonic() < closer_by, (
            "the range queue never received the trailing publish with weight 7"
        )
        reached_range.extend(_labels_from(sqs, range_url))
    depth_by = time.monotonic() + 60
    while (depth := _depth(sqs, range_url)) != (0, 0):
        assert time.monotonic() < depth_by, (
            f"the drained range queue still reports {depth!r} (visible, in-flight) messages"
        )
        reached_range.extend(_labels_from(sqs, range_url))

    delivered = set(reached_range) - {"closer"}
    assert delivered == _IN_RANGE, (
        f"a (0, 40] body filter delivered {sorted(delivered)!r}; expected exactly {sorted(_IN_RANGE)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
