"""message-body-cidr-filter-delivers-only-addresses-inside-a-22-block."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "message-body-cidr-filter-delivers-only-addresses-inside-a-22-block"
GROUP = "filter-policy"
SERVICES = ["sns", "sqs"]

_TAG = "sns-body-cidr-22"
_BLOCK = "172.16.8.0/22"

# label -> raw JSON body; the label rides inside the body so the queue side can name each one.
_BODIES = {
    "first": '{"label": "first", "peer": {"addr": "172.16.8.0"}}',
    "last": '{"label": "last", "peer": {"addr": "172.16.11.255"}}',
    "inner": '{"label": "inner", "peer": {"addr": "172.16.10.17"}}',
    "above": '{"label": "above", "peer": {"addr": "172.16.12.0"}}',
    "below": '{"label": "below", "peer": {"addr": "172.16.7.255"}}',
    "word": '{"label": "word", "peer": {"addr": "gateway"}}',
    "absent": '{"label": "absent", "peer": {"port": 443}}',
}
_INSIDE = {"first", "last", "inner"}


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
    grant = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "sns.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}},
        }],
    }
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(grant)})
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
    """With FilterPolicyScope MessageBody, a `cidr` /22 on a nested body key delivers the block's
    first, last and an inner address to the queue, and withholds the neighbours just outside it,
    a non-address string and a body without the key.
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")

    topic_arn = sns.create_topic(
        Name=ctx.unique_name("sim2real-xsvc-cidr22-"),
        Tags=[{"Key": "sim2real", "Value": _TAG}],
    )["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))

    all_url, all_arn = _make_queue(ctx, sqs, topic_arn, "sim2real-xsvc-c22all-")
    cidr_url, cidr_arn = _make_queue(ctx, sqs, topic_arn, "sim2real-xsvc-c22flt-")

    plain_sub = sns.subscribe(
        TopicArn=topic_arn, Protocol="sqs", Endpoint=all_arn, ReturnSubscriptionArn=True,
        Attributes={"RawMessageDelivery": "true"},
    )["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=plain_sub), "NotFound"))

    policy = {"peer": {"addr": [{"cidr": _BLOCK}]}}
    cidr_sub = sns.subscribe(
        TopicArn=topic_arn, Protocol="sqs", Endpoint=cidr_arn, ReturnSubscriptionArn=True,
        Attributes={"RawMessageDelivery": "true", "FilterPolicyScope": "MessageBody",
                    "FilterPolicy": json.dumps(policy)},
    )["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=cidr_sub), "NotFound"))

    stored = sns.get_subscription_attributes(SubscriptionArn=cidr_sub)["Attributes"]
    assert stored.get("FilterPolicyScope") == "MessageBody", (
        f"the subscription's FilterPolicyScope reads {stored.get('FilterPolicyScope')!r}"
    )
    assert json.loads(stored["FilterPolicy"]) == policy, (
        f"the stored FilterPolicy reads {stored['FilterPolicy']!r}, expected {policy!r}"
    )

    started = time.monotonic()
    for body in _BODIES.values():
        sns.publish(TopicArn=topic_arn, Message=body)

    # The unfiltered queue is the barrier: once it holds every publish, the filtered
    # subscription has had the same chance to receive each one.
    reached_all: set[str] = set()
    deadline = started + 120
    while reached_all != set(_BODIES):
        assert time.monotonic() < deadline, (
            f"the unfiltered queue received only {sorted(reached_all)!r} of {sorted(_BODIES)!r}"
        )
        reached_all.update(_labels_from(sqs, all_url))
    latency = time.monotonic() - started

    reached_cidr: list[str] = []
    hold_until = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < hold_until or not _INSIDE <= set(reached_cidr):
        assert time.monotonic() < hold_until + 120, (
            f"the cidr queue received {sorted(set(reached_cidr))!r}, never all of {sorted(_INSIDE)!r}"
        )
        reached_cidr.extend(_labels_from(sqs, cidr_url))

    # An in-block publish sent after every outside one has been fanned out must arrive before
    # absence is graded, and the drained queue must then hold nothing visible or in flight.
    sns.publish(TopicArn=topic_arn, Message='{"label": "closer", "peer": {"addr": "172.16.9.1"}}')
    closer_by = time.monotonic() + 120
    while "closer" not in reached_cidr:
        assert time.monotonic() < closer_by, (
            f"the cidr queue never received the trailing publish from inside {_BLOCK}"
        )
        reached_cidr.extend(_labels_from(sqs, cidr_url))
    depth_by = time.monotonic() + 60
    while (depth := _depth(sqs, cidr_url)) != (0, 0):
        assert time.monotonic() < depth_by, (
            f"the drained cidr queue still reports {depth!r} (visible, in-flight) messages"
        )
        reached_cidr.extend(_labels_from(sqs, cidr_url))

    delivered = set(reached_cidr) - {"closer"}
    assert delivered == _INSIDE, (
        f"a {_BLOCK} body filter delivered {sorted(delivered)!r}; expected exactly {sorted(_INSIDE)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
