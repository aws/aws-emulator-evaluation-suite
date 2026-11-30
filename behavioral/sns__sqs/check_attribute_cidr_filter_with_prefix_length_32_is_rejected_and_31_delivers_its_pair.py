"""attribute-cidr-filter-with-prefix-length-32-is-rejected-and-31-delivers-its-pair."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "attribute-cidr-filter-with-prefix-length-32-is-rejected-and-31-delivers-its-pair"
GROUP = "filter-policy"
SERVICES = ["sns", "sqs"]

_TAG = "sns-attr-cidr-len"
_HOST_POLICY = {"origin": [{"cidr": "192.168.40.7/32"}]}
_PAIR_POLICY = {"origin": [{"cidr": "192.168.40.6/31"}]}
_SUBSCRIBE_REFUSAL = (
    "InvalidParameter",
    "Invalid parameter: Attributes Reason: FilterPolicy: IPv4 mask bits must be < 32",
)
_UPDATE_REFUSAL = ("InvalidParameter", "Invalid parameter: FilterPolicy: IPv4 mask bits must be < 32")

# label -> the String attribute value each publish carries; a /31 at .6 spans .6 and .7.
_ORIGINS = {"low": "192.168.40.6", "high": "192.168.40.7", "after": "192.168.40.8",
            "before": "192.168.40.5"}
_PAIR = {"low", "high"}


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success fails the check, naming the result."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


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
    """One receive round: the label attribute of each arrival, deleted once read."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1,
                              MessageAttributeNames=["label"])
    labels = []
    for msg in got.get("Messages", []):
        labels.append(msg["MessageAttributes"]["label"]["StringValue"])
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return labels


def _depth(sqs, url: str) -> tuple[int, int]:
    """The queue's (visible, in-flight) message counts."""
    attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=[
        "ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible",
    ])["Attributes"]
    return (int(attrs["ApproximateNumberOfMessages"]),
            int(attrs["ApproximateNumberOfMessagesNotVisible"]))


def _endpoints(sns, topic_arn: str) -> list[str]:
    pages = sns.get_paginator("list_subscriptions_by_topic").paginate(TopicArn=topic_arn)
    return sorted(s["Endpoint"] for page in pages for s in page["Subscriptions"])


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:eventing",
      "concern:negative-classes", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A message-attribute `cidr` with IPv4 prefix length 32 is refused by Subscribe and by
    SetSubscriptionAttributes, leaving no subscription or stored policy behind, while /31 is
    accepted and delivers exactly the two addresses of its block to the queue.
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")

    topic_arn = sns.create_topic(
        Name=ctx.unique_name("sim2real-xsvc-cidrlen-"),
        Tags=[{"Key": "sim2real", "Value": _TAG}],
    )["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))

    all_url, all_arn = _make_queue(ctx, sqs, topic_arn, "sim2real-xsvc-clenall-")
    pair_url, pair_arn = _make_queue(ctx, sqs, topic_arn, "sim2real-xsvc-clenflt-")

    plain_sub = sns.subscribe(
        TopicArn=topic_arn, Protocol="sqs", Endpoint=all_arn, ReturnSubscriptionArn=True,
        Attributes={"RawMessageDelivery": "true"},
    )["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=plain_sub), "NotFound"))

    refused = _refusal(lambda: sns.subscribe(
        TopicArn=topic_arn, Protocol="sqs", Endpoint=pair_arn, ReturnSubscriptionArn=True,
        Attributes={"RawMessageDelivery": "true", "FilterPolicy": json.dumps(_HOST_POLICY)},
    ))
    assert refused == _SUBSCRIBE_REFUSAL, f"Subscribe with a /32 cidr answered {refused!r}"
    listed = _endpoints(sns, topic_arn)
    assert listed == [all_arn], (
        f"after the refused Subscribe the topic lists {len(listed)} subscription(s); "
        "only the unfiltered queue's should exist"
    )

    pair_sub = sns.subscribe(
        TopicArn=topic_arn, Protocol="sqs", Endpoint=pair_arn, ReturnSubscriptionArn=True,
        Attributes={"RawMessageDelivery": "true", "FilterPolicy": json.dumps(_PAIR_POLICY)},
    )["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=pair_sub), "NotFound"))

    refused_again = _refusal(lambda: sns.set_subscription_attributes(
        SubscriptionArn=pair_sub, AttributeName="FilterPolicy",
        AttributeValue=json.dumps(_HOST_POLICY),
    ))
    assert refused_again == _UPDATE_REFUSAL, (
        f"SetSubscriptionAttributes with a /32 cidr answered {refused_again!r}"
    )
    kept = sns.get_subscription_attributes(SubscriptionArn=pair_sub)["Attributes"]
    assert json.loads(kept["FilterPolicy"]) == _PAIR_POLICY, (
        f"the refused update left FilterPolicy reading {kept['FilterPolicy']!r}"
    )

    started = time.monotonic()
    for label, origin in _ORIGINS.items():
        sns.publish(TopicArn=topic_arn, Message=f"from {label}", MessageAttributes={
            "origin": {"DataType": "String", "StringValue": origin},
            "label": {"DataType": "String", "StringValue": label},
        })

    # The unfiltered queue is the barrier for the filtered one.
    reached_all: set[str] = set()
    deadline = started + 120
    while reached_all != set(_ORIGINS):
        assert time.monotonic() < deadline, (
            f"the unfiltered queue received only {sorted(reached_all)!r} of {sorted(_ORIGINS)!r}"
        )
        reached_all.update(_labels_from(sqs, all_url))
    latency = time.monotonic() - started

    reached_pair: list[str] = []
    hold_until = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < hold_until or not _PAIR <= set(reached_pair):
        assert time.monotonic() < hold_until + 120, (
            f"the /31 queue received {sorted(set(reached_pair))!r}, never all of {sorted(_PAIR)!r}"
        )
        reached_pair.extend(_labels_from(sqs, pair_url))

    # A publish from inside the /31 sent after the outside ones have been fanned out must arrive
    # before absence is graded, and the drained queue must then hold nothing visible or in flight.
    sns.publish(TopicArn=topic_arn, Message="from closer", MessageAttributes={
        "origin": {"DataType": "String", "StringValue": "192.168.40.7"},
        "label": {"DataType": "String", "StringValue": "closer"},
    })
    closer_by = time.monotonic() + 120
    while "closer" not in reached_pair:
        assert time.monotonic() < closer_by, (
            "the /31 queue never received the trailing publish from inside its block"
        )
        reached_pair.extend(_labels_from(sqs, pair_url))
    depth_by = time.monotonic() + 60
    while (depth := _depth(sqs, pair_url)) != (0, 0):
        assert time.monotonic() < depth_by, (
            f"the drained /31 queue still reports {depth!r} (visible, in-flight) messages"
        )
        reached_pair.extend(_labels_from(sqs, pair_url))

    delivered = set(reached_pair) - {"closer"}
    assert delivered == _PAIR, (
        f"a /31 attribute filter delivered {sorted(delivered)!r}; expected exactly {sorted(_PAIR)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
