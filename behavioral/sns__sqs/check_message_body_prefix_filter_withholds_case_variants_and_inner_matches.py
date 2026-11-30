"""message-body-prefix-filter-withholds-case-variants-and-inner-matches."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "message-body-prefix-filter-withholds-case-variants-and-inner-matches"
GROUP = "filter-policy"
SERVICES = ["sns", "sqs"]

_TAG = "sns-body-prefix"
_PREFIX = "inv-"

# label -> the body's doc.ref value; a number is sent as a JSON number, not a string.
_REFS = {
    "starts": "inv-20931",
    "only_prefix": "inv-",
    "upper": "INV-20931",
    "inner": "pre-inv-20931",
    "short": "inv",
    "underscore": "inv_20931",
    "number": 20931,
}
_STARTS_WITH = {"starts", "only_prefix"}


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


@tags("axis:negative-delivery", "cap:c7", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A MessageBody `prefix` filter withholds an upper-cased prefix, the prefix in mid-string, a
    value one character short, a lookalike separator and a JSON number, while values that start
    with the prefix, the prefix alone included, reach the queue.
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")

    topic_arn = sns.create_topic(
        Name=ctx.unique_name("sim2real-xsvc-pfx-"),
        Tags=[{"Key": "sim2real", "Value": _TAG}],
    )["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))

    all_url, all_arn = _make_queue(ctx, sqs, topic_arn, "sim2real-xsvc-pfxall-")
    pfx_url, pfx_arn = _make_queue(ctx, sqs, topic_arn, "sim2real-xsvc-pfxflt-")

    plain_sub = sns.subscribe(
        TopicArn=topic_arn, Protocol="sqs", Endpoint=all_arn, ReturnSubscriptionArn=True,
        Attributes={"RawMessageDelivery": "true"},
    )["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=plain_sub), "NotFound"))

    policy = {"doc": {"ref": [{"prefix": _PREFIX}]}}
    pfx_sub = sns.subscribe(
        TopicArn=topic_arn, Protocol="sqs", Endpoint=pfx_arn, ReturnSubscriptionArn=True,
        Attributes={"RawMessageDelivery": "true", "FilterPolicyScope": "MessageBody",
                    "FilterPolicy": json.dumps(policy)},
    )["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=pfx_sub), "NotFound"))

    stored = json.loads(
        sns.get_subscription_attributes(SubscriptionArn=pfx_sub)["Attributes"]["FilterPolicy"]
    )
    assert stored == policy, f"the stored FilterPolicy reads {stored!r}, expected {policy!r}"

    started = time.monotonic()
    for label, ref in _REFS.items():
        sns.publish(TopicArn=topic_arn, Message=json.dumps({"label": label, "doc": {"ref": ref}}))

    # The unfiltered queue is the barrier: every withheld value had its chance to arrive.
    reached_all: set[str] = set()
    deadline = started + 120
    while reached_all != set(_REFS):
        assert time.monotonic() < deadline, (
            f"the unfiltered queue received only {sorted(reached_all)!r} of {sorted(_REFS)!r}"
        )
        reached_all.update(_labels_from(sqs, all_url))
    latency = time.monotonic() - started

    reached_pfx: list[str] = []
    hold_until = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < hold_until or not _STARTS_WITH <= set(reached_pfx):
        assert time.monotonic() < hold_until + 120, (
            f"the prefix queue received {sorted(set(reached_pfx))!r}, "
            f"never all of {sorted(_STARTS_WITH)!r}"
        )
        reached_pfx.extend(_labels_from(sqs, pfx_url))

    # A matching publish sent after every near miss has been fanned out must arrive before
    # absence is graded, and the drained queue must then hold nothing visible or in flight.
    sns.publish(TopicArn=topic_arn,
                Message=json.dumps({"label": "closer", "doc": {"ref": "inv-closer"}}))
    closer_by = time.monotonic() + 120
    while "closer" not in reached_pfx:
        assert time.monotonic() < closer_by, (
            "the prefix queue never received the trailing publish whose ref starts with the prefix"
        )
        reached_pfx.extend(_labels_from(sqs, pfx_url))
    depth_by = time.monotonic() + 60
    while (depth := _depth(sqs, pfx_url)) != (0, 0):
        assert time.monotonic() < depth_by, (
            f"the drained prefix queue still reports {depth!r} (visible, in-flight) messages"
        )
        reached_pfx.extend(_labels_from(sqs, pfx_url))

    delivered = set(reached_pfx) - {"closer"}
    assert delivered == _STARTS_WITH, (
        f"the {_PREFIX!r} prefix filter delivered {sorted(delivered)!r}; "
        f"expected {sorted(_STARTS_WITH)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
