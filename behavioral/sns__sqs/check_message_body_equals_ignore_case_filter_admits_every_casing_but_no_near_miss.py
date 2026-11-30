"""message-body-equals-ignore-case-filter-admits-every-casing-but-no-near-miss."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "message-body-equals-ignore-case-filter-admits-every-casing-but-no-near-miss"
GROUP = "filter-policy"
SERVICES = ["sns", "sqs"]

_TAG = "sns-body-eq-icase"

# label -> the body's plan.tier value.
_TIERS = {
    "exact": "Silver",
    "upper": "SILVER",
    "lower": "silver",
    "mixed": "sIlVeR",
    "longer": "Silverware",
    "spaced": "Silver ",
    "other": "Bronze",
}
_ANY_CASE = {"exact", "upper", "lower", "mixed"}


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


def _subscribe(ctx, sns, topic_arn: str, queue_arn: str, policy: dict | None) -> str:
    attrs = {"RawMessageDelivery": "true"}
    if policy is not None:
        attrs.update(FilterPolicyScope="MessageBody", FilterPolicy=json.dumps(policy))
    sub = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn,
                        ReturnSubscriptionArn=True, Attributes=attrs)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda s=sub: sns.unsubscribe(SubscriptionArn=s), "NotFound"))
    return sub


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
    """A MessageBody `equals-ignore-case` filter delivers a value in any casing but not a longer
    value, a trailing space or another word, while the plain exact-match policy on the same key
    delivers only the identical casing.
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")

    topic_arn = sns.create_topic(
        Name=ctx.unique_name("sim2real-xsvc-eqic-"),
        Tags=[{"Key": "sim2real", "Value": _TAG}],
    )["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))

    all_url, all_arn = _make_queue(ctx, sqs, topic_arn, "sim2real-xsvc-eqicall-")
    icase_url, icase_arn = _make_queue(ctx, sqs, topic_arn, "sim2real-xsvc-eqicflt-")
    exact_url, exact_arn = _make_queue(ctx, sqs, topic_arn, "sim2real-xsvc-eqicexa-")

    _subscribe(ctx, sns, topic_arn, all_arn, None)
    icase_policy = {"plan": {"tier": [{"equals-ignore-case": "Silver"}]}}
    icase_sub = _subscribe(ctx, sns, topic_arn, icase_arn, icase_policy)
    _subscribe(ctx, sns, topic_arn, exact_arn, {"plan": {"tier": ["Silver"]}})

    stored = json.loads(
        sns.get_subscription_attributes(SubscriptionArn=icase_sub)["Attributes"]["FilterPolicy"]
    )
    assert stored == icase_policy, f"the stored FilterPolicy reads {stored!r}"

    started = time.monotonic()
    for label, tier in _TIERS.items():
        sns.publish(TopicArn=topic_arn, Message=json.dumps({"label": label, "plan": {"tier": tier}}))

    # The unfiltered queue is the barrier for both filtered ones.
    reached_all: set[str] = set()
    deadline = started + 120
    while reached_all != set(_TIERS):
        assert time.monotonic() < deadline, (
            f"the unfiltered queue received only {sorted(reached_all)!r} of {sorted(_TIERS)!r}"
        )
        reached_all.update(_labels_from(sqs, all_url))
    latency = time.monotonic() - started

    icase_seen: list[str] = []
    exact_seen: list[str] = []
    hold_until = time.monotonic() + max(10.0, 3 * latency)
    while (time.monotonic() < hold_until or not _ANY_CASE <= set(icase_seen)
           or "exact" not in exact_seen):
        assert time.monotonic() < hold_until + 120, (
            f"the filtered queues saw ignore-case {sorted(set(icase_seen))!r} and exact "
            f"{sorted(set(exact_seen))!r} without completing"
        )
        icase_seen.extend(_labels_from(sqs, icase_url))
        exact_seen.extend(_labels_from(sqs, exact_url))

    # A publish both policies match, sent after every near miss has been fanned out, must reach
    # both queues before absence is graded; each drained queue must then hold nothing.
    sns.publish(TopicArn=topic_arn,
                Message=json.dumps({"label": "closer", "plan": {"tier": "Silver"}}))
    closer_by = time.monotonic() + 120
    while "closer" not in icase_seen or "closer" not in exact_seen:
        assert time.monotonic() < closer_by, (
            "the trailing 'Silver' publish reached ignore-case "
            f"{'closer' in icase_seen} and exact {'closer' in exact_seen}, not both"
        )
        icase_seen.extend(_labels_from(sqs, icase_url))
        exact_seen.extend(_labels_from(sqs, exact_url))
    depth_by = time.monotonic() + 60
    while (depths := (_depth(sqs, icase_url), _depth(sqs, exact_url))) != ((0, 0), (0, 0)):
        assert time.monotonic() < depth_by, (
            f"the drained ignore-case and exact queues still report {depths!r} "
            "(visible, in-flight) messages"
        )
        icase_seen.extend(_labels_from(sqs, icase_url))
        exact_seen.extend(_labels_from(sqs, exact_url))

    icase_got = set(icase_seen) - {"closer"}
    exact_got = set(exact_seen) - {"closer"}
    assert icase_got == _ANY_CASE, (
        f"equals-ignore-case delivered {sorted(icase_got)!r}; expected {sorted(_ANY_CASE)!r}"
    )
    assert exact_got == {"exact"}, (
        f"the exact-match policy delivered {sorted(exact_got)!r}; expected only ['exact']"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
