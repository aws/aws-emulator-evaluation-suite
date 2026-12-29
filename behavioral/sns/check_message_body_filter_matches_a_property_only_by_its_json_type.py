"""message-body-filter-matches-a-property-only-by-its-json-type."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "message-body-filter-matches-a-property-only-by-its-json-type"
GROUP = "filter-policy"
SERVICES = ["sns"]

_NUMERIC = {"qty": [{"numeric": ["=", 5]}]}
_STRING = {"qty": ["5"]}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _ids(sqs, url: str) -> set[str]:
    """Receive one batch from ``url``, delete it, and return the ``id`` of each delivered body."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1)
    out = set()
    for m in got.get("Messages", []):
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
        out.add(json.loads(json.loads(m["Body"])["Message"])["id"])
    return out


_DEPTH = ("ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible",
          "ApproximateNumberOfMessagesDelayed")


def _depth(sqs, url: str) -> dict[str, int]:
    """The queue's own visible, in-flight and delayed message counters."""
    attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=list(_DEPTH))["Attributes"]
    return {name: int(attrs[name]) for name in _DEPTH}


def _subscribed_queue(ctx, sns, sqs, topic_arn: str, label: str, policy: dict) -> str:
    """A queue of our own subscribed to ``topic_arn`` through a body-scoped ``policy``."""
    url = sqs.create_queue(QueueName=ctx.unique_name(f"sim2real-bodytype-{label}-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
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
    sub = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=arn,
                        Attributes={"FilterPolicyScope": "MessageBody",
                                    "FilterPolicy": json.dumps(policy)},
                        ReturnSubscriptionArn=True)["SubscriptionArn"]
    assert sub.startswith(f"{topic_arn}:"), f"subscription ARN {sub!r} is not under the topic"
    return url


@tags("axis:negative-delivery", "cap:c7", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """With a MessageBody scope, a numeric policy matches only a JSON number and a quoted string
    policy only a JSON string: 5 and "5" each reach exactly the subscription of their own type.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/numeric-value-matching.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    topic_arn = sns.create_topic(Name=ctx.unique_name("sim2real-bodytype-"),
                                 Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(lambda t=topic_arn: sns.delete_topic(TopicArn=t))

    num_url = _subscribed_queue(ctx, sns, sqs, topic_arn, "num", _NUMERIC)
    str_url = _subscribed_queue(ctx, sns, sqs, topic_arn, "str", _STRING)

    def publish(ident: str, qty) -> None:
        sns.publish(TopicArn=topic_arn, Message=json.dumps({"qty": qty, "id": ident}))

    # Warm both subscriptions: a body each policy admits, until one copy reaches each queue.
    seen_num: set[str] = set()
    seen_str: set[str] = set()
    for attempt in range(10):
        publish(f"warm-num-{attempt}", 5)
        publish(f"warm-str-{attempt}", "5")
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            seen_num |= _ids(sqs, num_url)
            seen_str |= _ids(sqs, str_url)
            if any(i.startswith("warm-num-") for i in seen_num) and any(
                    i.startswith("warm-str-") for i in seen_str):
                break
        if any(i.startswith("warm-num-") for i in seen_num) and any(
                i.startswith("warm-str-") for i in seen_str):
            break
    assert any(i.startswith("warm-num-") for i in seen_num), (
        f"the numeric-policy queue never received a JSON-number body; got {sorted(seen_num)!r}")
    assert any(i.startswith("warm-str-") for i in seen_str), (
        f"the string-policy queue never received a JSON-string body; got {sorted(seen_str)!r}")

    publish("number", 5)
    publish("string", "5")
    publish("float-number", 5.0)
    publish("other-number", 6)

    start = time.monotonic()
    left = ctx.time_left()
    left = 240.0 if left is None else left
    cap = max(20.0, min(120.0, left - 60))
    while not ({"number", "float-number"} <= seen_num and "string" in seen_str):
        assert time.monotonic() - start < cap, (
            f"expected deliveries missing: numeric queue {sorted(seen_num)!r}, "
            f"string queue {sorted(seen_str)!r}")
        seen_num |= _ids(sqs, num_url)
        seen_str |= _ids(sqs, str_url)
    latency = time.monotonic() - start

    # Hold the crossed deliveries' absence for three times the matched deliveries' latency.
    window_end = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < window_end:
        seen_num |= _ids(sqs, num_url)
        seen_str |= _ids(sqs, str_url)
    # Both queues' counters see a copy still delayed or not yet visible to a receive.
    depths = {"num": _depth(sqs, num_url), "str": _depth(sqs, str_url)}
    for _ in range(10):
        if not any(any(d.values()) for d in depths.values()):
            break
        seen_num |= _ids(sqs, num_url)
        seen_str |= _ids(sqs, str_url)
        time.sleep(2)
        depths = {"num": _depth(sqs, num_url), "str": _depth(sqs, str_url)}
    got_num = {i for i in seen_num if not i.startswith("warm-")}
    got_str = {i for i in seen_str if not i.startswith("warm-")}
    assert got_num == {"number", "float-number"}, (
        f"numeric policy delivered {sorted(got_num)!r}, expected the JSON numbers equal to 5 only")
    assert got_str == {"string"}, (
        f"string policy delivered {sorted(got_str)!r}, expected the JSON string \"5\" only")
    assert not any(any(d.values()) for d in depths.values()), (
        f"the queues still count undelivered copies: {depths!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
