"""ipv6-cidr-attribute-policy-at-128-bits-is-refused-and-a-48-block-delivers-its-members."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ipv6-cidr-attribute-policy-at-128-bits-is-refused-and-a-48-block-delivers-its-members"
GROUP = "filter-policy"
SERVICES = ["sns", "sqs"]

_MARK = "ipv6-cidr-attr"
_GONE_QUEUE = "AWS.SimpleQueueService.NonExistentQueue"
_HOST_ONLY = {"client": [{"cidr": "2001:db8:a:1::5/128"}]}
_BLOCK = {"client": [{"cidr": "2001:db8:a::/48"}]}
# label -> value of the String attribute `client`, and whether the /48 block admits it.
_SENDS = {
    "inside-block": ("2001:db8:a:1::5", True),
    "inside-block-expanded": ("2001:0db8:000a:ffff:0000:0000:0000:0001", True),
    "next-block": ("2001:db8:b::5", False),
    "ipv4-address": ("10.20.30.40", False),
}


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the listed not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _drain(sqs, url: str) -> list[dict]:
    """One receive of up to ten messages, each deleted once read."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2).get("Messages", [])
    for m in got:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return got


def _labels(messages: list[dict]) -> set[str]:
    return {json.loads(m["Body"])["label"] for m in messages}


_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_EMPTY = {"ApproximateNumberOfMessages": "0", "ApproximateNumberOfMessagesNotVisible": "0"}


def _shaped(value: str, pattern: str, what: str) -> str:
    """``value`` once it fully matches ``pattern``; the failure names the form, not the value."""
    assert re.fullmatch(pattern, value), f"{what} is not of the documented form"
    return value


def _depth(sqs, url: str, seen: set[str], until: float) -> dict[str, str]:
    """The queue's two depth counters, re-read until both are zero or ``until`` passes; any message
    still arriving meanwhile is drained into ``seen`` so the delivered set grades it."""
    while True:
        depth = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=list(_EMPTY))["Attributes"]
        if depth == _EMPTY or time.monotonic() >= until:
            return depth
        seen.update(_labels(_drain(sqs, url)))


def _publish(sns, topic: str, label: str, client: str) -> None:
    sns.publish(
        TopicArn=topic,
        Message=json.dumps({"label": label}),
        MessageAttributes={"client": {"DataType": "String", "StringValue": client}},
    )


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:data-plane", "concern:eventing",
      "dp:api", "plane:data", "plane:control")
def run(ctx) -> None:
    """An IPv6 `cidr` filter on a String attribute refuses a /128 host prefix at Subscribe and creates
    nothing, while its /48 neighbour delivers exactly the addresses inside the block.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/string-value-matching.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    left = ctx.time_left()
    budget = 240.0 if left is None else max(30.0, min(240.0, left - 60.0))
    deadline = time.monotonic() + budget

    topic_name = ctx.unique_name("sim2real-xsvc-v6cidr")
    topic = sns.create_topic(Name=topic_name,
                             Tags=[{"Key": "sim2real", "Value": _MARK}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda t=topic: sns.delete_topic(TopicArn=t), "NotFound"))
    _shaped(topic, rf"arn:aws:sns:{re.escape(ctx.region)}:{ctx.account}:{re.escape(topic_name)}",
            "CreateTopic TopicArn")

    queue_name = ctx.unique_name("sim2real-xsvc-v6cidr")
    url = sqs.create_queue(QueueName=queue_name,
                           tags={"sim2real": _MARK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), _GONE_QUEUE))
    _shaped(url, rf"https?://[^/?#]+/{ctx.account}/{re.escape(queue_name)}", "CreateQueue QueueUrl")
    queue_arn = _shaped(
        sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"],
        rf"arn:aws:sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(queue_name)}", "QueueArn")
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": queue_arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": topic}}}],
    })})

    refused = _refusal(lambda: sns.subscribe(
        TopicArn=topic, Protocol="sqs", Endpoint=queue_arn, ReturnSubscriptionArn=True,
        Attributes={"RawMessageDelivery": "true", "FilterPolicy": json.dumps(_HOST_ONLY)}))
    expected = ("InvalidParameter",
                "Invalid parameter: Attributes Reason: FilterPolicy: IPv6 mask bits must be < 128")
    assert refused == expected, f"a /128 IPv6 cidr policy answered {refused!r}, expected {expected!r}"

    sub = sns.subscribe(
        TopicArn=topic, Protocol="sqs", Endpoint=queue_arn, ReturnSubscriptionArn=True,
        Attributes={"RawMessageDelivery": "true", "FilterPolicy": json.dumps(_BLOCK)})["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda s=sub: sns.unsubscribe(SubscriptionArn=s), "NotFound"))
    _shaped(sub, rf"{re.escape(topic)}:{_UUID}", "Subscribe SubscriptionArn")

    subs = [s["SubscriptionArn"] for page in sns.get_paginator("list_subscriptions_by_topic").paginate(
        TopicArn=topic) for s in page["Subscriptions"]]
    assert subs == [sub], f"the topic lists subscriptions {subs!r}; only the /48 one should exist"
    stored = sns.get_subscription_attributes(SubscriptionArn=sub)["Attributes"]
    assert json.loads(stored["FilterPolicy"]) == _BLOCK, f"stored FilterPolicy {stored['FilterPolicy']!r}"

    # A new subscription can miss its first publishes: repeat a matching probe until one lands.
    live = False
    for attempt in range(10):
        _publish(sns, topic, f"probe-{attempt}", "2001:db8:a::1")
        if any(lb.startswith("probe-") for lb in _labels(_drain(sqs, url))):
            live = True
            break
    assert live, "no probe inside 2001:db8:a::/48 reached the queue after ten publishes"

    sent = time.monotonic()
    for label, (client, _) in _SENDS.items():
        _publish(sns, topic, label, client)
    admitted = {lb for lb, (_, inside) in _SENDS.items() if inside}
    seen: set[str] = set()
    while not admitted <= seen:
        assert time.monotonic() < deadline, f"after {budget}s only {sorted(seen)!r} of {sorted(admitted)!r} arrived"
        seen |= _labels(_drain(sqs, url))
    latency = time.monotonic() - sent
    hold_until = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < hold_until:
        seen |= _labels(_drain(sqs, url))
    depth = _depth(sqs, url, seen, time.monotonic() + 60.0)
    assert depth == _EMPTY, f"after the hold the queue still counts {depth!r}"
    seen = {lb for lb in seen if not lb.startswith("probe-")}
    assert seen == admitted, (
        f"the /48 subscription delivered {sorted(seen)!r}; expected exactly {sorted(admitted)!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
