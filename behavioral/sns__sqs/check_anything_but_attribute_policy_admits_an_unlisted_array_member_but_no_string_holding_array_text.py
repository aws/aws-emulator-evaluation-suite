"""anything-but-attribute-policy-admits-an-unlisted-array-member-but-no-string-holding-array-text."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "anything-but-attribute-policy-admits-an-unlisted-array-member-but-no-string-holding-array-text"
GROUP = "filter-policy"
SERVICES = ["sns", "sqs"]

_MARK = "anything-but-typed"
_GONE_QUEUE = "AWS.SimpleQueueService.NonExistentQueue"
_POLICY = {"sport": [{"anything-but": ["rugby"]}]}
# label -> (DataType, StringValue) of the `sport` attribute, and whether the policy admits it.
_SENDS = {
    "array-only-listed": ("String.Array", json.dumps(["rugby"]), False),
    "array-with-unlisted": ("String.Array", json.dumps(["rugby", "hockey"]), True),
    "string-holding-array-text": ("String", json.dumps(["rugby"]), False),
    "string-holding-unlisted-array-text": ("String", json.dumps(["hockey"]), False),
    "string-holding-mixed-array-text": ("String", json.dumps(["rugby", "hockey"]), False),
    "string-listed": ("String", "rugby", False),
    "string-unlisted": ("String", "hockey", True),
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


def _publish(sns, topic: str, label: str, data_type: str, value: str) -> None:
    sns.publish(
        TopicArn=topic,
        Message=json.dumps({"label": label}),
        MessageAttributes={"sport": {"DataType": data_type, "StringValue": value}},
    )


@tags("axis:negative-delivery", "cap:c7", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """`anything-but ["rugby"]` on attributes admits String "hockey" and a String.Array with an unlisted
    member, and withholds "rugby", a rugby-only array and every String whose text is a JSON array.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/string-value-matching.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    left = ctx.time_left()
    budget = 240.0 if left is None else max(30.0, min(240.0, left - 60.0))
    deadline = time.monotonic() + budget

    topic_name = ctx.unique_name("sim2real-xsvc-abtyped")
    topic = sns.create_topic(Name=topic_name,
                             Tags=[{"Key": "sim2real", "Value": _MARK}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda t=topic: sns.delete_topic(TopicArn=t), "NotFound"))
    _shaped(topic, rf"arn:aws:sns:{re.escape(ctx.region)}:{ctx.account}:{re.escape(topic_name)}",
            "CreateTopic TopicArn")

    queue_name = ctx.unique_name("sim2real-xsvc-abtyped")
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

    sub = sns.subscribe(
        TopicArn=topic, Protocol="sqs", Endpoint=queue_arn, ReturnSubscriptionArn=True,
        Attributes={"RawMessageDelivery": "true", "FilterPolicy": json.dumps(_POLICY)})["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda s=sub: sns.unsubscribe(SubscriptionArn=s), "NotFound"))
    _shaped(sub, rf"{re.escape(topic)}:{_UUID}", "Subscribe SubscriptionArn")
    stored = sns.get_subscription_attributes(SubscriptionArn=sub)["Attributes"]
    assert json.loads(stored["FilterPolicy"]) == _POLICY, f"stored FilterPolicy {stored['FilterPolicy']!r}"

    # A new subscription can miss its first publishes: repeat an admitted probe until one lands.
    live = False
    for attempt in range(10):
        _publish(sns, topic, f"probe-{attempt}", "String", "cricket")
        if any(lb.startswith("probe-") for lb in _labels(_drain(sqs, url))):
            live = True
            break
    assert live, "no probe with sport=cricket reached the queue after ten publishes"

    sent = time.monotonic()
    for label, (data_type, value, _) in _SENDS.items():
        _publish(sns, topic, label, data_type, value)
    admitted = {lb for lb, (_, _, ok) in _SENDS.items() if ok}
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
        f"anything-but [rugby] delivered {sorted(seen)!r}; expected exactly {sorted(admitted)!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
