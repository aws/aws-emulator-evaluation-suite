"""attribute-filter-policy-with-six-keys-rejected-while-five-keys-keep-filtering."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "attribute-filter-policy-with-six-keys-rejected-while-five-keys-keep-filtering"
GROUP = "filter-policy-limits"
SERVICES = ["sns"]

_KEYS = ["region", "tier", "colour", "size", "channel"]
_FIVE = {k: [f"{k}-ok"] for k in _KEYS}
_SIX = {**_FIVE, "flavour": ["flavour-ok"]}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(Code, Message) of the error ``fn`` raises; an unexpected success raises, naming it."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _attrs(values: dict) -> dict:
    return {k: {"DataType": "String", "StringValue": v} for k, v in values.items()}


def _receive(sqs, url: str) -> list[str]:
    """Raw bodies from one short receive of ``url``, each deleted once read."""
    bodies = []
    for msg in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                                   WaitTimeSeconds=1).get("Messages", []):
        bodies.append(msg["Body"])
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return bodies


def _latency(ctx, sqs, url: str, wanted: set[str], start: float,
             budget_s: float = 90.0) -> tuple[float, set[str]]:
    """Seconds from ``start`` until every ``wanted`` body reached ``url``, and the bodies read."""
    left = ctx.time_left()
    deadline = time.monotonic() + (budget_s if left is None else max(5.0, min(budget_s, left - 30.0)))
    seen: set[str] = set()
    while not wanted <= seen:
        if time.monotonic() > deadline:
            raise AssertionError(f"waited for {sorted(wanted)!r}; the queue gave {sorted(seen)!r}")
        seen.update(_receive(sqs, url))
    return time.monotonic() - start, seen


def _held_for(sqs, url: str, latency_s: float) -> list[str]:
    """Every body ``url`` receives over ``max(10 s, 3 x latency_s)``, so a late delivery is caught."""
    deadline = time.monotonic() + max(10.0, 3.0 * latency_s)
    seen: list[str] = []
    while time.monotonic() < deadline:
        seen.extend(_receive(sqs, url))
    return seen


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:eventing",
      "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """An attribute-scope filter policy holds at most five keys: five filter delivery, a sixth key
    is refused with InvalidParameter, and the stored five-key policy goes on deciding delivery.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/subscription-filter-policy-constraints.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")

    topic = sns.create_topic(Name=ctx.unique_name("sim2real-fp-keys-"),
                             Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic), "NotFound"))
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-fp-keys-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    qarn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": qarn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": topic}}}],
    })})

    sub = sns.subscribe(TopicArn=topic, Protocol="sqs", Endpoint=qarn, ReturnSubscriptionArn=True,
                        Attributes={"RawMessageDelivery": "true",
                                    "FilterPolicy": json.dumps(_FIVE)})["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=sub), "NotFound"))
    stored = json.loads(sns.get_subscription_attributes(SubscriptionArn=sub)["Attributes"]["FilterPolicy"])
    assert stored == _FIVE, f"the five-key policy read back as {stored!r}"

    code, message = _refusal(lambda: sns.set_subscription_attributes(
        SubscriptionArn=sub, AttributeName="FilterPolicy", AttributeValue=json.dumps(_SIX)))
    assert (code, message) == (
        "InvalidParameter", "Invalid parameter: FilterPolicy: Filter policy can not have more than 5 keys"
    ), f"a six-key policy was refused as {(code, message)!r}"
    kept = json.loads(sns.get_subscription_attributes(SubscriptionArn=sub)["Attributes"]["FilterPolicy"])
    assert kept == _FIVE, f"the refused six-key policy changed the stored policy to {kept!r}"

    matching = {k: v[0] for k, v in _FIVE.items()}
    start = time.monotonic()
    # Matches the five stored keys but not the refused sixth: delivered only if the refusal held.
    sns.publish(TopicArn=topic, Message="outside-the-sixth-key",
                MessageAttributes=_attrs({**matching, "flavour": "flavour-other"}))
    sns.publish(TopicArn=topic, Message="one-key-off",
                MessageAttributes=_attrs({**matching, "size": "size-other"}))
    sns.publish(TopicArn=topic, Message="all-five-match", MessageAttributes=_attrs(matching))
    latency, seen = _latency(ctx, sqs, url, {"all-five-match", "outside-the-sixth-key"}, start)
    # Standard topics do not order deliveries, so the withheld message's absence is held over a
    # window sized from this run's own measured delivery latency, not bounded by the matches.
    seen.update(_held_for(sqs, url, latency))
    assert "one-key-off" not in seen, f"a message failing one of the five keys was delivered: {sorted(seen)!r}"
    assert seen == {"all-five-match", "outside-the-sixth-key"}, (
        f"the five-key policy delivered {sorted(seen)!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
