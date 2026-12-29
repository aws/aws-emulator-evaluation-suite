"""attribute-filter-json-literals-against-string-and-number-attributes."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "attribute-filter-json-literals-against-string-and-number-attributes"
GROUP = "filter-policy"
SERVICES = ["sns"]

# Each filter lists one bare JSON literal beside a plain string used to prove it live.
_LITERALS = {"flag": True, "count": 42, "nothing": None}
_LIVE_VALUE = "live"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _queue(ctx, sqs, topic_arn: str, label: str) -> tuple[str, str]:
    """A queue of this check that only ``topic_arn`` may send to; returns (url, arn)."""
    url = sqs.create_queue(QueueName=ctx.unique_name(f"sim2real-alit-{label}-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue"))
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


def _subscribe(ctx, sns, topic_arn: str, queue_arn: str, policy: dict | None) -> str:
    attrs = {"RawMessageDelivery": "true"}
    if policy is not None:
        attrs["FilterPolicy"] = json.dumps(policy)
    sub = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn,
                        Attributes=attrs, ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda s=sub: sns.unsubscribe(SubscriptionArn=s), "NotFound"))
    assert re.fullmatch(rf"{re.escape(topic_arn)}:[0-9a-f-]{{36}}", sub), (
        f"an SQS subscription ARN must be the topic ARN plus a UUID, got shape {sub.split(':')[:5]!r}"
    )
    return sub


def _drain(sqs, url: str) -> set[str]:
    """Bodies received in one short long-poll, each deleted once read."""
    got = set()
    for m in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1).get("Messages", []):
        got.add(m["Body"])
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return got


def _budget(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(10.0, min(cap, left - 60.0))


def _publish(sns, topic_arn: str, body: str, key: str, data_type: str, value: str) -> None:
    sns.publish(TopicArn=topic_arn, Message=body,
                MessageAttributes={key: {"DataType": data_type, "StringValue": value}})


@tags("axis:negative-delivery", "cap:c7", "concern:data-plane", "concern:eventing",
      "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """In an attribute filter the bare literal 42 matches a Number attribute 42 but not the String
    "42", and true and null never match the String attributes "true" and "null".

    Reference: https://docs.aws.amazon.com/sns/latest/dg/subscription-filter-policy-constraints.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    topic_arn = sns.create_topic(Name=ctx.unique_name("sim2real-alit-topic-"),
                                 Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))
    assert re.fullmatch(rf"arn:[^:]+:sns:{re.escape(ctx.region)}:{ctx.account}:sim2real-alit-topic-.+",
                        topic_arn), f"CreateTopic returned an ARN of an unexpected shape: {topic_arn.split(':')[:5]!r}"

    control_url, control_arn = _queue(ctx, sqs, topic_arn, "all")
    _subscribe(ctx, sns, topic_arn, control_arn, None)
    filtered: dict[str, str] = {}
    for key, literal in _LITERALS.items():
        url, arn = _queue(ctx, sqs, topic_arn, key)
        sub = _subscribe(ctx, sns, topic_arn, arn, {key: [literal, _LIVE_VALUE]})
        stored = sns.get_subscription_attributes(SubscriptionArn=sub)["Attributes"].get("FilterPolicy")
        assert stored is not None and json.loads(stored) == {key: [literal, _LIVE_VALUE]}, (
            f"the {key!r} filter was stored as {stored!r}"
        )
        filtered[key] = url

    # A String "live" attribute matches each filter; publish it until every filter has delivered one.
    pending = set(filtered)
    for _ in range(8):
        for key in sorted(pending):
            _publish(sns, topic_arn, ctx.unique_name(f"live-{key}-"), key, "String", _LIVE_VALUE)
        deadline = time.monotonic() + 20
        while pending and time.monotonic() < deadline:
            for key in sorted(pending):
                if any(b.startswith(f"live-{key}-") for b in _drain(sqs, filtered[key])):
                    pending.discard(key)
        if not pending:
            break
    assert not pending, f"filters {sorted(pending)!r} never delivered a matching String attribute"

    number_body = ctx.unique_name("number-count-")
    spelled = {
        "flag": ctx.unique_name("string-flag-"),
        "count": ctx.unique_name("string-count-"),
        "nothing": ctx.unique_name("string-nothing-"),
    }
    _publish(sns, topic_arn, number_body, "count", "Number", "42")
    _publish(sns, topic_arn, spelled["flag"], "flag", "String", "true")
    _publish(sns, topic_arn, spelled["count"], "count", "String", "42")
    _publish(sns, topic_arn, spelled["nothing"], "nothing", "String", "null")

    budget = _budget(ctx, 120.0)
    start = time.monotonic()
    control_seen: set[str] = set()
    seen: dict[str, set[str]] = {key: set() for key in filtered}
    every = {number_body, *spelled.values()}
    while not (every <= control_seen and number_body in seen["count"]):
        if time.monotonic() - start > budget:
            raise AssertionError(
                f"after {budget:.0f}s the unfiltered queue lacked {sorted(every - control_seen)!r}; the "
                f"count filter had {sorted(seen['count'])!r} and expected the Number 42 publish"
            )
        control_seen |= _drain(sqs, control_url)
        for key, url in filtered.items():
            seen[key] |= _drain(sqs, url)
    latency = time.monotonic() - start

    window = max(10.0, 3.0 * latency)
    deadline = time.monotonic() + window
    while time.monotonic() < deadline:
        for key, url in filtered.items():
            seen[key] |= _drain(sqs, url)

    for key, body in spelled.items():
        assert body not in seen[key], (
            f"the filter listing the bare literal {json.dumps(_LITERALS[key])} delivered a String "
            f"attribute spelled the same; it received {sorted(seen[key])!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
