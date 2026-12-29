"""string-array-attribute-that-is-not-a-json-array-matches-no-filter-policy."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "string-array-attribute-that-is-not-a-json-array-matches-no-filter-policy"
GROUP = "filter-policy"
SERVICES = ["sns"]

_BROKEN = '["red", "blue"'
_INTACT = '["red", "blue"]'
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _queue(ctx, sns, sqs, topic_arn: str, filter_policy):
    """URL of a new queue subscribed to the topic, under ``filter_policy`` when one is given."""
    name = ctx.unique_name("sim2real-strarr-q-")
    url = sqs.create_queue(QueueName=name)["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    assert re.fullmatch(rf"https?://[^/]+/{ctx.account}/{re.escape(name)}", url), (
        f"CreateQueue must return the queue URL ending in /{ctx.account}/{name}, got {url!r}")
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    assert re.fullmatch(
        rf"arn:[^:]+:sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(name)}", queue_arn), (
        f"QueueArn must name the queue {name!r} in this region and account, got {queue_arn!r}")
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
        "Action": "sqs:SendMessage", "Resource": queue_arn,
        "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}}}]}
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})
    attrs = {"FilterPolicy": json.dumps(filter_policy)} if filter_policy else {}
    sub_arn = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn,
                            Attributes=attrs, ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=sub_arn), "NotFound"))
    assert re.fullmatch(rf"{re.escape(topic_arn)}:{_UUID.pattern}", sub_arn), (
        f"Subscribe must return the topic ARN followed by a subscription UUID, got {sub_arn!r}")
    return url


def _receive(sqs, url: str) -> dict:
    """MessageId -> envelope for one receive, deleting what it read."""
    out = {}
    for msg in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                                   WaitTimeSeconds=2).get("Messages", []):
        envelope = json.loads(msg["Body"])
        out[envelope["MessageId"]] = envelope
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return out


def _until(sqs, url: str, wanted: set, budget_s: float, what: str) -> dict:
    """Envelopes read from ``url`` until every wanted MessageId arrived; raises at the budget."""
    seen: dict = {}
    deadline = time.monotonic() + budget_s
    while not wanted <= set(seen):
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: {len(wanted - set(seen))} of {len(wanted)} "
                                 f"notifications missing after {budget_s:.0f}s")
        seen.update(_receive(sqs, url))
    return seen


@tags("axis:negative-delivery", "cap:c7", "concern:data-plane", "concern:eventing",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A String.Array attribute whose value is not a JSON array is published and delivered as
    sent, yet neither a member nor an exists filter policy matches it; the intact array matches.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/sns-message-attributes.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    topic = ctx.unique_name("sim2real-strarr-")
    topic_arn = sns.create_topic(Name=topic)["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))
    assert re.fullmatch(
        rf"arn:[^:]+:sns:{re.escape(ctx.region)}:{ctx.account}:{re.escape(topic)}", topic_arn), (
        f"CreateTopic must return the ARN of topic {topic!r} in this region and account, "
        f"got {topic_arn!r}")

    open_url = _queue(ctx, sns, sqs, topic_arn, None)
    member_url = _queue(ctx, sns, sqs, topic_arn, {"colour": ["red"]})
    exists_url = _queue(ctx, sns, sqs, topic_arn, {"colour": [{"exists": True}]})

    started = time.monotonic()
    broken_id = sns.publish(TopicArn=topic_arn, Message="broken", MessageAttributes={
        "colour": {"DataType": "String.Array", "StringValue": _BROKEN}})["MessageId"]
    intact_id = sns.publish(TopicArn=topic_arn, Message="intact", MessageAttributes={
        "colour": {"DataType": "String.Array", "StringValue": _INTACT}})["MessageId"]
    assert _UUID.fullmatch(broken_id) and _UUID.fullmatch(intact_id), (
        f"each Publish must return a UUID MessageId, got {(broken_id, intact_id)!r}")
    assert broken_id != intact_id, (
        f"the two publishes must return distinct MessageIds, both were {broken_id!r}")

    left = ctx.time_left()
    left = 300.0 if left is None else left
    budget = min(120.0, left / 4)
    delivered = _until(sqs, open_url, {broken_id, intact_id}, budget,
                       "the unfiltered subscription must receive both messages")
    latency = max(time.monotonic() - started, 1.0)
    attr = delivered[broken_id]["MessageAttributes"]["colour"]
    assert (attr["Type"], attr["Value"]) == ("String.Array", _BROKEN), (
        f"the unparsable array must be delivered with its declared type and text "
        f"{('String.Array', _BROKEN)!r}, got {(attr['Type'], attr['Value'])!r}")

    for url, policy in ((member_url, "colour: [red]"), (exists_url, "colour: exists")):
        got = _until(sqs, url, {intact_id}, budget,
                     f"the intact array must satisfy the {policy} policy")
        assert broken_id not in got, (
            f"the unparsable array must not satisfy the {policy} policy, but it was delivered")

    # Both filtered arms already delivered the intact twin; hold for 3x that latency more.
    window = max(3.0 * latency, 15.0)
    deadline = time.monotonic() + window
    leaked = []
    while time.monotonic() < deadline:
        for url in (member_url, exists_url):
            leaked.extend(mid for mid in _receive(sqs, url) if mid == broken_id)
    assert leaked == [], (
        f"no filtered subscription may receive the unparsable array within {window:.0f}s, "
        f"received {len(leaked)} notification(s)")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
