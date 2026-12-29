"""filter-policy-attribute-name-is-case-sensitive-and-withholds-a-differently-cased-key."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "filter-policy-attribute-name-is-case-sensitive-and-withholds-a-differently-cased-key"
GROUP = "subscription-filtering"
SERVICES = ["sns"]

_LABEL = "sns-filter-key-case"
_KEY = "Shade"


def _gone_ok(undo, *codes: str):
    """Cleanup wrapper: ``undo()`` may answer only the given not-found codes; anything else raises."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return call


def _queue(ctx, topic_arn: str) -> tuple[str, str]:
    """A tagged queue admitting deliveries from ``topic_arn``; returns (url, arn)."""
    sqs = ctx.client("sqs")
    qname = ctx.unique_name("sim2real-behav-sns-fkq-")
    url = sqs.create_queue(QueueName=qname, tags={"sim2real": _LABEL})["QueueUrl"]
    ctx.on_cleanup(_gone_ok(lambda u=url: sqs.delete_queue(QueueUrl=u),
                            "AWS.SimpleQueueService.NonExistentQueue"))
    assert re.fullmatch(rf"https?://[^/]+/{ctx.account}/{re.escape(qname)}", url), (
        f"CreateQueue should return the URL of queue {qname!r} in this account, got {url!r}")
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    assert re.fullmatch(rf"arn:[^:]+:sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(qname)}", arn), (
        f"the queue ARN should name queue {qname!r} in this account and Region, got {arn!r}")
    doc = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "sns.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}},
        }],
    }
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(doc)})
    return url, arn


def _bodies(ctx, url: str) -> list[str]:
    """Message texts one short receive returns from ``url``; each is deleted once read."""
    sqs = ctx.client("sqs")
    out = []
    for msg in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                                   WaitTimeSeconds=1).get("Messages", []):
        out.append(json.loads(msg["Body"])["Message"])
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return out


def _attr(name: str) -> dict:
    return {name: {"DataType": "String", "StringValue": "teal"}}


@tags("axis:negative-delivery", "cap:c2", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A filter policy matches message attribute names case-sensitively: a policy on "Shade" withholds
    messages whose attribute is "shade" or "SHADE" while an unfiltered twin subscription gets them all.
    """
    sns = ctx.client("sns")
    tname = ctx.unique_name("sim2real-behav-sns-fkt-")
    topic = sns.create_topic(Name=tname, Tags=[{"Key": "sim2real", "Value": _LABEL}])["TopicArn"]
    ctx.on_cleanup(_gone_ok(lambda t=topic: sns.delete_topic(TopicArn=t), "NotFound"))
    assert re.fullmatch(rf"arn:[^:]+:sns:{re.escape(ctx.region)}:{ctx.account}:{re.escape(tname)}", topic), (
        f"CreateTopic should return the ARN of topic {tname!r} in this account and Region, got {topic!r}")

    filtered_url, filtered_arn = _queue(ctx, topic)
    twin_url, twin_arn = _queue(ctx, topic)
    policy = {_KEY: ["teal"]}
    fsub = sns.subscribe(TopicArn=topic, Protocol="sqs", Endpoint=filtered_arn,
                         Attributes={"FilterPolicy": json.dumps(policy)},
                         ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_gone_ok(lambda s=fsub: sns.unsubscribe(SubscriptionArn=s), "NotFound"))
    tsub = sns.subscribe(TopicArn=topic, Protocol="sqs", Endpoint=twin_arn,
                         ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_gone_ok(lambda s=tsub: sns.unsubscribe(SubscriptionArn=s), "NotFound"))
    for sub in (fsub, tsub):
        assert re.fullmatch(rf"{re.escape(topic)}:[^:]+", sub), (
            f"a subscription ARN should be the topic ARN followed by ':' and an id, got {sub!r}")
    assert fsub != tsub, "the two queues' subscriptions should have distinct ARNs"

    stored = sns.get_subscription_attributes(SubscriptionArn=fsub)["Attributes"].get("FilterPolicy")
    assert stored is not None and json.loads(stored) == policy, (
        f"the filter policy should read back as set, got {stored!r}")

    mark = ctx.unique_name("sim2real-behav-sns-fk-msg-")
    matching = f"{mark}-exact-case"
    lowered = f"{mark}-lower-case"
    raised = f"{mark}-upper-case"
    sns.publish(TopicArn=topic, Message=lowered, MessageAttributes=_attr(_KEY.lower()))
    sns.publish(TopicArn=topic, Message=raised, MessageAttributes=_attr(_KEY.upper()))
    sns.publish(TopicArn=topic, Message=matching, MessageAttributes=_attr(_KEY))

    every = {matching, lowered, raised}
    twin_seen: set[str] = set()
    filtered_seen: set[str] = set()
    left = ctx.time_left()
    budget = 90.0 if left is None else max(5.0, min(90.0, left - 60.0))
    start = time.monotonic()
    while not (every <= twin_seen and matching in filtered_seen):
        assert time.monotonic() - start < budget, (
            f"after {budget:.0f}s the twin had {sorted(twin_seen)!r}, the filtered queue "
            f"{sorted(filtered_seen)!r}")
        twin_seen.update(_bodies(ctx, twin_url))
        filtered_seen.update(_bodies(ctx, filtered_url))
    latency = time.monotonic() - start

    # hold the filtered queue open past the measured delivery time so a late mismatch is seen
    window_end = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < window_end:
        filtered_seen.update(_bodies(ctx, filtered_url))
    assert filtered_seen == {matching}, (
        "only the exactly-cased attribute should pass the filter; the filtered queue also got "
        f"{sorted(filtered_seen - {matching})!r}")
    assert twin_seen == every, f"the unfiltered twin got unexpected bodies {sorted(twin_seen - every)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
