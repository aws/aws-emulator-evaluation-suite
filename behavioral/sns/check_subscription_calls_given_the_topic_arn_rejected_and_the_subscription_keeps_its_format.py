"""subscription-calls-given-the-topic-arn-rejected-and-the-subscription-keeps-its-format."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "subscription-calls-given-the-topic-arn-rejected-and-the-subscription-keeps-its-format"
GROUP = "subscription-identity"
SERVICES = ["sns"]

_LABEL = "sns-subscription-call-topic-arn"


def _gone_ok(undo, *codes: str):
    """Cleanup wrapper: ``undo()`` may answer only the given not-found codes; anything else raises."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return call


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` meets; a call that succeeds raises instead."""
    try:
        out = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _queue_for(ctx, topic_arn: str) -> tuple[str, str]:
    """A tagged queue that admits deliveries from ``topic_arn``; returns (url, arn)."""
    sqs = ctx.client("sqs")
    qname = ctx.unique_name("sim2real-behav-sns-scq-")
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


def _subscribe(ctx, topic_arn: str, queue_arn: str) -> str:
    """Subscribes ``queue_arn`` to ``topic_arn`` and returns the shape-checked subscription ARN."""
    sns = ctx.client("sns")
    sub = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn,
                        ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_gone_ok(lambda s=sub: sns.unsubscribe(SubscriptionArn=s), "NotFound"))
    assert re.fullmatch(rf"{re.escape(topic_arn)}:[^:]+", sub), (
        f"the subscription ARN should be the topic ARN followed by ':' and an id, got {sub!r}")
    return sub


def _listed(ctx, topic_arn: str) -> set[str]:
    """Every subscription ARN ListSubscriptionsByTopic returns for ``topic_arn``, all pages."""
    out: set[str] = set()
    for page in ctx.client("sns").get_paginator("list_subscriptions_by_topic").paginate(TopicArn=topic_arn):
        out.update(s["SubscriptionArn"] for s in page["Subscriptions"])
    return out


def _await_body(ctx, url: str, needle: str, budget_s: float = 90.0) -> str:
    """The raw SQS body of the first message containing ``needle``; raises when none arrives."""
    sqs = ctx.client("sqs")
    left = ctx.time_left()
    budget = budget_s if left is None else max(5.0, min(budget_s, left - 60.0))
    deadline = time.monotonic() + budget
    while time.monotonic() < deadline:
        resp = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
        for msg in resp.get("Messages", []):
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
            if needle in msg["Body"]:
                return msg["Body"]
    raise AssertionError(f"no message carrying {needle!r} reached the queue in {budget:.0f}s")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Unsubscribe, GetSubscriptionAttributes and SetSubscriptionAttributes refuse a topic ARN in
    SubscriptionArn with InvalidParameter, while Unsubscribe given a subscription ARN removes it; the
    subscription survives, still gets enveloped notifications, and a real update switches it to raw.
    """
    sns = ctx.client("sns")
    tname = ctx.unique_name("sim2real-behav-sns-sct-")
    topic = sns.create_topic(Name=tname, Tags=[{"Key": "sim2real", "Value": _LABEL}])["TopicArn"]
    ctx.on_cleanup(_gone_ok(lambda t=topic: sns.delete_topic(TopicArn=t), "NotFound"))
    assert re.fullmatch(rf"arn:[^:]+:sns:{re.escape(ctx.region)}:{ctx.account}:{re.escape(tname)}", topic), (
        f"CreateTopic should return the ARN of topic {tname!r} in this account and Region, got {topic!r}")
    url, queue_arn = _queue_for(ctx, topic)
    sub = _subscribe(ctx, topic, queue_arn)
    _, spare_queue_arn = _queue_for(ctx, topic)
    spare = _subscribe(ctx, topic, spare_queue_arn)
    assert spare != sub, "subscriptions of two different queues should have distinct ARNs"

    refused = {
        "Unsubscribe": _refusal(lambda: sns.unsubscribe(SubscriptionArn=topic)),
        "GetSubscriptionAttributes": _refusal(
            lambda: sns.get_subscription_attributes(SubscriptionArn=topic)),
        "SetSubscriptionAttributes": _refusal(lambda: sns.set_subscription_attributes(
            SubscriptionArn=topic, AttributeName="RawMessageDelivery", AttributeValue="true")),
    }
    want = {
        "Unsubscribe": ("InvalidParameter", "Invalid parameter: SubscriptionId"),
        "GetSubscriptionAttributes": ("InvalidParameter", "Invalid parameter: SubscriptionId"),
        "SetSubscriptionAttributes": ("InvalidParameter", "Invalid parameter: SubscriptionId"),
    }
    assert refused == want, f"a topic ARN given as SubscriptionArn was answered {refused!r}"

    attrs = sns.get_subscription_attributes(SubscriptionArn=sub)["Attributes"]
    assert attrs.get("RawMessageDelivery") == "false", (
        f"the refused update must leave RawMessageDelivery false, read {attrs.get('RawMessageDelivery')!r}")

    # the legal neighbour of the refused Unsubscribe: the spare subscription's own ARN removes it
    sns.unsubscribe(SubscriptionArn=spare)
    left = ctx.time_left()
    budget = 60.0 if left is None else max(5.0, min(60.0, left - 120.0))
    deadline = time.monotonic() + budget
    listed = _listed(ctx, topic)
    while spare in listed:
        # a removal reaches the listing after a short propagation; poll to a deadline
        assert time.monotonic() < deadline, f"the unsubscribed spare was still listed after {budget:.0f}s"
        time.sleep(2)  # fixed-wait: spacing between listing reads while the removal propagates
        listed = _listed(ctx, topic)
    assert sub in listed, f"the refused Unsubscribe must leave the subscription listed: {len(listed)} listed"

    mark = ctx.unique_name("sim2real-behav-sns-sc-msg-")
    sns.publish(TopicArn=topic, Message=f"{mark}-enveloped")
    body = _await_body(ctx, url, f"{mark}-enveloped")
    envelope = json.loads(body)
    assert (envelope.get("Type"), envelope.get("Message")) == ("Notification", f"{mark}-enveloped"), (
        f"after the refusals delivery should stay enveloped, got Type={envelope.get('Type')!r}")

    sns.set_subscription_attributes(SubscriptionArn=sub, AttributeName="RawMessageDelivery",
                                    AttributeValue="true")
    raw = f"{mark}-raw"
    left = ctx.time_left()
    budget = 120.0 if left is None else max(10.0, min(120.0, left - 60.0))
    deadline = time.monotonic() + budget
    last = None
    while last != raw:
        # the attribute change reaches delivery after a short propagation; republish until it has
        assert time.monotonic() < deadline, (
            f"no raw delivery within {budget:.0f}s of the real update; last body {last!r}")
        sns.publish(TopicArn=topic, Message=raw)
        last = _await_body(ctx, url, raw, budget_s=min(15.0, max(5.0, deadline - time.monotonic())))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
