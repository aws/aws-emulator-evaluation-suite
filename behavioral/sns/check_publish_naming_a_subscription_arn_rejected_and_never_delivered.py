"""publish-naming-a-subscription-arn-rejected-and-never-delivered."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "publish-naming-a-subscription-arn-rejected-and-never-delivered"
GROUP = "publish-targets"
SERVICES = ["sns"]

_LABEL = "sns-publish-to-subscription-arn"
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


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


def _wired_queue(ctx, topic_arn: str) -> tuple[str, str]:
    """A tagged queue whose policy admits deliveries from ``topic_arn``; returns (url, arn)."""
    sqs = ctx.client("sqs")
    qname = ctx.unique_name("sim2real-behav-sns-psq-")
    url = sqs.create_queue(QueueName=qname, tags={"sim2real": _LABEL})["QueueUrl"]
    ctx.on_cleanup(_gone_ok(lambda u=url: sqs.delete_queue(QueueUrl=u),
                            "AWS.SimpleQueueService.NonExistentQueue"))
    assert re.fullmatch(rf"https?://[^/]+/{ctx.account}/{re.escape(qname)}", url), (
        f"CreateQueue should return the URL of queue {qname!r} in this account, got {url!r}")
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    assert re.fullmatch(rf"arn:[^:]+:sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(qname)}", arn), (
        f"the queue ARN should name queue {qname!r} in this account and Region, got {arn!r}")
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


def _drain(ctx, url: str) -> set[str]:
    """Notification texts one short receive returns from ``url``; each is deleted once read."""
    sqs = ctx.client("sqs")
    got: set[str] = set()
    resp = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
    for msg in resp.get("Messages", []):
        got.add(json.loads(msg["Body"])["Message"])
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return got


def _collect(ctx, url: str, want: set[str], budget_s: float = 90.0) -> set[str]:
    """Notification texts read from ``url`` until every text in ``want`` has arrived."""
    left = ctx.time_left()
    budget = budget_s if left is None else max(5.0, min(budget_s, left - 60.0))
    deadline = time.monotonic() + budget
    got: set[str] = set()
    while not want <= got:
        if time.monotonic() > deadline:
            raise AssertionError(f"after {budget:.0f}s the queue still lacks {sorted(want - got)!r}")
        got |= _drain(ctx, url)
    return got


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Publish takes a topic or endpoint ARN, never a subscription ARN: naming one as TargetArn or
    TopicArn is refused InvalidParameter and nothing reaches the subscriber, which the topic serves.
    """
    sns = ctx.client("sns")
    tname = ctx.unique_name("sim2real-behav-sns-pst-")
    topic = sns.create_topic(Name=tname, Tags=[{"Key": "sim2real", "Value": _LABEL}])["TopicArn"]
    ctx.on_cleanup(_gone_ok(lambda t=topic: sns.delete_topic(TopicArn=t), "NotFound"))
    assert re.fullmatch(rf"arn:[^:]+:sns:{re.escape(ctx.region)}:{ctx.account}:{re.escape(tname)}", topic), (
        f"CreateTopic should return the ARN of topic {tname!r} in this account and Region, got {topic!r}")
    url, queue_arn = _wired_queue(ctx, topic)
    sub = sns.subscribe(TopicArn=topic, Protocol="sqs", Endpoint=queue_arn,
                        ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_gone_ok(lambda s=sub: sns.unsubscribe(SubscriptionArn=s), "NotFound"))
    assert re.fullmatch(rf"{re.escape(topic)}:[^:]+", sub), (
        f"the subscription ARN should be the topic ARN followed by ':' and an id, got {sub!r}")

    mark = ctx.unique_name("sim2real-behav-sns-pst-msg-")
    as_target = f"{mark}-target"
    as_topic = f"{mark}-topic"
    control = f"{mark}-control"

    got = _refusal(lambda: sns.publish(TargetArn=sub, Message=as_target))
    assert got == ("InvalidParameter",
                   f"Invalid parameter: TargetArn Reason: {sub} is not valid to publish to"), (
        f"Publish with a subscription ARN as TargetArn answered {got!r}")
    got = _refusal(lambda: sns.publish(TopicArn=sub, Message=as_topic))
    assert got == ("InvalidParameter", "Invalid parameter: Topic Name"), (
        f"Publish with a subscription ARN as TopicArn answered {got!r}")

    resp = sns.publish(TopicArn=topic, Message=control)
    assert re.fullmatch(_UUID, resp.get("MessageId") or ""), (
        f"the control publish should return a UUID MessageId, got {resp.get('MessageId')!r}")
    start = time.monotonic()
    seen = _collect(ctx, url, {control})
    latency = time.monotonic() - start
    # keep reading past the control's measured delivery time so a refused publish arriving late is seen
    hold_end = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < hold_end:
        seen |= _drain(ctx, url)
    assert seen == {control}, (
        f"only the control should reach the subscriber; it also got {sorted(seen - {control})!r}")

    attrs = sns.get_subscription_attributes(SubscriptionArn=sub)["Attributes"]
    assert (attrs.get("TopicArn"), attrs.get("Endpoint")) == (topic, queue_arn), (
        "the subscription should still join this topic to this queue, got "
        f"TopicArn match={attrs.get('TopicArn') == topic}, Endpoint match={attrs.get('Endpoint') == queue_arn}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
