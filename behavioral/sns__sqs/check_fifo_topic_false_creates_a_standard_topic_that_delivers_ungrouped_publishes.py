"""fifo-topic-false-creates-a-standard-topic-that-delivers-ungrouped-publishes."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-topic-false-creates-a-standard-topic-that-delivers-ungrouped-publishes"
GROUP = "topic-type"
SERVICES = ["sns", "sqs"]

_LABEL = "sns-fifotopic-false"


def _label_tags() -> list[dict[str, str]]:
    return [{"Key": "sim2real", "Value": _LABEL}]


def _undo(fn, *gone_codes: str):
    """Cleanup that runs ``fn``; only the resource's own not-found codes count as already gone."""

    def _go() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone_codes:
                return
            raise

    return _go


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a call that succeeds fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _queue(ctx, sqs, name: str, attributes: dict) -> tuple[str, str]:
    """A queue of the check's own; returns (url, arn)."""
    url = sqs.create_queue(QueueName=name, Attributes=attributes, tags={"sim2real": _LABEL})["QueueUrl"]
    ctx.on_cleanup(_undo(lambda u=url: sqs.delete_queue(QueueUrl=u),
                         "AWS.SimpleQueueService.NonExistentQueue"))
    assert re.fullmatch(rf"https?://[^/]+/{ctx.account}/{re.escape(name)}", url), (
        f"QueueUrl {url!r} does not end in the account and the queue name {name!r}")
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    assert re.fullmatch(rf"arn:aws[a-z-]*:sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(name)}",
                        arn), f"QueueArn {arn!r} does not name the queue {name!r}"
    return url, arn


def _allow_topic(sqs, url: str, queue_arn: str, topic_arn: str) -> None:
    """Queue policy letting only this topic send to the queue."""
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "sns.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}},
        }],
    }
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})


def _collect(ctx, sqs, url: str, wanted: set[str]) -> set[str]:
    """Receive and delete until every wanted body has arrived, or the bounded wait ends."""
    left = ctx.time_left()
    budget = 90.0 if left is None else max(5.0, min(90.0, left - 30.0))
    deadline = time.monotonic() + budget
    seen: set[str] = set()
    while not wanted <= seen and time.monotonic() < deadline:
        resp = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2,
                                   VisibilityTimeout=60)
        for m in resp.get("Messages", []):
            seen.add(m["Body"])
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return seen


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:eventing",
      "concern:negative-classes", "concern:representation", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """CreateTopic with FifoTopic set to "false" makes a standard topic: publishes without a group
    reach its queue, while a deduplication id and a FIFO queue subscriber are both refused.

    Reference: https://docs.aws.amazon.com/sns/latest/api/API_CreateTopic.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")

    name = ctx.unique_name("sim2real-sns-fifofalse-")
    topic_arn = sns.create_topic(Name=name, Attributes={"FifoTopic": "false"},
                                 Tags=_label_tags())["TopicArn"]
    ctx.on_cleanup(_undo(lambda a=topic_arn: sns.delete_topic(TopicArn=a), "NotFound"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:sns:{re.escape(ctx.region)}:{ctx.account}:{re.escape(name)}",
                        topic_arn), f"TopicArn {topic_arn!r} does not name the topic {name!r}"

    attrs = sns.get_topic_attributes(TopicArn=topic_arn)["Attributes"]
    assert attrs.get("FifoTopic") is None, (
        f"a standard topic reported FifoTopic={attrs.get('FifoTopic')!r}; expected the attribute absent")
    assert "ContentBasedDeduplication" not in attrs, (
        f"a standard topic reported ContentBasedDeduplication={attrs.get('ContentBasedDeduplication')!r}")

    q_url, q_arn = _queue(ctx, sqs, ctx.unique_name("sim2real-sns-fifofalse-q-"), {})
    _allow_topic(sqs, q_url, q_arn, topic_arn)
    sub_arn = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=q_arn,
                            Attributes={"RawMessageDelivery": "true"},
                            ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_undo(lambda s=sub_arn: sns.unsubscribe(SubscriptionArn=s), "NotFound"))
    assert sub_arn.startswith(topic_arn + ":"), f"subscription ARN {sub_arn!r} is not under the topic"

    bodies = {f"ungrouped-{i}-{name}" for i in range(3)}
    for body in sorted(bodies):
        resp = sns.publish(TopicArn=topic_arn, Message=body)
        assert "SequenceNumber" not in resp, (
            f"a standard topic's Publish returned a SequenceNumber: {resp.get('SequenceNumber')!r}")

    refused_body = f"with-dedup-id-{name}"
    got = _refusal(lambda: sns.publish(TopicArn=topic_arn, Message=refused_body,
                                       MessageDeduplicationId="dedup-one"))
    assert got == ("InvalidParameter",
                   "Invalid parameter: MessageDeduplicationId Reason: The request includes "
                   "MessageDeduplicationId parameter that is not valid for this topic type"), (
        f"Publish with a deduplication id to a standard topic answered {got!r}")

    arrived = _collect(ctx, sqs, q_url, bodies)
    assert bodies <= arrived, f"missing from the queue: {sorted(bodies - arrived)!r}"
    assert refused_body not in arrived, "the refused publish was delivered to the queue"

    fq_url, fq_arn = _queue(ctx, sqs, ctx.unique_name("sim2real-sns-fifofalse-fq-") + ".fifo",
                            {"FifoQueue": "true"})
    _allow_topic(sqs, fq_url, fq_arn, topic_arn)
    got = _refusal(lambda: sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=fq_arn))
    assert got == ("InvalidParameter",
                   "Invalid parameter: Invalid parameter: Endpoint Reason: FIFO SQS Queues can not "
                   "be subscribed to standard SNS topics"), (
        f"subscribing a FIFO queue to the standard topic answered {got!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
