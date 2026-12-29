"""repeat-create-of-a-fifo-topic-with-content-based-dedup-changed-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "repeat-create-of-a-fifo-topic-with-content-based-dedup-changed-rejected"
GROUP = "idempotency"
SERVICES = ["sns", "sqs"]

_DIFFERENT = ("InvalidParameter",
              "Invalid parameter: Attributes Reason: Topic already exists with different attributes")
_NO_DEDUP = ("InvalidParameter",
             "Invalid parameter: The topic should either have ContentBasedDeduplication enabled "
             "or MessageDeduplicationId provided explicitly")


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


def _drain(ctx, sqs, url: str, wanted: set[str]) -> set[str]:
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


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:eventing",
      "concern:negative-classes", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A repeat CreateTopic of a FIFO topic that flips ContentBasedDeduplication is refused and the
    topic keeps requiring explicit ids; once SetTopicAttributes flips it, the same repeat succeeds.

    Reference: https://docs.aws.amazon.com/sns/latest/api/API_CreateTopic.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")

    name = ctx.unique_name("sim2real-sns-fiforepeat-") + ".fifo"
    off = {"FifoTopic": "true", "ContentBasedDeduplication": "false"}
    on = {"FifoTopic": "true", "ContentBasedDeduplication": "true"}
    topic_arn = sns.create_topic(Name=name, Attributes=off,
                                 Tags=[{"Key": "sim2real", "Value": "fifo-repeat"}])["TopicArn"]
    ctx.on_cleanup(_undo(lambda a=topic_arn: sns.delete_topic(TopicArn=a), "NotFound"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:sns:{re.escape(ctx.region)}:{ctx.account}:{re.escape(name)}",
                        topic_arn), f"TopicArn {topic_arn!r} does not name the topic {name!r}"

    same = sns.create_topic(Name=name, Attributes=off)["TopicArn"]
    ctx.on_cleanup(_undo(lambda a=same: sns.delete_topic(TopicArn=a), "NotFound"))
    assert same == topic_arn, f"an identical repeat CreateTopic returned {same!r}, not the topic"

    got = _refusal(lambda: sns.create_topic(Name=name, Attributes=dict(on)))
    assert got == _DIFFERENT, f"a repeat CreateTopic flipping ContentBasedDeduplication answered {got!r}"
    kept = sns.get_topic_attributes(TopicArn=topic_arn)["Attributes"]
    assert (kept.get("FifoTopic"), kept.get("ContentBasedDeduplication")) == ("true", "false"), (
        f"after the refused repeat the topic reads FifoTopic={kept.get('FifoTopic')!r}, "
        f"ContentBasedDeduplication={kept.get('ContentBasedDeduplication')!r}")

    q_name = ctx.unique_name("sim2real-sns-fiforepeat-q-") + ".fifo"
    q_url = sqs.create_queue(QueueName=q_name, Attributes={"FifoQueue": "true"},
                             tags={"sim2real": "fifo-repeat"})["QueueUrl"]
    ctx.on_cleanup(_undo(lambda u=q_url: sqs.delete_queue(QueueUrl=u),
                         "AWS.SimpleQueueService.NonExistentQueue"))
    assert re.fullmatch(rf"https?://[^/]+/{ctx.account}/{re.escape(q_name)}", q_url), (
        f"QueueUrl {q_url!r} does not end in the account and the queue name {q_name!r}")
    q_arn = sqs.get_queue_attributes(QueueUrl=q_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    assert re.fullmatch(rf"arn:aws[a-z-]*:sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(q_name)}",
                        q_arn), f"QueueArn {q_arn!r} does not name the queue {q_name!r}"
    sqs.set_queue_attributes(QueueUrl=q_url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": q_arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}}}],
    })})
    sub_arn = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=q_arn,
                            Attributes={"RawMessageDelivery": "true"},
                            ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_undo(lambda s=sub_arn: sns.unsubscribe(SubscriptionArn=s), "NotFound"))
    assert sub_arn.startswith(topic_arn + ":"), f"subscription ARN {sub_arn!r} is not under the topic"

    unkeyed = f"unkeyed-{name}"
    got = _refusal(lambda: sns.publish(TopicArn=topic_arn, Message=unkeyed, MessageGroupId="g"))
    assert got == _NO_DEDUP, f"Publish without a deduplication id answered {got!r}"
    keyed = f"keyed-{name}"
    sns.publish(TopicArn=topic_arn, Message=keyed, MessageGroupId="g", MessageDeduplicationId="k1")

    sns.set_topic_attributes(TopicArn=topic_arn, AttributeName="ContentBasedDeduplication",
                             AttributeValue="true")
    flipped = sns.create_topic(Name=name, Attributes=dict(on))["TopicArn"]
    assert flipped == topic_arn, (
        f"the repeat CreateTopic matching the updated attributes returned {flipped!r}, not the topic")
    content = f"content-keyed-{name}"
    sns.publish(TopicArn=topic_arn, Message=content, MessageGroupId="g")

    arrived = _drain(ctx, sqs, q_url, {keyed, content})
    assert {keyed, content} <= arrived, f"missing from the FIFO queue: {sorted({keyed, content} - arrived)!r}"
    assert unkeyed not in arrived, "the refused publish without a deduplication id was delivered"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
