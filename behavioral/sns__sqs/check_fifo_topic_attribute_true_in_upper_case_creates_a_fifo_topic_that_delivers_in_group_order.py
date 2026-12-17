"""fifo-topic-attribute-true-in-upper-case-creates-a-fifo-topic-that-delivers-in-group-order."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-topic-attribute-true-in-upper-case-creates-a-fifo-topic-that-delivers-in-group-order"
GROUP = "fifo"
SERVICES = ["sns", "sqs"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _fifo_queue(ctx, sqs, topic_arn: str) -> tuple[str, str]:
    """A FIFO queue whose policy lets only this topic send to it."""
    name = ctx.unique_name("sim2real-xsvc-upq-") + ".fifo"
    url = sqs.create_queue(QueueName=name, Attributes={"FifoQueue": "true"},
                           tags={"sim2real": name})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}}}],
    })})
    return url, arn


def _drain(sqs, url: str, want: int, budget_s: float = 90.0) -> list[dict]:
    """Receive and delete until ``want`` messages arrived, in receive order; raise past the budget."""
    got: list[dict] = []
    deadline = time.monotonic() + budget_s
    while len(got) < want:
        batch = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2,
                                    AttributeNames=["MessageGroupId"]).get("Messages", [])
        for msg in batch:
            got.append(msg)
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
        if len(got) < want and time.monotonic() > deadline:
            raise AssertionError(f"{len(got)} of {want} notifications arrived in {budget_s:.0f}s")
    return got


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:eventing",
      "concern:representation", "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """CreateTopic reads the FifoTopic value TRUE as true: the topic reads back FifoTopic "true",
    refuses an ungrouped publish, and fans a group out to a FIFO queue in publish order.

    Reference: https://docs.aws.amazon.com/sns/latest/api/API_CreateTopic.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")

    name = ctx.unique_name("sim2real-xsvc-uptopic-") + ".fifo"
    topic_arn = sns.create_topic(Name=name, Attributes={"FifoTopic": "TRUE"},
                                 Tags=[{"Key": "sim2real", "Value": name}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))

    attrs = sns.get_topic_attributes(TopicArn=topic_arn)["Attributes"]
    assert (attrs.get("FifoTopic"), attrs.get("ContentBasedDeduplication")) == ("true", "false"), (
        f"FifoTopic and ContentBasedDeduplication read back as "
        f"{(attrs.get('FifoTopic'), attrs.get('ContentBasedDeduplication'))!r}")

    url, queue_arn = _fifo_queue(ctx, sqs, topic_arn)
    sub_arn = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn,
                            ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=sub_arn), "NotFound"))

    got = _refusal(lambda: sns.publish(TopicArn=topic_arn, Message="ungrouped"))
    assert got == ("InvalidParameter",
                   "Invalid parameter: The MessageGroupId parameter is required for FIFO topics"), (
        f"an ungrouped publish to the topic was answered {got!r}")

    group = "orders-7"
    bodies = [f"step-{i}" for i in range(1, 5)]
    for i, body in enumerate(bodies, 1):
        sns.publish(TopicArn=topic_arn, Message=body, MessageGroupId=group,
                    MessageDeduplicationId=f"dedup-{i}")

    received = _drain(sqs, url, len(bodies))
    delivered = [json.loads(m["Body"])["Message"] for m in received]
    assert delivered == bodies, f"the FIFO queue received {delivered!r}, published {bodies!r}"
    groups = {m["Attributes"].get("MessageGroupId") for m in received}
    assert groups == {group}, f"delivered MessageGroupId values were {groups!r}, expected {group!r}"
    topics = {json.loads(m["Body"])["TopicArn"] for m in received}
    assert topics == {topic_arn}, f"envelopes named topics {sorted(topics)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
