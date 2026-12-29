"""content-based-deduplication-on-a-standard-topic-rejected-and-its-identical-bodies-both-delivered."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "content-based-deduplication-on-a-standard-topic-rejected-and-its-identical-bodies-both-delivered"
GROUP = "fifo"
SERVICES = ["sns", "sqs"]


def _remove(fn, *missing: str):
    """Cleanup that accepts only the ``missing`` codes as already gone."""

    def go() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return go


def _refused(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; a success raises naming its result."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code", ""), exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """ContentBasedDeduplication applies only to FIFO topics: a FIFO topic takes it at create and at
    set, a standard topic refuses it at both, and delivers two identical bodies as two messages.

    Reference: https://docs.aws.amazon.com/sns/latest/api/API_CreateTopic.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    labels = [{"Key": "sim2real", "Value": CHECK}]

    fifo_name = ctx.unique_name("sim2real-xsvc-fifocbd-") + ".fifo"
    fifo_arn = sns.create_topic(
        Name=fifo_name, Attributes={"FifoTopic": "true", "ContentBasedDeduplication": "true"},
        Tags=labels,
    )["TopicArn"]
    ctx.on_cleanup(_remove(lambda a=fifo_arn: sns.delete_topic(TopicArn=a), "NotFound"))
    assert re.fullmatch(
        rf"arn:aws:sns:{re.escape(ctx.region)}:{ctx.account}:{re.escape(fifo_name)}", fifo_arn
    ), f"CreateTopic of the FIFO topic returned a TopicArn of an unexpected shape: {fifo_arn!r}"
    fifo_cbd = sns.get_topic_attributes(TopicArn=fifo_arn)["Attributes"].get(
        "ContentBasedDeduplication")
    assert fifo_cbd == "true", (
        f"a FIFO topic created with ContentBasedDeduplication=true must read it back as 'true', "
        f"got {fifo_cbd!r}"
    )
    sns.set_topic_attributes(
        TopicArn=fifo_arn, AttributeName="ContentBasedDeduplication", AttributeValue="false")
    fifo_cbd = sns.get_topic_attributes(TopicArn=fifo_arn)["Attributes"].get(
        "ContentBasedDeduplication")
    assert fifo_cbd == "false", (
        f"SetTopicAttributes ContentBasedDeduplication=false on the FIFO topic must read back "
        f"as 'false', got {fifo_cbd!r}"
    )

    refused_name = ctx.unique_name("sim2real-xsvc-stdcbd-x-")
    refused_arn = f"arn:aws:sns:{ctx.region}:{ctx.account}:{refused_name}"
    # Registered first so an unexpected acceptance is still deleted.
    ctx.on_cleanup(_remove(lambda: sns.delete_topic(TopicArn=refused_arn), "NotFound"))
    at_create = _refused(lambda: sns.create_topic(
        Name=refused_name, Attributes={"ContentBasedDeduplication": "true"}, Tags=labels))
    want_create = ("InvalidParameter", "Invalid parameter: Attributes Reason: Unknown attribute ContentBasedDeduplication")
    assert at_create == want_create, (
        f"CreateTopic of a standard topic with ContentBasedDeduplication=true: expected "
        f"{want_create!r}, got {at_create!r}"
    )
    absent = _refused(lambda: sns.get_topic_attributes(TopicArn=refused_arn))
    want_absent = ("NotFound", "Topic does not exist")
    assert absent == want_absent, (
        f"the refused CreateTopic must create nothing: expected {want_absent!r}, got {absent!r}"
    )

    topic_name = ctx.unique_name("sim2real-xsvc-stdcbd-")
    topic_arn = sns.create_topic(Name=topic_name, Tags=labels)["TopicArn"]
    ctx.on_cleanup(_remove(lambda a=topic_arn: sns.delete_topic(TopicArn=a), "NotFound"))
    assert re.fullmatch(
        rf"arn:aws:sns:{re.escape(ctx.region)}:{ctx.account}:{re.escape(topic_name)}", topic_arn
    ), f"CreateTopic of the standard topic returned a TopicArn of an unexpected shape: {topic_arn!r}"
    at_set = _refused(lambda: sns.set_topic_attributes(
        TopicArn=topic_arn, AttributeName="ContentBasedDeduplication", AttributeValue="true"))
    want_set = ("InvalidParameter", "Invalid parameter: AttributeName")
    assert at_set == want_set, (
        f"SetTopicAttributes ContentBasedDeduplication=true on a standard topic: expected "
        f"{want_set!r}, got {at_set!r}"
    )
    attrs = sns.get_topic_attributes(TopicArn=topic_arn)["Attributes"]
    assert "ContentBasedDeduplication" not in attrs, (
        f"the standard topic must stay without content-based deduplication, got {attrs!r}"
    )

    queue_name = ctx.unique_name("sim2real-xsvc-stdcbd-q-")
    url = sqs.create_queue(
        QueueName=queue_name,
        Attributes={"VisibilityTimeout": "120"}, tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_remove(lambda u=url: sqs.delete_queue(QueueUrl=u),
                           "AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist"))
    assert re.fullmatch(
        rf"https?://[^/]+/{re.escape(ctx.account)}/{re.escape(queue_name)}", url
    ), f"CreateQueue returned a QueueUrl not ending /<account>/{queue_name}: {url!r}"
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]
    assert re.fullmatch(
        rf"arn:aws:sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(queue_name)}", queue_arn
    ), f"GetQueueAttributes returned a QueueArn of an unexpected shape: {queue_arn!r}"
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
            "Action": "sqs:SendMessage", "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}},
        }],
    })})
    sub = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn,
                        ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_remove(lambda s=sub: sns.unsubscribe(SubscriptionArn=s), "NotFound"))

    body = ctx.unique_name("same-body-")
    sent = {sns.publish(TopicArn=topic_arn, Message=body)["MessageId"] for _ in range(2)}
    assert len(sent) == 2, f"two publishes must return two distinct MessageIds, got {sent!r}"
    uuid_shape = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
    assert all(re.fullmatch(uuid_shape, m or "") for m in sent), (
        f"each Publish must return a UUID MessageId, got {sorted(sent)!r}"
    )

    delivered: dict[str, str] = {}
    deadline = time.monotonic() + min(120.0, (ctx.time_left() or 900.0) - 60.0)
    while not sent <= set(delivered) and time.monotonic() < deadline:
        for msg in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                                       WaitTimeSeconds=2).get("Messages", []):
            envelope = json.loads(msg["Body"])
            delivered[envelope["MessageId"]] = envelope["Message"]
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    assert sent <= set(delivered), (
        f"a standard topic does not deduplicate: both identical publishes must reach the queue; "
        f"{len(sent - set(delivered))} of 2 never arrived"
    )
    assert {delivered[m] for m in sent} == {body}, (
        f"each delivered envelope must carry the published body {body!r}, got "
        f"{sorted({delivered[m] for m in sent})!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
