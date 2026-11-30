"""queue-named-fifo-without-the-fifo-queue-attribute-rejected-and-the-attributed-queue-joins-a-fifo-topic."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = (
    "queue-named-fifo-without-the-fifo-queue-attribute-rejected-and-the-attributed-queue-"
    "joins-a-fifo-topic"
)
GROUP = "fifo-naming"
SERVICES = ["sns", "sqs"]


def _refused(call):
    """Return the (code, message) pair of the refusal; a call that succeeds raises instead."""
    try:
        result = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded with {result!r}")


def _cleanup(undo, *absent_codes):
    """Run ``undo`` at teardown, tolerating only codes meaning the resource is already gone."""

    def go():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return go


def _collect(sqs, url, want, deadline_s=90.0):
    """Receive from ``url`` until ``want`` messages arrived, in receive order."""
    seen = []
    end = time.monotonic() + deadline_s
    while len(seen) < want:
        if time.monotonic() > end:
            raise AssertionError(f"only {len(seen)} of {want} notifications arrived in {deadline_s}s")
        for m in sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=10,
        ).get("Messages", []):
            seen.append(json.loads(m["Body"])["Message"])
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return seen


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:eventing",
      "concern:data-plane", "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """A queue name ending in .fifo is refused unless FifoQueue is true; with it set, the queue
    reports FifoQueue true and takes a FIFO topic's single-group messages in publish order.
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    stem = ctx.unique_name("sim2real-xsvc-fq")
    queue_name = f"{stem}.fifo"

    code, message = _refused(lambda: sqs.create_queue(
        QueueName=queue_name, tags={"sim2real": "fifo-attr"}))
    assert (code, message) == (
        "InvalidParameterValue",
        "Can only include alphanumeric characters, hyphens, or underscores. 1 to 80 in length",
    ), f"a .fifo name without FifoQueue answered {(code, message)!r}"
    code, message = _refused(lambda: sqs.get_queue_url(QueueName=queue_name))
    assert (code, message) == (
        "AWS.SimpleQueueService.NonExistentQueue", "The specified queue does not exist."
    ), f"the refused queue's name answered {(code, message)!r}"

    topic_arn = sns.create_topic(
        Name=f"{stem}.fifo", Attributes={"FifoTopic": "true"},
        Tags=[{"Key": "sim2real", "Value": "fifo-attr"}],
    )["TopicArn"]
    ctx.on_cleanup(lambda arn=topic_arn: sns.delete_topic(TopicArn=arn))
    queue_arn = f"arn:{topic_arn.split(':')[1]}:sqs:{ctx.region}:{ctx.account}:{queue_name}"
    allow_topic = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "sns.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}},
        }],
    })
    # The legal neighbour: the identical name, now with FifoQueue set.
    url = sqs.create_queue(
        QueueName=queue_name, Attributes={"FifoQueue": "true", "Policy": allow_topic},
        tags={"sim2real": "fifo-attr"},
    )["QueueUrl"]
    ctx.on_cleanup(_cleanup(lambda u=url: sqs.delete_queue(QueueUrl=u),
                            "AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist"))
    attrs = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["FifoQueue", "QueueArn"])["Attributes"]
    assert attrs.get("FifoQueue") == "true", f"FifoQueue read back as {attrs.get('FifoQueue')!r}"
    assert attrs["QueueArn"] == queue_arn, "the queue ARN differs from the one built from its name"

    sub = sns.subscribe(
        TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn, ReturnSubscriptionArn=True,
    )["SubscriptionArn"]
    ctx.on_cleanup(_cleanup(lambda s=sub: sns.unsubscribe(SubscriptionArn=s), "NotFound"))

    bodies = [f"step-{i}" for i in range(1, 4)]
    for i, body in enumerate(bodies):
        sns.publish(TopicArn=topic_arn, Message=body, MessageGroupId="only",
                    MessageDeduplicationId=f"dedup-{i}")
    got = _collect(sqs, url, len(bodies))
    assert got == bodies, f"the FIFO queue received {got!r}, expected publish order {bodies!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
