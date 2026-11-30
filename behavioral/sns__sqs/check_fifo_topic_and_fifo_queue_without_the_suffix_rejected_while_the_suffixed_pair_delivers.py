"""fifo-topic-and-fifo-queue-without-the-suffix-rejected-while-the-suffixed-pair-delivers."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-topic-and-fifo-queue-without-the-suffix-rejected-while-the-suffixed-pair-delivers"
GROUP = "fifo-naming"
SERVICES = ["sns", "sqs"]

_TAG = [{"Key": "sim2real", "Value": "fifo-suffix-pair"}]


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _teardown(undo, *gone_codes):
    """A cleanup running ``undo``; only the resource's not-found codes count as already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return run_undo


def _drain_one(sqs, url, deadline_s=90.0):
    """Long-poll ``url`` until one message arrives, raising when the deadline passes."""
    end = time.monotonic() + deadline_s
    while time.monotonic() < end:
        got = sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=1, WaitTimeSeconds=10,
            MessageSystemAttributeNames=["All"],
        ).get("Messages", [])
        if got:
            return got[0]
    raise AssertionError(f"no notification reached the FIFO queue within {deadline_s}s")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:eventing",
      "concern:data-plane", "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """A FIFO topic and a FIFO queue are each refused a name without the .fifo suffix, and
    the same names with the suffix form a topic-to-queue pair that delivers a grouped message.
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    base = ctx.unique_name("sim2real-xsvc-sfx")

    code, message = _refusal(lambda: sns.create_topic(
        Name=base, Attributes={"FifoTopic": "true"}, Tags=_TAG))
    assert (code, message) == ("InvalidParameter", "Invalid parameter: Topic Name"), (
        f"a FIFO topic named without .fifo answered {(code, message)!r}"
    )
    code, message = _refusal(lambda: sqs.create_queue(
        QueueName=base, Attributes={"FifoQueue": "true"}, tags={"sim2real": "fifo-suffix-pair"}))
    expected_queue_refusal = (
        "InvalidParameterValue",
        "The name of a FIFO queue can only include alphanumeric characters, hyphens, or "
        "underscores, must end with .fifo suffix and be 1 to 80 in length.",
    )
    assert (code, message) == expected_queue_refusal, (
        f"a FIFO queue named without .fifo answered {(code, message)!r}"
    )

    topic_arn = sns.create_topic(
        Name=f"{base}.fifo", Attributes={"FifoTopic": "true"}, Tags=_TAG)["TopicArn"]
    ctx.on_cleanup(lambda arn=topic_arn: sns.delete_topic(TopicArn=arn))
    partition = topic_arn.split(":")[1]
    queue_name = f"{base}.fifo"
    queue_arn = f"arn:{partition}:sqs:{ctx.region}:{ctx.account}:{queue_name}"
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
    queue_url = sqs.create_queue(
        QueueName=queue_name,
        Attributes={"FifoQueue": "true", "Policy": json.dumps(policy)},
        tags={"sim2real": "fifo-suffix-pair"},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=queue_url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist"))

    # The refused unsuffixed names left nothing behind: neither resource answers by that name.
    unsuffixed_topic = topic_arn[: -len(".fifo")]
    code, message = _refusal(lambda: sns.get_topic_attributes(TopicArn=unsuffixed_topic))
    assert (code, message) == ("NotFound", "Topic does not exist"), (
        f"reading the refused unsuffixed topic answered {(code, message)!r}"
    )
    code, message = _refusal(lambda: sqs.get_queue_url(QueueName=base))
    assert (code, message) == (
        "AWS.SimpleQueueService.NonExistentQueue", "The specified queue does not exist."
    ), f"looking up the refused unsuffixed queue answered {(code, message)!r}"

    sub_arn = sns.subscribe(
        TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn, ReturnSubscriptionArn=True,
    )["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda s=sub_arn: sns.unsubscribe(SubscriptionArn=s), "NotFound"))

    body = f"suffixed-pair-{base}"
    published = sns.publish(
        TopicArn=topic_arn, Message=body, MessageGroupId="g1", MessageDeduplicationId="d1",
    )
    msg = _drain_one(sqs, queue_url)
    envelope = json.loads(msg["Body"])
    assert envelope["Message"] == body, f"delivered Message was {envelope['Message']!r}"
    assert envelope["MessageId"] == published["MessageId"], (
        "the delivered envelope's MessageId differs from the one Publish returned"
    )
    assert envelope["TopicArn"] == topic_arn, "the envelope names a topic other than the .fifo one"
    assert msg["Attributes"]["MessageGroupId"] == "g1", (
        f"the queue saw MessageGroupId {msg['Attributes'].get('MessageGroupId')!r}, expected 'g1'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
