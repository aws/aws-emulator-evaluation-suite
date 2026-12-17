"""fifo-topic-attribute-value-other-than-true-or-false-rejected-and-creates-nothing."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-topic-attribute-value-other-than-true-or-false-rejected-and-creates-nothing"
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


def _refused(fn, undo) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success registers ``undo`` and raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    undo(result)
    raise AssertionError(f"expected CreateTopic to be refused, but it succeeded: {result!r}")


def _topic(ctx, sns, name: str, fifo_value: str) -> str:
    arn = sns.create_topic(Name=name, Attributes={"FifoTopic": fifo_value},
                           Tags=[{"Key": "sim2real", "Value": name}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=arn), "NotFound"))
    return arn


def _fifo_queue(ctx, sqs) -> tuple[str, str]:
    name = ctx.unique_name("sim2real-xsvc-fvq-") + ".fifo"
    url = sqs.create_queue(QueueName=name, Attributes={"FifoQueue": "true"},
                           tags={"sim2real": name})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    return url, arn


def _allow_topic(sqs, url: str, queue_arn: str, topic_arn: str) -> None:
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": queue_arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}}}],
    })})


def _one_message(sqs, url: str, budget_s: float = 90.0) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        batch = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=1, WaitTimeSeconds=2,
                                    AttributeNames=["MessageGroupId"]).get("Messages", [])
        if batch:
            sqs.delete_message(QueueUrl=url, ReceiptHandle=batch[0]["ReceiptHandle"])
            return batch[0]
        if time.monotonic() > deadline:
            raise AssertionError(f"no notification reached the FIFO queue in {budget_s:.0f}s")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:eventing",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """CreateTopic refuses a FifoTopic value that is neither true nor false and creates no topic,
    while the same .fifo name with FifoTopic true creates a FIFO topic that delivers to a FIFO queue.

    Reference: https://docs.aws.amazon.com/sns/latest/api/API_CreateTopic.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")

    # Positive control on a sibling name: FifoTopic "true" creates a FIFO topic.
    control_name = ctx.unique_name("sim2real-xsvc-fvctl-") + ".fifo"
    control_arn = _topic(ctx, sns, control_name, "true")
    assert sns.get_topic_attributes(TopicArn=control_arn)["Attributes"].get("FifoTopic") == "true", (
        "the control topic does not read back FifoTopic true")
    arn_prefix = control_arn[: -len(control_name)]

    name = ctx.unique_name("sim2real-xsvc-fvbad-") + ".fifo"
    # A word and a digit: neither is read as a boolean, and each refusal creates nothing.
    for bad in ("yes", "1"):
        got = _refused(
            lambda value=bad: sns.create_topic(Name=name, Attributes={"FifoTopic": value},
                                     Tags=[{"Key": "sim2real", "Value": name}]),
            lambda r: ctx.on_cleanup(lambda: sns.delete_topic(TopicArn=r["TopicArn"])))
        assert got == ("InvalidParameter", "Invalid parameter: Attributes Reason: FifoTopic: "
                                           f"Invalid value [{bad}]. Must be true or false."), (
            f"FifoTopic {bad!r} was answered {got!r}")

        missing = _refused(lambda: sns.get_topic_attributes(TopicArn=arn_prefix + name),
                           lambda r: None)
        assert missing == ("NotFound", "Topic does not exist"), (
            f"the name refused with {bad!r} read back {missing!r}, expected it never created")

    # The identical name with the legal value creates a working FIFO topic.
    topic_arn = _topic(ctx, sns, name, "true")
    assert topic_arn == arn_prefix + name, f"the topic's ARN ends {topic_arn[-len(name) - 1:]!r}"
    url, queue_arn = _fifo_queue(ctx, sqs)
    _allow_topic(sqs, url, queue_arn, topic_arn)
    sub_arn = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn,
                            ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=sub_arn), "NotFound"))
    sns.publish(TopicArn=topic_arn, Message="after-the-legal-value", MessageGroupId="g1",
                MessageDeduplicationId="d1")
    msg = _one_message(sqs, url)
    envelope = json.loads(msg["Body"])
    assert (envelope["Message"], msg["Attributes"].get("MessageGroupId")) == (
        "after-the-legal-value", "g1"), (
        f"the FIFO queue received {(envelope['Message'], msg['Attributes'])!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
