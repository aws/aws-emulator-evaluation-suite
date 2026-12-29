"""whitespace-only-message-is-delivered-verbatim-unlike-an-empty-message."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "whitespace-only-message-is-delivered-verbatim-unlike-an-empty-message"
GROUP = "publish-validation"
SERVICES = ["sns"]

_TAG = "sns-whitespace-body"
_BLANK_BODIES = [" ", "\t", "\n", " \r\n\t "]


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an accepted call raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the publish was expected to be refused but was accepted: {result!r}")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Message of only spaces, tabs or line breaks is not empty: Publish accepts it and a raw
    subscriber receives those exact characters, while an empty Message is refused.

    Reference: https://docs.aws.amazon.com/sns/latest/api/API_Publish.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")

    topic_arn = sns.create_topic(Name=ctx.unique_name("sim2real-blank-"),
                                 Tags=[{"Key": "sim2real", "Value": _TAG}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda t=topic_arn: sns.delete_topic(TopicArn=t), "NotFound"))
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-blank-q-"),
                           tags={"sim2real": _TAG})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": queue_arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}}}],
    })})
    sub = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn,
                        Attributes={"RawMessageDelivery": "true"},
                        ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda s=sub: sns.unsubscribe(SubscriptionArn=s), "NotFound"))

    got = _refusal(lambda: sns.publish(TopicArn=topic_arn, Message=""))
    assert got == ("InvalidParameter", "Invalid parameter: Empty message"), (
        f"an empty Message was refused as {got!r}")

    # Each body is tagged by an attribute, since the bodies themselves carry no visible text.
    for index, body in enumerate(_BLANK_BODIES):
        sns.publish(TopicArn=topic_arn, Message=body, MessageAttributes={
            "case": {"DataType": "String", "StringValue": str(index)}})

    left = ctx.time_left()
    deadline = time.monotonic() + (120.0 if left is None else max(20.0, min(120.0, left - 60.0)))
    received: dict[int, str] = {}
    while len(received) < len(_BLANK_BODIES):
        assert time.monotonic() < deadline, (
            f"only cases {sorted(received)!r} of {len(_BLANK_BODIES)} blank bodies arrived")
        batch = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1,
                                    MessageAttributeNames=["All"]).get("Messages", [])
        for msg in batch:
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
            case = msg.get("MessageAttributes", {}).get("case", {}).get("StringValue")
            assert case is not None, f"a delivered message lost its case attribute: {msg!r}"
            received[int(case)] = msg["Body"]

    for index, body in enumerate(_BLANK_BODIES):
        assert received[index] == body, (
            f"blank body {body!r} arrived as {received[index]!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
