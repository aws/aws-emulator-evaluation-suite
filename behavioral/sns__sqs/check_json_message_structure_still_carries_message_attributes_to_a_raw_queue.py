"""json-message-structure-still-carries-message-attributes-to-a-raw-queue."""

from __future__ import annotations

import json
import os
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "json-message-structure-still-carries-message-attributes-to-a-raw-queue"
GROUP = "raw-message-delivery"
SERVICES = ["sns", "sqs"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _take(sqs, url: str, body: str, budget_s: float) -> list[dict]:
    """Receive and delete until a message with ``body`` arrives; return every message seen."""
    seen: list[dict] = []
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        batch = sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5, MessageAttributeNames=["All"]
        ).get("Messages", [])
        for m in batch:
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
        seen.extend(batch)
        if any(m["Body"] == body for m in seen):
            return seen
    raise AssertionError(f"no message with body {body!r} reached the queue in {budget_s}s")


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:data-plane",
    "concern:eventing",
    "plane:data",
    "dp:api",
)
def run(ctx) -> None:
    """A JSON-structured publish reaches a raw-delivery queue as its sqs-protocol text and still
    carries the published message attributes, exactly as a String-structured publish does.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/sns-large-payload-raw-message-delivery.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")

    topic_arn = sns.create_topic(
        Name=ctx.unique_name("sim2real-xsvc-jsonstruct-"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))

    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-xsvc-jsonstruct-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(
        _teardown(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue")
    )
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]
    statement = {
        "Effect": "Allow",
        "Principal": {"Service": "sns.amazonaws.com"},
        "Action": "sqs:SendMessage",
        "Resource": queue_arn,
        "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}},
    }
    sqs.set_queue_attributes(
        QueueUrl=url,
        Attributes={"Policy": json.dumps({"Version": "2012-10-17", "Statement": [statement]})},
    )
    sub_arn = sns.subscribe(
        TopicArn=topic_arn,
        Protocol="sqs",
        Endpoint=queue_arn,
        Attributes={"RawMessageDelivery": "true"},
        ReturnSubscriptionArn=True,
    )["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=sub_arn), "NotFound"))

    nonce = os.urandom(5).hex()
    attrs = {"origin": {"DataType": "String", "StringValue": f"origin-{nonce}"}}

    plain = f"plain-{nonce}"
    sns.publish(TopicArn=topic_arn, Message=plain, MessageAttributes=attrs)
    got = [m for m in _take(sqs, url, plain, 90) if m["Body"] == plain]
    assert len(got) == 1, f"the String-structured publish arrived {len(got)} times"
    carried = got[0].get("MessageAttributes", {})
    assert carried == {"origin": {"DataType": "String", "StringValue": f"origin-{nonce}"}}, (
        f"the String-structured publish carried attributes {carried!r}"
    )

    for_sqs = f"for-sqs-{nonce}"
    structured = json.dumps({"default": f"default-{nonce}", "sqs": for_sqs})
    sns.publish(
        TopicArn=topic_arn, Message=structured, MessageStructure="json", MessageAttributes=attrs
    )
    seen = _take(sqs, url, for_sqs, 90)
    bodies = [m["Body"] for m in seen]
    assert f"default-{nonce}" not in bodies and structured not in bodies, (
        f"the JSON-structured publish delivered its default value or its raw JSON; got {bodies!r}"
    )
    kept = next(m for m in seen if m["Body"] == for_sqs).get("MessageAttributes", {})
    assert kept == carried, (
        f"the JSON-structured publish carried attributes {kept!r}, expected {carried!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
