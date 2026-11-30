"""raw-delivery-maps-ten-typed-publish-attributes-onto-the-sqs-message."""

from __future__ import annotations

import json
import os
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "raw-delivery-maps-ten-typed-publish-attributes-onto-the-sqs-message"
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


def _arrivals(sqs, url: str, budget_s: float) -> list[dict]:
    """Long-poll ``url`` until messages arrive, with every message attribute requested."""
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        msgs = sqs.receive_message(
            QueueUrl=url,
            MaxNumberOfMessages=10,
            WaitTimeSeconds=5,
            MessageAttributeNames=["All"],
        ).get("Messages", [])
        if msgs:
            return msgs
    raise AssertionError(f"nothing reached the raw-delivery queue in {budget_s}s")


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:data-plane",
    "concern:eventing",
    "concern:representation",
    "plane:data",
    "dp:api",
)
def run(ctx) -> None:
    """A raw-delivery SQS subscription receives the published body unwrapped and all ten
    published attributes as SQS message attributes, each with its data type and exact value.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/sns-large-payload-raw-message-delivery.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")

    topic_arn = sns.create_topic(
        Name=ctx.unique_name("sim2real-xsvc-rawattr-"), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))

    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-xsvc-rawattr-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(
        _teardown(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue")
    )
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]
    grant = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "sns.amazonaws.com"},
                "Action": "sqs:SendMessage",
                "Resource": queue_arn,
                "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}},
            }
        ],
    }
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(grant)})

    sub_arn = sns.subscribe(
        TopicArn=topic_arn,
        Protocol="sqs",
        Endpoint=queue_arn,
        Attributes={"RawMessageDelivery": "true"},
        ReturnSubscriptionArn=True,
    )["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=sub_arn), "NotFound"))

    blob = os.urandom(48)
    body = f"order {os.urandom(6).hex()} shipped"
    sent = {
        "colour": {"DataType": "String", "StringValue": "teal"},
        "note": {"DataType": "String", "StringValue": "naïve café ✓"},
        "qty": {"DataType": "Number", "StringValue": "42"},
        "price": {"DataType": "Number", "StringValue": "-17.25"},
        "sizes": {"DataType": "String.Array", "StringValue": '["S","M","L"]'},
        "mixed": {"DataType": "String.Array", "StringValue": '["x",3,true,null]'},
        "digest": {"DataType": "Binary", "BinaryValue": blob},
        "flag": {"DataType": "Binary", "BinaryValue": b"\x00\xff"},
        "region": {"DataType": "String", "StringValue": ctx.region},
        "weight": {"DataType": "Number", "StringValue": "0.5"},
    }
    sns.publish(TopicArn=topic_arn, Message=body, MessageAttributes=sent)

    msgs = _arrivals(sqs, url, 90)
    # Delivery is at least once: a redelivered copy carries the same body.
    bodies = {m["Body"] for m in msgs}
    assert len(bodies) == 1, f"one publish produced {len(bodies)} distinct messages on the queue"
    msg = msgs[0]
    assert msg["Body"] == body, f"raw body was {msg['Body'][:200]!r}, expected {body!r}"

    got = msg.get("MessageAttributes", {})
    assert sorted(got) == sorted(sent), (
        f"SQS message attributes were {sorted(got)!r}, expected {sorted(sent)!r}"
    )
    for name, want in sent.items():
        have = got[name]
        assert have["DataType"] == want["DataType"], (
            f"attribute {name!r} arrived as {have['DataType']!r}, sent as {want['DataType']!r}"
        )
        if want["DataType"] == "Binary":
            assert have.get("BinaryValue") == want["BinaryValue"], (
                f"binary attribute {name!r} arrived as {have.get('BinaryValue')!r}"
            )
        else:
            assert have.get("StringValue") == want["StringValue"], (
                f"attribute {name!r} arrived as {have.get('StringValue')!r}, "
                f"sent {want['StringValue']!r}"
            )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
