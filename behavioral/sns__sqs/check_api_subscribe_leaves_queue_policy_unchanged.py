"""api-subscribe-leaves-queue-policy-unchanged."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "api-subscribe-leaves-queue-policy-unchanged"
GROUP = "subscription"
SERVICES = ["sns", "sqs"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _statements(sqs, url: str) -> list[dict]:
    raw = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["Policy"])["Attributes"]["Policy"]
    return json.loads(raw)["Statement"]


def _poll_statements(sqs, url: str, want: list[dict], budget_s: float = 90) -> list[dict]:
    """Read the queue policy until its statements equal ``want``."""
    deadline = time.monotonic() + budget_s
    got = None
    while time.monotonic() < deadline:
        try:
            got = _statements(sqs, url)
        except KeyError:
            got = None
        if got == want:
            return got
        time.sleep(3)
    raise AssertionError(f"queue policy statements were {got!r}, expected {want!r}")


@tags("axis:happy-path", "cap:c3", "concern:eventing", "concern:representation",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """Subscribing a queue to a topic through the API leaves the queue's access policy exactly as
    the owner wrote it: one statement before, one after, and that statement alone carries delivery.
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")

    topic_arn = sns.create_topic(
        Name=ctx.unique_name("sim2real-xsvc-subpol-t-"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))

    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-xsvc-subpol-q-"), tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    owner_statement = {
        "Sid": "TopicDelivers",
        "Effect": "Allow",
        "Principal": {"Service": "sns.amazonaws.com"},
        "Action": "SQS:SendMessage",
        "Resource": queue_arn,
        "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}},
    }
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(
        {"Version": "2012-10-17", "Statement": [owner_statement]})})
    before = _poll_statements(sqs, url, [owner_statement])

    sub_arn = sns.subscribe(
        TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn,
        Attributes={"RawMessageDelivery": "true"}, ReturnSubscriptionArn=True,
    )["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=sub_arn), "NotFound"))
    sub = sns.get_subscription_attributes(SubscriptionArn=sub_arn)["Attributes"]
    assert sub["PendingConfirmation"] == "false" and sub["Endpoint"] == queue_arn, (
        f"subscription pending={sub['PendingConfirmation']!r}, endpoint matches={sub['Endpoint'] == queue_arn}")

    after_subscribe = _statements(sqs, url)
    assert after_subscribe == before, (
        f"Subscribe changed the queue policy: {len(before)} statement(s) became "
        f"{len(after_subscribe)}: {after_subscribe!r}")

    marker = ctx.unique_name("note-")
    sns.publish(TopicArn=topic_arn, Message=json.dumps({"marker": marker}))
    bodies: list[str] = []
    deadline = time.monotonic() + 90
    while marker not in "".join(bodies) and time.monotonic() < deadline:
        for m in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                                     WaitTimeSeconds=10).get("Messages", []):
            bodies.append(m["Body"])
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    assert [json.loads(b) for b in bodies] == [{"marker": marker}], (
        f"the queue received {bodies!r}, expected exactly the published raw message")

    after_delivery = _statements(sqs, url)
    assert after_delivery == [owner_statement], (
        f"after delivery the queue policy held {len(after_delivery)} statement(s): {after_delivery!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
