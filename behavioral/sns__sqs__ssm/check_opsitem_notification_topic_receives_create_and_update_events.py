"""opsitem-notification-topic-receives-create-and-update-events."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "opsitem-notification-topic-receives-create-and-update-events"
GROUP = "opscenter-notifications"
SERVICES = ["sns", "sqs", "ssm"]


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


def _wait_budget(ctx, cap_s: float) -> float:
    """``cap_s``, or less when the runner has less time left, so a wait fails with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 10.0))


def _topic_and_queue(ctx, sns, sqs, stem):
    """A topic ssm.amazonaws.com may publish to, fanned out to a queue the check reads."""
    tags_ = [{"Key": "sim2real", "Value": stem}]
    topic_arn = sns.create_topic(Name=ctx.unique_name(f"{stem}-t-"), Tags=tags_)["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))
    sns.set_topic_attributes(TopicArn=topic_arn, AttributeName="Policy", AttributeValue=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "OpsCenterPublishes",
            "Effect": "Allow",
            "Principal": {"Service": "ssm.amazonaws.com"},
            "Action": "SNS:Publish",
            "Resource": topic_arn,
            "Condition": {"StringEquals": {"AWS:SourceAccount": ctx.account}},
        }],
    }))
    queue_url = sqs.create_queue(QueueName=ctx.unique_name(f"{stem}-q-"),
                                 tags={"sim2real": stem})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=queue_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]
    sqs.set_queue_attributes(QueueUrl=queue_url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "sns.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}},
        }],
    })})
    sub_arn = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn,
                            Attributes={"RawMessageDelivery": "true"},
                            ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=sub_arn), "NotFound"))
    return topic_arn, queue_url


def _drain(sqs, queue_url):
    """Every message currently receivable, deleted as it is read."""
    got = []
    resp = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
    for msg in resp.get("Messages", []):
        got.append(msg["Body"])
        sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=msg["ReceiptHandle"])
    return got


def _await_event(ctx, sqs, queue_url, ops_id, event):
    """Parsed notifications received until one is ``event`` for ``ops_id``; raises on timeout."""
    budget = _wait_budget(ctx, 240.0)
    deadline = time.monotonic() + budget
    seen = []
    while True:
        seen.extend(json.loads(body) for body in _drain(sqs, queue_url))
        if any(n.get("opsItemId") == ops_id and n.get("notificationEventType") == event
               for n in seen):
            return seen
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"no {event} notification for the OpsItem reached the queue in {budget:.0f}s; "
                f"received {seen!r}"
            )
        time.sleep(1)


def _distinct(notifications):
    """The notifications with at-least-once duplicates folded, in a stable order."""
    return [json.loads(k) for k in sorted({json.dumps(n, sort_keys=True) for n in notifications})]


@tags("axis:happy-path", "cap:c3", "concern:eventing", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An OpsItem whose Notifications names an SNS topic publishes to that topic when it is
    created and again when it is edited, and each message reaches the topic's queue subscriber.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/OpsCenter-getting-started-sns.html
    """
    ssm = ctx.client("ssm")
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    topic_arn, queue_url = _topic_and_queue(ctx, sns, sqs, "sim2real-xsvc-opsn")

    title = ctx.unique_name("sim2real-xsvc-opsn-")
    created = ssm.create_ops_item(
        Title=title, Source="sim2real", Description="OpsItem with a notification topic",
        Notifications=[{"Arn": topic_arn}], Priority=3,
        Tags=[{"Key": "sim2real", "Value": "opsn"}],
    )
    ops_id = created["OpsItemId"]
    ctx.on_cleanup(_teardown(lambda: ssm.delete_ops_item(OpsItemId=ops_id),
                             "OpsItemNotFoundException"))

    stored = ssm.get_ops_item(OpsItemId=ops_id)["OpsItem"]
    assert stored.get("Notifications") == [{"Arn": topic_arn}], (
        f"GetOpsItem Notifications was {stored.get('Notifications')!r}, expected the one topic"
    )

    on_create = _await_event(ctx, sqs, queue_url, ops_id, "CREATE_OPSITEM")
    assert _distinct(on_create) == [{"opsItemId": ops_id, "notificationEventType": "CREATE_OPSITEM"}], (
        f"after CreateOpsItem the queue held {on_create!r}, expected only CREATE_OPSITEM"
    )

    ssm.update_ops_item(OpsItemId=ops_id, Priority=1)
    on_update = _await_event(ctx, sqs, queue_url, ops_id, "UPDATE_OPSITEM")
    assert _distinct(on_update) == [{"opsItemId": ops_id, "notificationEventType": "UPDATE_OPSITEM"}], (
        f"after UpdateOpsItem the queue held {on_update!r}, expected only UPDATE_OPSITEM"
    )
    assert ssm.get_ops_item(OpsItemId=ops_id)["OpsItem"]["Priority"] == 1, (
        "the edit that published UPDATE_OPSITEM did not change the stored Priority to 1"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
