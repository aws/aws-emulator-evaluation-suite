"""opsitem-moved-to-another-topic-stops-notifying-the-first."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "opsitem-moved-to-another-topic-stops-notifying-the-first"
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


def _collect_until(ctx, sqs, queue_url, done, what):
    """``(seconds, notifications)`` received until ``done(notifications)``; raises on timeout."""
    budget = _wait_budget(ctx, 240.0)
    start = time.monotonic()
    seen = []
    while True:
        seen.extend(json.loads(body) for body in _drain(sqs, queue_url))
        if done(seen):
            return time.monotonic() - start, seen
        if time.monotonic() - start >= budget:
            raise AssertionError(f"{what} not seen in {budget:.0f}s; received {seen!r}")
        time.sleep(1)


def _collect_for(sqs, queue_url, window_s):
    """Every notification received over ``window_s`` seconds."""
    deadline = time.monotonic() + window_s
    seen = []
    while True:
        seen.extend(json.loads(body) for body in _drain(sqs, queue_url))
        if time.monotonic() >= deadline:
            return seen
        time.sleep(1)


def _queue_empty(ctx, sqs, queue_url, what):
    """Wait, without receiving, until the queue reports no visible and no in-flight message."""
    names = ["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"]
    budget = _wait_budget(ctx, 60.0)
    deadline = time.monotonic() + budget
    while True:
        counts = {k: int(v) for k, v in sqs.get_queue_attributes(
            QueueUrl=queue_url, AttributeNames=names)["Attributes"].items()}
        if counts == dict.fromkeys(names, 0):
            return
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} still reported {counts!r} after {budget:.0f}s")
        time.sleep(2)


def _has(seen, ops_id, event):
    return any(n.get("opsItemId") == ops_id and n.get("notificationEventType") == event
               for n in seen)


@tags("axis:negative-delivery", "cap:c3", "concern:eventing", "concern:negative-classes",
      "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """After UpdateOpsItem points an OpsItem at a second topic, its edits publish there and no
    longer to the first, while a twin left on the first topic still notifies it.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/OpsCenter-getting-started-sns.html
    """
    ssm = ctx.client("ssm")
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    first_topic, first_queue = _topic_and_queue(ctx, sns, sqs, "sim2real-xsvc-opsa")
    second_topic, second_queue = _topic_and_queue(ctx, sns, sqs, "sim2real-xsvc-opsb")

    ids = {}
    for role in ("moved", "control"):
        oid = ssm.create_ops_item(
            Title=ctx.unique_name(f"sim2real-xsvc-opsm-{role}-"), Source="sim2real",
            Description=f"{role} OpsItem", Notifications=[{"Arn": first_topic}], Priority=3,
            Tags=[{"Key": "sim2real", "Value": "opsm"}],
        )["OpsItemId"]
        ctx.on_cleanup(_teardown(lambda o=oid: ssm.delete_ops_item(OpsItemId=o),
                                 "OpsItemNotFoundException"))
        ids[role] = oid
    moved, control = ids["moved"], ids["control"]
    _collect_until(ctx, sqs, first_queue,
                   lambda s: _has(s, moved, "CREATE_OPSITEM") and _has(s, control, "CREATE_OPSITEM"),
                   "both CREATE_OPSITEM notifications on the first topic")

    ssm.update_ops_item(OpsItemId=moved, Notifications=[{"Arn": second_topic}])
    stored = ssm.get_ops_item(OpsItemId=moved)["OpsItem"].get("Notifications")
    assert stored == [{"Arn": second_topic}], (
        f"GetOpsItem Notifications after the move was {stored!r}, expected only the second topic"
    )
    # The move is itself an edit: discard what it published on both queues, and hold both
    # quiet for three times its delivery latency, so the graded edit's notifications are its own.
    move_latency, _ = _collect_until(ctx, sqs, second_queue,
                                     lambda s: _has(s, moved, "UPDATE_OPSITEM"),
                                     "the moved OpsItem's UPDATE_OPSITEM on the second topic")
    settle_s = max(10.0, 3 * move_latency)
    _collect_for(sqs, first_queue, settle_s)
    _collect_for(sqs, second_queue, settle_s)
    _queue_empty(ctx, sqs, first_queue, "the first queue before the graded edits")
    _queue_empty(ctx, sqs, second_queue, "the second queue before the graded edits")

    ssm.update_ops_item(OpsItemId=moved, Priority=2)
    ssm.update_ops_item(OpsItemId=control, Priority=2)
    latency, on_first = _collect_until(ctx, sqs, first_queue,
                                       lambda s: _has(s, control, "UPDATE_OPSITEM"),
                                       "the control OpsItem's UPDATE_OPSITEM on the first topic")
    _, on_second = _collect_until(ctx, sqs, second_queue,
                                  lambda s: _has(s, moved, "UPDATE_OPSITEM"),
                                  "the moved OpsItem's UPDATE_OPSITEM on the second topic")
    on_first += _collect_for(sqs, first_queue, max(10.0, 3 * latency))
    leaked = [n for n in on_first if n.get("opsItemId") == moved]
    assert leaked == [], f"the moved OpsItem still notified the first topic: {leaked!r}"
    _queue_empty(ctx, sqs, first_queue, "the first queue after the moved OpsItem's edit")
    strays = [n for n in on_second if n.get("opsItemId") != moved]
    assert strays == [], f"the second topic carried another OpsItem's notifications: {strays!r}"

    # The first queue holds nothing of the moved OpsItem now, so the UPDATE_OPSITEM that
    # naming the first topic again publishes there is that edit's own.
    ssm.update_ops_item(OpsItemId=moved, Notifications=[{"Arn": first_topic}])
    _collect_until(ctx, sqs, first_queue, lambda s: _has(s, moved, "UPDATE_OPSITEM"),
                   "an UPDATE_OPSITEM on the first topic once the OpsItem named it again")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
