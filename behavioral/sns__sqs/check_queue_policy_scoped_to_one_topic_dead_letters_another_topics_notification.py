"""queue-policy-scoped-to-one-topic-dead-letters-another-topics-notification."""
from __future__ import annotations

import json
import re
import time
import urllib.parse
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "queue-policy-scoped-to-one-topic-dead-letters-another-topics-notification"
GROUP = "dead-letter"
SERVICES = ["sns", "sqs"]

_GONE_QUEUE = "AWS.SimpleQueueService.NonExistentQueue"
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


@tags("axis:negative-delivery", "cap:c7", "concern:data-plane", "concern:eventing",
      "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A queue granting SNS only for one topic's aws:SourceArn refuses a second topic's delivery,
    which that subscription's RedrivePolicy dead-letters intact; naming the second topic too in the
    queue policy then lets its notifications reach the queue.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/sns-dead-letter-queues.html
    Reference: https://docs.aws.amazon.com/sns/latest/dg/sns-configure-dead-letter-queue.html
    Reference: https://docs.aws.amazon.com/sns/latest/dg/subscribe-sqs-queue-to-sns-topic.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")

    granted_topic = _new_topic(ctx, sns, "sim2real-xsvc-granted-")
    other_topic = _new_topic(ctx, sns, "sim2real-xsvc-other-")

    inbox_url, inbox_arn = _new_queue(ctx, sqs, "sim2real-xsvc-inbox-")
    dlq_url, dlq_arn = _new_queue(ctx, sqs, "sim2real-xsvc-dlq-")
    _allow_topics(sqs, inbox_url, inbox_arn, [granted_topic])
    _allow_topics(sqs, dlq_url, dlq_arn, [granted_topic, other_topic])

    redrive = {"deadLetterTargetArn": dlq_arn}
    granted_sub = _subscribe_with_redrive(ctx, sns, granted_topic, inbox_arn, redrive)
    other_sub = _subscribe_with_redrive(ctx, sns, other_topic, inbox_arn, redrive)

    granted_marker = f"granted-{uuid.uuid4()}"
    other_marker = f"other-{uuid.uuid4()}"
    sns.publish(TopicArn=granted_topic, Message=granted_marker)
    other_id = sns.publish(TopicArn=other_topic, Message=other_marker)["MessageId"]
    assert re.fullmatch(_UUID, other_id), f"Publish returned a MessageId of length {len(other_id)}"

    # Positive control on the same queue: the topic its policy names is delivered.
    started = time.monotonic()
    delivered = _await_body(ctx, sqs, inbox_url, granted_marker, cap_s=120.0)
    latency = time.monotonic() - started
    assert delivered is not None, (
        "the queue policy names the granted topic, yet its notification never reached the queue"
    )
    assert delivered["TopicArn"] == granted_topic, (
        f"the delivered envelope names TopicArn of shape {_arn_shape(delivered['TopicArn'])!r}, "
        "not the granted topic"
    )

    dead = _await_body(ctx, sqs, dlq_url, other_marker, cap_s=120.0)
    assert dead is not None, (
        "the refused topic's notification never reached its subscription's dead-letter queue"
    )
    assert dead["Type"] == "Notification", f"dead-lettered Type was {dead['Type']!r}"
    assert dead["MessageId"] == other_id, (
        "the dead-lettered envelope must carry the MessageId Publish returned; "
        f"same id: {dead['MessageId'] == other_id!r}"
    )
    assert dead["TopicArn"] == other_topic, (
        f"the dead-lettered envelope names TopicArn of shape {_arn_shape(dead['TopicArn'])!r}, "
        "not the refused topic"
    )
    assert _unsubscribe_arn(dead) == other_sub, (
        "the dead-lettered envelope's UnsubscribeURL must name the refused subscription; "
        f"names the granted one: {_unsubscribe_arn(dead) == granted_sub!r}"
    )

    # Absence over a window derived from the control's measured latency.
    window = max(10.0, 3.0 * latency)
    stray_inbox = _bodies_over(ctx, sqs, inbox_url, window)
    stray_dlq = _bodies_over(ctx, sqs, dlq_url, window)
    assert other_marker not in stray_inbox, (
        f"the queue whose policy excludes the topic received its notification: {stray_inbox!r}"
    )
    assert granted_marker not in stray_dlq, (
        f"a delivered notification was dead-lettered too: {stray_dlq!r}"
    )

    # Restore: name the second topic as well, and the same subscription now delivers.
    _allow_topics(sqs, inbox_url, inbox_arn, [granted_topic, other_topic])
    landed = _deliver_after_grant(ctx, sns, sqs, other_topic, inbox_url, dlq_url)
    assert landed["TopicArn"] == other_topic, (
        f"after the grant the queue received TopicArn of shape {_arn_shape(landed['TopicArn'])!r}"
    )
    late_dead = _bodies_over(ctx, sqs, dlq_url, window)
    assert landed["Message"] not in late_dead, (
        f"a notification the queue accepted was also dead-lettered: {late_dead!r}"
    )


def _new_topic(ctx, sns, prefix: str) -> str:
    name = ctx.unique_name(prefix)
    arn = sns.create_topic(Name=name, Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda a=arn: sns.delete_topic(TopicArn=a), "NotFound"))
    assert arn == f"arn:aws:sns:{ctx.region}:{ctx.account}:{name}", (
        f"CreateTopic returned a TopicArn of shape {_arn_shape(arn)!r}"
    )
    return arn


def _new_queue(ctx, sqs, prefix: str) -> tuple[str, str]:
    name = ctx.unique_name(prefix)
    url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), _GONE_QUEUE))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    assert arn == f"arn:aws:sqs:{ctx.region}:{ctx.account}:{name}", (
        f"GetQueueAttributes returned a QueueArn of shape {_arn_shape(arn)!r}"
    )
    return url, arn


def _allow_topics(sqs, url: str, queue_arn: str, topics: list[str]) -> None:
    """Grant sns.amazonaws.com SendMessage on the queue, conditioned on the listed topics only."""
    statement = {
        "Sid": "SnsTopicsMaySend",
        "Effect": "Allow",
        "Principal": {"Service": "sns.amazonaws.com"},
        "Action": "sqs:SendMessage",
        "Resource": queue_arn,
        "Condition": {"ArnEquals": {"aws:SourceArn": topics}},
    }
    policy = json.dumps({"Version": "2012-10-17", "Statement": [statement]})
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": policy})


def _subscribe_with_redrive(ctx, sns, topic: str, queue_arn: str, redrive: dict) -> str:
    sub = sns.subscribe(TopicArn=topic, Protocol="sqs", Endpoint=queue_arn,
                        ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda s=sub: sns.unsubscribe(SubscriptionArn=s), "NotFound"))
    assert re.fullmatch(re.escape(topic) + ":" + _UUID, sub), (
        "Subscribe returned a SubscriptionArn that is not the topic's ARN followed by a UUID"
    )
    sns.set_subscription_attributes(SubscriptionArn=sub, AttributeName="RedrivePolicy",
                                    AttributeValue=json.dumps(redrive))
    stored = sns.get_subscription_attributes(SubscriptionArn=sub)["Attributes"]
    assert json.loads(stored["RedrivePolicy"]) == redrive, (
        f"the subscription reads back RedrivePolicy {stored['RedrivePolicy']!r}, not the one set"
    )
    return sub


def _deliver_after_grant(ctx, sns, sqs, topic: str, inbox_url: str, dlq_url: str) -> dict:
    """Publish until a notification reaches the queue; a dead-lettered one means the new policy
    has not propagated yet, so publish a fresh one (at most six attempts)."""
    for _ in range(6):
        marker = f"after-grant-{uuid.uuid4()}"
        sns.publish(TopicArn=topic, Message=marker)
        deadline = time.monotonic() + _budget_s(ctx, 60.0)
        while time.monotonic() < deadline:
            for env in _receive(sqs, inbox_url):
                if env.get("Message") == marker:
                    return env
            if marker in [env.get("Message") for env in _receive(sqs, dlq_url)]:
                break
        else:
            raise AssertionError("a notification published after the grant reached neither queue")
    raise AssertionError("six notifications published after the grant were all dead-lettered")


def _receive(sqs, url: str) -> list[dict]:
    """One short receive, deleting and decoding what came back."""
    msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                               WaitTimeSeconds=1).get("Messages", [])
    out = []
    for m in msgs:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
        out.append(json.loads(m["Body"]))
    return out


def _await_body(ctx, sqs, url: str, marker: str, *, cap_s: float) -> dict | None:
    deadline = time.monotonic() + _budget_s(ctx, cap_s)
    while time.monotonic() < deadline:
        for env in _receive(sqs, url):
            if env.get("Message") == marker:
                return env
    return None


def _bodies_over(ctx, sqs, url: str, window_s: float) -> list[str]:
    """Every notification body the queue yields over the whole window."""
    left = ctx.time_left()
    assert left is None or left - 15.0 >= window_s, (
        f"only {left!r} s remain for a {window_s:.0f} s absence window"
    )
    seen: list[str] = []
    deadline = time.monotonic() + window_s
    while time.monotonic() < deadline:
        seen.extend(env.get("Message") for env in _receive(sqs, url))
    return seen


def _unsubscribe_arn(envelope: dict) -> str | None:
    query = urllib.parse.urlparse(envelope["UnsubscribeURL"]).query
    values = urllib.parse.parse_qs(query).get("SubscriptionArn")
    return values[0] if values else None


def _arn_shape(arn: str) -> str:
    parts = arn.split(":")
    return ":".join(parts[:3] + ["<region>", "<account>", "<name>"]) if len(parts) >= 6 else "?"


def _budget_s(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 15.0))


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
