"""refused-delivery-dead-letters-into-a-kms-encrypted-dlq-whose-key-grants-sns."""
from __future__ import annotations

import json
import re
import time
from urllib.parse import parse_qs, urlparse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refused-delivery-dead-letters-into-a-kms-encrypted-dlq-whose-key-grants-sns"
GROUP = "dead-letter"
SERVICES = ["sns", "sqs"]

_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_TAG = {"Key": "sim2real", "Value": "sns-encrypted-dlq"}


def _teardown(undo, *not_found: str):
    """A cleanup calling ``undo()`` that raises on anything but the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _schedule_key_deletion(kms, key_id: str) -> None:
    """Schedule the key for deletion; a key already pending deletion counts as done."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return
        if exc.response["Error"]["Code"] != "KMSInvalidStateException":
            raise
        state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
        if state != "PendingDeletion":
            raise


def _delete_queue_and_wait(sqs, url: str, name: str) -> None:
    """Delete a queue, then read until its name no longer resolves, so its key outlives it."""
    try:
        sqs.delete_queue(QueueUrl=url)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "AWS.SimpleQueueService.NonExistentQueue":
            raise
    deadline = time.monotonic() + 120.0
    while True:
        try:
            sqs.get_queue_url(QueueName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "AWS.SimpleQueueService.NonExistentQueue":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"queue {name!r} still resolves 120 s after its delete")
        time.sleep(2.0)


def _make_queue(ctx, sqs, name: str, attributes: dict) -> tuple[str, str]:
    url = sqs.create_queue(QueueName=name, Attributes=attributes,
                           tags={_TAG["Key"]: _TAG["Value"]})["QueueUrl"]
    ctx.on_cleanup(lambda u=url, n=name: _delete_queue_and_wait(sqs, u, n))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    assert arn == f"arn:aws:sqs:{ctx.region}:{ctx.account}:{name}", (
        f"queue ARN does not name the queue in this account and Region: {arn!r}"
    )
    return url, arn


def _grant_topic(sqs, url: str, queue_arn: str, topic_arn: str) -> None:
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "TopicMaySend",
            "Effect": "Allow",
            "Principal": {"Service": "sns.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}},
        }],
    }
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})


def _drain(sqs, url: str, wait_s: int) -> list[dict]:
    """One long-poll receive; every message read is deleted so it cannot reappear later."""
    msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=wait_s,
                               VisibilityTimeout=300, MessageAttributeNames=["All"]
                               ).get("Messages", [])
    for m in msgs:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return msgs


def _find(ctx, sqs, url: str, text: str, budget_s: float) -> dict | None:
    """The first notification on the queue whose Message equals ``text``, within ``budget_s``."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + max(5.0, min(budget_s, left - 120.0))
    while time.monotonic() < deadline:
        for m in _drain(sqs, url, 5):
            body = json.loads(m["Body"])
            if body.get("Message") == text:
                return body
    return None


def _gather(sqs, url: str, window_s: float) -> list[str]:
    """Every body the queue yields over ``window_s`` seconds, for an absence assertion."""
    deadline = time.monotonic() + window_s
    seen: list[str] = []
    while time.monotonic() < deadline:
        seen.extend(m["Body"] for m in _drain(sqs, url, 2))
    return seen


@tags("axis:negative-delivery", "cap:c7", "concern:data-plane", "concern:eventing",
      "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A notification the subscribed queue refuses is dead-lettered intact into an SSE-KMS queue
    under a customer key that grants SNS, and never reaches the refusing queue; once that queue
    grants the topic, a new notification reaches it and is not dead-lettered.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/sns-dead-letter-queues.html
    Reference: https://docs.aws.amazon.com/sns/latest/dg/sns-configure-dead-letter-queue.html
    Reference: https://docs.aws.amazon.com/sns/latest/dg/sns-key-management.html
    """
    kms = ctx.client("kms")
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    base = ctx.unique_name("sim2real-xsvc-encdlq-")

    key_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "AccountAdministers", "Effect": "Allow",
             "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
             "Action": "kms:*", "Resource": "*"},
            {"Sid": "SnsWritesEncryptedQueue", "Effect": "Allow",
             "Principal": {"Service": "sns.amazonaws.com"},
             "Action": ["kms:GenerateDataKey*", "kms:Decrypt"], "Resource": "*",
             "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}},
        ],
    }
    key = kms.create_key(Description=f"{base} dead-letter queue key", Policy=json.dumps(key_policy),
                         Tags=[{"TagKey": _TAG["Key"], "TagValue": _TAG["Value"]}])["KeyMetadata"]
    ctx.on_cleanup(lambda k=key["KeyId"]: _schedule_key_deletion(kms, k))
    key_arn = key["Arn"]
    assert key_arn == f"arn:aws:kms:{ctx.region}:{ctx.account}:key/{key['KeyId']}", (
        f"CreateKey returned an ARN not naming its key in this account and Region: {key_arn!r}"
    )

    topic_name = f"{base}-topic"
    topic_arn = sns.create_topic(Name=topic_name, Tags=[_TAG])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda t=topic_arn: sns.delete_topic(TopicArn=t), "NotFound"))
    assert topic_arn == f"arn:aws:sns:{ctx.region}:{ctx.account}:{topic_name}", (
        f"CreateTopic returned an ARN not naming the topic: {topic_arn!r}"
    )

    dlq_name = f"{base}-dlq"
    dlq_url, dlq_arn = _make_queue(ctx, sqs, dlq_name, {"KmsMasterKeyId": key_arn})
    _grant_topic(sqs, dlq_url, dlq_arn, topic_arn)
    dlq_attrs = sqs.get_queue_attributes(QueueUrl=dlq_url, AttributeNames=["KmsMasterKeyId"])
    assert dlq_attrs["Attributes"].get("KmsMasterKeyId") == key_arn, (
        f"the dead-letter queue must be encrypted under the customer key; its key attribute is "
        f"{'a different key' if dlq_attrs['Attributes'].get('KmsMasterKeyId') else 'absent'}"
    )

    # No queue policy: the queue's owner alone may send, so SNS delivery is refused.
    end_name = f"{base}-end"
    end_url, end_arn = _make_queue(ctx, sqs, end_name, {})

    redrive = {"deadLetterTargetArn": dlq_arn}
    sub = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=end_arn,
                        Attributes={"RedrivePolicy": json.dumps(redrive)},
                        ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda s=sub: sns.unsubscribe(SubscriptionArn=s), "NotFound"))
    assert re.fullmatch(re.escape(topic_arn) + ":" + _UUID, sub), (
        f"Subscribe returned a SubscriptionArn not under the topic: {sub!r}"
    )
    stored = sns.get_subscription_attributes(SubscriptionArn=sub)["Attributes"]
    assert json.loads(stored.get("RedrivePolicy", "{}")) == redrive, (
        f"the subscription must store the RedrivePolicy it was given, got {stored.get('RedrivePolicy')!r}"
    )

    # The DLQ grant and the key grant may take a moment to reach SNS: republish a fresh
    # notification a bounded number of times until one is dead-lettered.
    dead, published_id, text, latency = None, None, None, 0.0
    for attempt in range(6):
        text = f"{base} refused delivery {attempt}"
        started = time.monotonic()
        published_id = sns.publish(
            TopicArn=topic_arn, Message=text, Subject="refused",
            MessageAttributes={"route": {"DataType": "String", "StringValue": "dead-letter"}},
        )["MessageId"]
        assert re.fullmatch(_UUID, published_id), (
            f"Publish returned a MessageId of length {len(published_id)}, not a UUID"
        )
        dead = _find(ctx, sqs, dlq_url, text, 40.0)
        if dead is not None:
            latency = time.monotonic() - started
            break
    assert dead is not None, "no notification reached the encrypted dead-letter queue in 6 publishes"

    got = (dead.get("Type"), dead.get("MessageId"), dead.get("TopicArn"), dead.get("Subject"))
    assert got == ("Notification", published_id, topic_arn, "refused"), (
        "the dead-lettered copy must be the full notification of this publish (Type, MessageId, "
        f"TopicArn, Subject); matches were {(got[0], got[1] == published_id, got[2] == topic_arn, got[3])!r}"
    )
    assert dead.get("MessageAttributes") == {"route": {"Type": "String", "Value": "dead-letter"}}, (
        f"the dead-lettered copy must carry the published attribute, got {dead.get('MessageAttributes')!r}"
    )
    unsub = parse_qs(urlparse(dead.get("UnsubscribeURL", "")).query).get("SubscriptionArn")
    assert unsub == [sub], (
        f"the dead-lettered copy's UnsubscribeURL must name the refused subscription; "
        f"it names {'another subscription' if unsub else 'none'}"
    )

    window = max(10.0, 3 * latency)
    leaked = _gather(sqs, end_url, window)
    assert leaked == [], f"the refusing queue must receive nothing, got {leaked!r}"
    depth = sqs.get_queue_attributes(QueueUrl=end_url, AttributeNames=["ApproximateNumberOfMessages"])
    count = depth["Attributes"]["ApproximateNumberOfMessages"]
    assert count == "0", f"the refusing queue must hold no message, holds {count!r}"

    # Restore: the queue grants the topic; a new notification reaches it once the policy applies.
    _grant_topic(sqs, end_url, end_arn, topic_arn)
    delivered, again, again_id = None, None, None
    for attempt in range(6):
        again = f"{base} granted delivery {attempt}"
        again_id = sns.publish(TopicArn=topic_arn, Message=again)["MessageId"]
        delivered = _find(ctx, sqs, end_url, again, 30.0)
        if delivered is not None:
            break
    assert delivered is not None, "after the grant no notification reached the queue in 6 publishes"
    assert (delivered.get("MessageId"), delivered.get("TopicArn")) == (again_id, topic_arn), (
        "the delivered notification must carry its own MessageId and the topic ARN; matches were "
        f"{(delivered.get('MessageId') == again_id, delivered.get('TopicArn') == topic_arn)!r}"
    )
    late = [b for b in _gather(sqs, dlq_url, window) if json.loads(b).get("Message") == again]
    assert late == [], f"a delivered notification must not also be dead-lettered, got {late!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
