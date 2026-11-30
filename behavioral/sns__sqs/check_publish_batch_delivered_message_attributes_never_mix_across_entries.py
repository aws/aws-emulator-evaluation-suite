"""publish-batch-delivered-message-attributes-never-mix-across-entries."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "publish-batch-delivered-message-attributes-never-mix-across-entries"

GROUP = "publish-semantics"

SERVICES = ["sns", "sqs"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` is forgiven."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _create_topic(ctx):
    """CreateTopic (tagged, registers DeleteTopic). Returns the ARN."""
    sns = ctx.client("sns")
    name = ctx.unique_name("sim2real-behav-snsq-xmix-topic-")
    arn = sns.create_topic(
        Name=name, Tags=[{"Key": "sim2real", "Value": "snsq-xmix"}]
    )["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=arn), "NotFound"))
    return arn


def _create_queue(ctx, topic_arn: str):
    """Create an SQS queue whose policy admits SendMessage only from ``topic_arn``. Returns (url, arn)."""
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-behav-snsq-xmix-queue-")
    url = sqs.create_queue(QueueName=name, tags={"sim2real": "snsq-xmix"})["QueueUrl"]
    ctx.on_cleanup(
        _teardown(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue")
    )
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "sns.amazonaws.com"},
                "Action": "sqs:SendMessage",
                "Resource": arn,
                "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}},
            }
        ],
    }
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})
    return url, arn


def _subscribe(ctx, topic_arn: str, queue_arn: str) -> str:
    """Subscribe the queue to the topic (registers Unsubscribe) and wait until it is confirmed."""
    sns = ctx.client("sns")
    sub_arn = sns.subscribe(
        TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn, ReturnSubscriptionArn=True
    )["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=sub_arn), "NotFound"))
    deadline = time.monotonic() + 60.0
    pending = None
    while time.monotonic() < deadline:
        pending = sns.get_subscription_attributes(SubscriptionArn=sub_arn)["Attributes"]["PendingConfirmation"]
        if pending == "false":
            return sub_arn
        time.sleep(2.0)
    raise AssertionError(f"subscription still PendingConfirmation={pending!r} after 60s")


def _collect_envelopes(ctx, queue_url: str, wanted_ids: set[str], timeout_s: float = 40.0) -> dict:
    """Long-poll ``queue_url`` until every id in ``wanted_ids`` has a parsed JSON envelope.

    Keyed by the envelope's own MessageId, so a redelivered duplicate collapses rather than
    counting twice. Runs one extra receive after the last wanted id lands, to catch a stray
    envelope arriving alongside it.
    """
    sqs = ctx.client("sqs")
    envelopes: dict = {}
    strays: list = []
    deadline = time.monotonic() + timeout_s
    extra_pass = False
    while True:
        resp = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=5)
        for msg in resp.get("Messages", []):
            body = json.loads(msg["Body"])
            mid = body.get("MessageId")
            if mid in wanted_ids:
                envelopes.setdefault(mid, body)
            else:
                strays.append(body)
            sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=msg["ReceiptHandle"])
        if extra_pass:
            break
        if wanted_ids <= set(envelopes):
            extra_pass = True
        elif time.monotonic() >= deadline:
            raise AssertionError(
                f"{len(envelopes)} of {len(wanted_ids)} entries' envelopes arrived within "
                f"{timeout_s:.0f}s; strays seen {strays!r:.300}"
            )
    assert not strays, f"the queue received envelope(s) outside the published MessageIds: {strays!r:.300}"
    return envelopes


@tags(
    "axis:happy-path",
    "cap:c2",
    "concern:data-plane",
    "concern:eventing",
    "concern:representation",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """PublishBatch returns one MessageId per entry, and the subscribed queue's envelope for each
    MessageId carries exactly that entry's own Message and MessageAttributes, never a body,
    attribute set, value or type that belongs to a sibling entry in the same batch.
    """
    topic_arn = _create_topic(ctx)
    queue_url, queue_arn = _create_queue(ctx, topic_arn)
    _subscribe(ctx, topic_arn, queue_arn)

    run_id = ctx.unique_name("snsq-xmix-")
    entries = {
        "amber": {
            "message": f"{run_id}-amber-body",
            "attrs": {
                "hue": {"DataType": "String", "StringValue": "amber-hue"},
                "level": {"DataType": "Number", "StringValue": "11"},
            },
        },
        "slate": {
            "message": f"{run_id}-slate-body",
            "attrs": {
                "hue": {"DataType": "String", "StringValue": "slate-hue"},
            },
        },
        "moss": {
            "message": f"{run_id}-moss-body",
            "attrs": {
                "hue": {"DataType": "String", "StringValue": "moss-hue"},
                "level": {"DataType": "Number", "StringValue": "33"},
                "tone": {"DataType": "String", "StringValue": "moss-tone"},
            },
        },
    }

    sns = ctx.client("sns")
    request = [
        {"Id": eid, "Message": body["message"], "MessageAttributes": body["attrs"]}
        for eid, body in entries.items()
    ]
    resp = sns.publish_batch(TopicArn=topic_arn, PublishBatchRequestEntries=request)
    assert resp.get("Failed", []) == [], f"PublishBatch reported Failed entries: {resp.get('Failed')!r}"
    message_ids = {e["Id"]: e["MessageId"] for e in resp["Successful"]}
    assert set(message_ids) == set(entries), (
        f"PublishBatch succeeded for {sorted(message_ids)}, expected {sorted(entries)}"
    )
    assert len(set(message_ids.values())) == len(message_ids), (
        f"PublishBatch returned a repeated MessageId across entries: {message_ids!r}"
    )

    envelopes = _collect_envelopes(ctx, queue_url, set(message_ids.values()))

    for entry_id, body in entries.items():
        mid = message_ids[entry_id]
        assert envelopes[mid].get("Message") == body["message"], (
            f"entry {entry_id!r} (MessageId {mid}) arrived with Message "
            f"{envelopes[mid].get('Message')!r}, expected {body['message']!r}"
        )
        delivered = envelopes[mid]["MessageAttributes"]
        want_keys = set(body["attrs"])
        assert set(delivered) == want_keys, (
            f"entry {entry_id!r} (MessageId {mid}) arrived with attribute keys "
            f"{sorted(delivered)!r}, expected exactly {sorted(want_keys)!r}"
        )
        for attr_name, spec in body["attrs"].items():
            got = delivered[attr_name]
            want_type = spec["DataType"]
            want_value = spec["StringValue"]
            assert got.get("Type") == want_type and got.get("Value") == want_value, (
                f"entry {entry_id!r} (MessageId {mid}) attribute {attr_name!r} arrived as "
                f"{got!r}, expected Type={want_type!r} Value={want_value!r}"
            )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
