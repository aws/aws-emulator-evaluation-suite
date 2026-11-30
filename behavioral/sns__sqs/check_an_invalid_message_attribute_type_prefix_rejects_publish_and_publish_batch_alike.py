"""an-invalid-message-attribute-type-prefix-rejects-publish-and-publish-batch-alike."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "an-invalid-message-attribute-type-prefix-rejects-publish-and-publish-batch-alike"
GROUP = "publish-validation"
SERVICES = ["sns", "sqs"]

_SCENARIO = "sns-sqs-attr-type-prefix"

# Publish and PublishBatch both raise this exact pair for an attribute whose DataType does not
# start with a recognised prefix.
_BAD_TYPE_PREFIX = (
    "ParameterValueInvalid",
    "The message attribute 'category' has an invalid message attribute type, the set of "
    "supported type prefixes is Binary, Number, and String.",
)


def _tags_kv() -> list[dict[str, str]]:
    return [{"Key": "sim2real", "Value": _SCENARIO}, {"Key": "sim2real:managed", "Value": "true"}]


def _teardown(undo, *not_found: str):
    """Cleanup wrapper where a failed delete raises; only the resource's own not-found codes pass."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _create_topic(ctx) -> str:
    """CreateTopic (tagged) and register DeleteTopic; returns the ARN."""
    sns = ctx.client("sns")
    name = ctx.unique_name("sim2real-behav-sns-sqs-dtp-t-")
    arn = sns.create_topic(Name=name, Tags=_tags_kv())["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: ctx.client("sns").delete_topic(TopicArn=arn), "NotFound"))
    return arn


def _create_queue(ctx) -> tuple[str, str]:
    """Create an SQS queue and register its deletion; returns (QueueUrl, QueueArn)."""
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-behav-sns-sqs-dtp-q-")
    url = sqs.create_queue(
        QueueName=name, tags={"sim2real": _SCENARIO, "sim2real:managed": "true"}
    )["QueueUrl"]
    ctx.on_cleanup(
        _teardown(lambda: ctx.client("sqs").delete_queue(QueueUrl=url),
                  "AWS.SimpleQueueService.NonExistentQueue")
    )
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    return url, arn


def _allow_topic_to_send(ctx, queue_url: str, queue_arn: str, topic_arn: str) -> None:
    """Grant exactly this topic SendMessage on the queue via a resource policy."""
    sqs = ctx.client("sqs")
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "sns.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}},
        }],
    }
    sqs.set_queue_attributes(QueueUrl=queue_url, Attributes={"Policy": json.dumps(policy)})


def _subscribe_raw_and_confirm(ctx, topic_arn: str, queue_arn: str, *, timeout_s: float = 60.0) -> str:
    """Subscribe the queue with raw delivery and poll until it leaves PendingConfirmation."""
    sns = ctx.client("sns")
    sub_arn = sns.subscribe(
        TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn,
        Attributes={"RawMessageDelivery": "true"}, ReturnSubscriptionArn=True,
    )["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: ctx.client("sns").unsubscribe(SubscriptionArn=sub_arn), "NotFound"))
    deadline = time.monotonic() + timeout_s
    pending = None
    while time.monotonic() < deadline:
        pending = sns.get_subscription_attributes(
            SubscriptionArn=sub_arn)["Attributes"].get("PendingConfirmation")
        if pending == "false":
            return sub_arn
        time.sleep(1.0)
    raise AssertionError(f"subscription stayed PendingConfirmation={pending!r} after {timeout_s}s")


def _expect_error(fn, code: str, message: str) -> None:
    """Call fn(); raise on an unexpected success, else assert the exact (code, message)."""
    try:
        result = fn()
    except ClientError as exc:
        error = exc.response.get("Error", {})
    else:
        raise AssertionError(f"expected {code} ({message!r}), but the call SUCCEEDED: {result!r}")
    assert error.get("Code") == code, f"expected error code {code!r}, got {error!r}"
    assert error.get("Message") == message, f"expected message {message!r}, got {error.get('Message')!r}"


def _await_bodies(sqs, queue_url: str, wanted: set[str], forbidden: set[str], *,
                   timeout_s: float) -> None:
    """Drain until every `wanted` body has arrived; raise at once on any `forbidden` body."""
    seen: set[str] = set()
    deadline = time.monotonic() + timeout_s
    while not wanted <= seen:
        resp = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=5)
        for msg in resp.get("Messages", []):
            sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=msg["ReceiptHandle"])
            body = msg.get("Body", "")
            assert body not in forbidden, (
                f"a message from a refused Publish or PublishBatch call arrived at the queue "
                f"({body!r}); nothing from a refused call may be delivered"
            )
            if body in wanted:
                seen.add(body)
        if not wanted <= seen and time.monotonic() >= deadline:
            raise AssertionError(f"{sorted(wanted - seen)!r} never arrived within {timeout_s}s")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Publish and PublishBatch refuse an attribute whose DataType prefix is unrecognised with
    the same ParameterValueInvalid message; a refused batch entry fails the whole call, while a
    legal String.custom attribute is accepted and its batch alone reaches the queue.
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    topic_arn = _create_topic(ctx)
    queue_url, queue_arn = _create_queue(ctx)
    _allow_topic_to_send(ctx, queue_url, queue_arn, topic_arn)
    _subscribe_raw_and_confirm(ctx, topic_arn, queue_arn)

    run_id = ctx.unique_name("sim2real-behav-sns-sqs-dtp-run-")
    bad_attrs = {"category": {"DataType": "Strin", "StringValue": "promo"}}

    rejected_solo = f"{run_id}-solo-bad"
    _expect_error(
        lambda: sns.publish(TopicArn=topic_arn, Message=rejected_solo,
                             MessageAttributes=bad_attrs),
        *_BAD_TYPE_PREFIX,
    )

    rejected_a = f"{run_id}-batch1-a"
    rejected_bad = f"{run_id}-batch1-bad"
    rejected_c = f"{run_id}-batch1-c"
    _expect_error(
        lambda: sns.publish_batch(
            TopicArn=topic_arn,
            PublishBatchRequestEntries=[
                {"Id": "a", "Message": rejected_a},
                {"Id": "b", "Message": rejected_bad, "MessageAttributes": bad_attrs},
                {"Id": "c", "Message": rejected_c},
            ],
        ),
        *_BAD_TYPE_PREFIX,
    )

    accepted_a = f"{run_id}-batch2-a"
    accepted_custom = f"{run_id}-batch2-custom"
    accepted_c = f"{run_id}-batch2-c"
    resp = sns.publish_batch(
        TopicArn=topic_arn,
        PublishBatchRequestEntries=[
            {"Id": "a", "Message": accepted_a},
            {"Id": "custom", "Message": accepted_custom, "MessageAttributes": {
                "category": {"DataType": "String.custom", "StringValue": "promo"}}},
            {"Id": "c", "Message": accepted_c},
        ],
    )
    successful_ids = {e["Id"] for e in resp.get("Successful", [])}
    assert successful_ids == {"a", "custom", "c"}, (
        f"expected all three entries with the legal String.custom attribute accepted, "
        f"got Successful={resp.get('Successful')!r} Failed={resp.get('Failed')!r}"
    )
    assert not resp.get("Failed"), f"expected no Failed entries, got {resp.get('Failed')!r}"

    _await_bodies(
        sqs, queue_url,
        wanted={accepted_a, accepted_custom, accepted_c},
        forbidden={rejected_solo, rejected_a, rejected_bad, rejected_c},
        timeout_s=90.0,
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
