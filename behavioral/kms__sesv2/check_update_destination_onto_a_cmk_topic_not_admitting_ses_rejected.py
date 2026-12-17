"""update-destination-onto-a-cmk-topic-not-admitting-ses-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-destination-onto-a-cmk-topic-not-admitting-ses-rejected"
GROUP = "configuration-set-encrypted-topic"
SERVICES = ["kms", "sesv2"]

_DEST = "moved-dest"
_SETUP_MESSAGE = "Successfully validated SNS topic for Amazon SES event publishing."
_TAG = {"Key": "sim2real", "Value": CHECK}
# Bounds each wait on a propagating policy or an arriving notification.
_WAIT_S = 120.0


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(
        "SES accepted an SNS event destination whose topic key does not let ses.amazonaws.com "
        "generate a data key; SES must refuse a topic it cannot publish to"
    )


def _kms_refusal(topic_arn: str) -> tuple[str, str]:
    return (
        "BadRequestException",
        f"Access denied to KMS key for SNS topic <{topic_arn}>. Verify the KMS key policy grants "
        f"Amazon SES the kms:GenerateDataKey and kms:Decrypt permissions.",
    )


def _deadline(ctx) -> float:
    left = ctx.time_left()
    cap = _WAIT_S if left is None else max(5.0, min(_WAIT_S, left - 60.0))
    return time.monotonic() + cap


def _root_statement(account: str) -> dict:
    return {
        "Sid": "AccountAdministers",
        "Effect": "Allow",
        "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
        "Action": "kms:*",
        "Resource": "*",
    }


def _ses_statement(source_account: str) -> dict:
    return {
        "Sid": "SesPublishesToEncryptedTopic",
        "Effect": "Allow",
        "Principal": {"Service": "ses.amazonaws.com"},
        "Action": ["kms:GenerateDataKey*", "kms:Decrypt"],
        "Resource": "*",
        "Condition": {"StringEquals": {"aws:SourceAccount": source_account}},
    }


def _key_policy(*statements: dict) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": list(statements)})


def _create_key(ctx, kms, policy: str) -> tuple[str, str]:
    """A customer managed key whose deletion is scheduled last, after every topic using it."""
    key = kms.create_key(
        Description=f"sim2real {CHECK}",
        Policy=policy,
        Tags=[{"TagKey": _TAG["Key"], "TagValue": _TAG["Value"]}],
    )["KeyMetadata"]
    key_id, key_arn = key["KeyId"], key["Arn"]
    ctx.on_cleanup(lambda k=key_id: _schedule_key_deletion(kms, k))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:kms:{re.escape(ctx.region)}:{ctx.account}:key/{re.escape(key_id)}",
        key_arn,
    ), f"CreateKey returned ARN {key_arn!r}, not a key ARN in this account and Region"
    return key_id, key_arn


def _schedule_key_deletion(kms, key_id: str) -> None:
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "NotFoundException":
            return
        state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
        if code == "KMSInvalidStateException" and state == "PendingDeletion":
            return
        raise


def _delete_topic(sns, arn: str) -> None:
    """Delete the topic and wait until SNS reports it gone, so the key outlives every use."""
    sns.delete_topic(TopicArn=arn)
    end = time.monotonic() + 60.0
    while True:
        try:
            sns.get_topic_attributes(TopicArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFound":
                return
            raise
        if time.monotonic() > end:
            raise AssertionError(f"topic {arn} still answers GetTopicAttributes 60s after delete")
        time.sleep(2.0)


def _topic_feeding_queue(ctx, attributes: dict) -> tuple[str, str]:
    """``(topic_arn, queue_url)``: a topic SES may publish to, subscribed by its own queue."""
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    queue_url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-xsvc-sesenc-"), tags={_TAG["Key"]: _TAG["Value"]}
    )["QueueUrl"]
    ctx.on_cleanup(
        _teardown(lambda u=queue_url: sqs.delete_queue(QueueUrl=u),
                  "AWS.SimpleQueueService.NonExistentQueue")
    )
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]
    topic_arn = sns.create_topic(
        Name=ctx.unique_name("sim2real-xsvc-sesenc-"), Attributes=attributes, Tags=[_TAG]
    )["TopicArn"]
    ctx.on_cleanup(_teardown(lambda t=topic_arn: _delete_topic(sns, t), "NotFound"))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:sns:{re.escape(ctx.region)}:{ctx.account}:sim2real-xsvc-sesenc-[\w-]+",
        topic_arn,
    ), f"CreateTopic returned ARN {topic_arn!r}, not a topic ARN in this account and Region"
    sns.set_topic_attributes(
        TopicArn=topic_arn,
        AttributeName="Policy",
        AttributeValue=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "ses.amazonaws.com"},
                "Action": "SNS:Publish",
                "Resource": topic_arn,
                "Condition": {"StringEquals": {"AWS:SourceAccount": ctx.account}},
            }],
        }),
    )
    sqs.set_queue_attributes(
        QueueUrl=queue_url,
        Attributes={"Policy": json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "sns.amazonaws.com"},
                "Action": "sqs:SendMessage",
                "Resource": queue_arn,
                "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}},
            }],
        })},
    )
    sub_arn = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn,
                            ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda s=sub_arn: sns.unsubscribe(SubscriptionArn=s), "NotFound"))
    return topic_arn, queue_url


def _create_configuration_set(ctx, sesv2) -> str:
    name = ctx.unique_name("sim2real-xsvc-sesenc-")
    sesv2.create_configuration_set(ConfigurationSetName=name, Tags=[_TAG])
    ctx.on_cleanup(
        _teardown(lambda c=name: sesv2.delete_configuration_set(ConfigurationSetName=c),
                  "NotFoundException")
    )
    return name


def _destination(topic_arn: str) -> dict:
    return {
        "Enabled": True,
        "MatchingEventTypes": ["SEND", "DELIVERY"],
        "SnsDestination": {"TopicArn": topic_arn},
    }


def _destinations(sesv2, config_set: str) -> dict:
    out = sesv2.get_configuration_set_event_destinations(ConfigurationSetName=config_set)
    return {d["Name"]: d for d in out.get("EventDestinations", [])}


def _accepted_once_propagated(ctx, call, refusal: tuple[str, str]) -> None:
    """Retry ``call`` while SES still answers ``refusal``, bounded: a policy change propagates."""
    end = _deadline(ctx)
    attempt = 0
    while True:
        attempt += 1
        try:
            call()
            return
        except ClientError as exc:
            err = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
            if err != refusal or attempt >= 10 or time.monotonic() > end:
                raise
        time.sleep(min(2.0 * attempt, 10.0))


def _setup_notifications(ctx, sqs, queue_url: str, topic_arn: str) -> None:
    """Wait for SES's setup notification at the subscribed queue and assert it is the only one."""
    end = _deadline(ctx)
    seen: list[dict] = []
    while not seen and time.monotonic() < end:
        got = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
        for msg in got.get("Messages", []):
            seen.append(json.loads(msg["Body"]))
            sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=msg["ReceiptHandle"])
    assert seen, f"no SES setup notification reached the queue subscribed to {topic_arn}"
    topics = {str(b.get("TopicArn")) for b in seen}
    assert topics == {topic_arn}, f"notifications came from {sorted(topics)}, expected {topic_arn!r}"
    messages = {str(b.get("Message")) for b in seen}
    assert messages == {_SETUP_MESSAGE}, (
        f"the topic delivered messages {sorted(messages)!r}; expected only {_SETUP_MESSAGE!r}"
    )


@tags(
    "axis:rejection", "cap:c7", "concern:eventing", "concern:negative-classes", "dp:api",
    "plane:control", "plane:data",
)
def run(ctx) -> None:
    """UpdateConfigurationSetEventDestination refuses to move a working SNS destination onto a
    topic whose customer managed key does not admit SES, keeps the old topic, and accepts the
    identical update once the key policy does, publishing its setup notification to the new topic.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/sns-key-management.html
    Reference: https://docs.aws.amazon.com/ses/latest/dg/event-publishing-add-event-destination-sns.html
    """
    kms = ctx.client("kms")
    sqs = ctx.client("sqs")
    sesv2 = ctx.client("sesv2")

    key_id, key_arn = _create_key(ctx, kms, _key_policy(_root_statement(ctx.account)))
    plain_topic, plain_queue = _topic_feeding_queue(ctx, {})
    encrypted_topic, encrypted_queue = _topic_feeding_queue(ctx, {"KmsMasterKeyId": key_arn})
    config_set = _create_configuration_set(ctx, sesv2)

    # Positive control: an unencrypted topic is accepted and receives the setup notification.
    sesv2.create_configuration_set_event_destination(
        ConfigurationSetName=config_set,
        EventDestinationName=_DEST,
        EventDestination=_destination(plain_topic),
    )
    _setup_notifications(ctx, sqs, plain_queue, plain_topic)

    def move_destination():
        sesv2.update_configuration_set_event_destination(
            ConfigurationSetName=config_set,
            EventDestinationName=_DEST,
            EventDestination=_destination(encrypted_topic),
        )

    refusal = _kms_refusal(encrypted_topic)
    got = _refusal(move_destination)
    assert got == refusal, (
        f"moving the destination onto a topic under a key that does not admit SES returned "
        f"{got!r}; expected {refusal!r}"
    )
    kept = _destinations(sesv2, config_set)
    assert kept[_DEST]["SnsDestination"]["TopicArn"] == plain_topic, (
        f"after the refused update SES reports TopicArn "
        f"{kept[_DEST]['SnsDestination']['TopicArn']!r}, expected the original {plain_topic!r}"
    )

    # The one change: the key policy now lets SES generate and decrypt data keys.
    kms.put_key_policy(
        KeyId=key_id,
        PolicyName="default",
        Policy=_key_policy(_root_statement(ctx.account), _ses_statement(ctx.account)),
    )
    _accepted_once_propagated(ctx, move_destination, refusal)

    moved = _destinations(sesv2, config_set)
    assert moved[_DEST]["SnsDestination"]["TopicArn"] == encrypted_topic, (
        f"after the accepted update SES reports TopicArn "
        f"{moved[_DEST]['SnsDestination']['TopicArn']!r}, expected {encrypted_topic!r}"
    )
    _setup_notifications(ctx, sqs, encrypted_queue, encrypted_topic)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
