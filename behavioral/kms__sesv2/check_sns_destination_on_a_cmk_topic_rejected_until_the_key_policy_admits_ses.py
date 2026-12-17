"""sns-destination-on-a-cmk-topic-rejected-until-the-key-policy-admits-ses."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sns-destination-on-a-cmk-topic-rejected-until-the-key-policy-admits-ses"
GROUP = "configuration-set-encrypted-topic"
SERVICES = ["kms", "sesv2"]

_DEST = "encrypted-topic-dest"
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
        "CreateConfigurationSetEventDestination was accepted for a topic whose KMS key does not "
        "let ses.amazonaws.com generate a data key; SES must refuse a topic it cannot publish to"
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


def _ses_statement(account: str) -> dict:
    return {
        "Sid": "SesPublishesToEncryptedTopic",
        "Effect": "Allow",
        "Principal": {"Service": "ses.amazonaws.com"},
        "Action": ["kms:GenerateDataKey*", "kms:Decrypt"],
        "Resource": "*",
        "Condition": {"StringEquals": {"aws:SourceAccount": account}},
    }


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


def _destinations(sesv2, config_set: str) -> dict:
    out = sesv2.get_configuration_set_event_destinations(ConfigurationSetName=config_set)
    return {d["Name"]: d for d in out.get("EventDestinations", [])}


def _drain(sqs, url: str) -> list[dict]:
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
    bodies = []
    for msg in got.get("Messages", []):
        bodies.append(json.loads(msg["Body"]))
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return bodies


@tags(
    "axis:rejection", "cap:c7", "concern:eventing", "concern:negative-classes", "dp:api",
    "plane:control", "plane:data",
)
def run(ctx) -> None:
    """SES refuses an SNS event destination whose topic is encrypted under a customer managed key
    that does not admit ses.amazonaws.com, and accepts the identical call once the key policy
    does, publishing its setup notification through the encrypted topic to a subscriber.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/sns-key-management.html
    Reference: https://docs.aws.amazon.com/ses/latest/dg/event-publishing-add-event-destination-sns.html
    """
    kms = ctx.client("kms")
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    sesv2 = ctx.client("sesv2")
    account = ctx.account

    key = kms.create_key(
        Description=f"sim2real {CHECK}",
        Policy=json.dumps({"Version": "2012-10-17", "Statement": [_root_statement(account)]}),
        Tags=[{"TagKey": _TAG["Key"], "TagValue": _TAG["Value"]}],
    )["KeyMetadata"]
    key_id, key_arn = key["KeyId"], key["Arn"]
    ctx.on_cleanup(lambda k=key_id: _schedule_key_deletion(kms, k))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:kms:{re.escape(ctx.region)}:{account}:key/{re.escape(key_id)}", key_arn
    ), f"CreateKey returned ARN {key_arn!r}, not a key ARN in this account and Region"

    queue_url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-xsvc-encdest-"), tags={_TAG["Key"]: _TAG["Value"]}
    )["QueueUrl"]
    ctx.on_cleanup(
        _teardown(lambda u=queue_url: sqs.delete_queue(QueueUrl=u),
                  "AWS.SimpleQueueService.NonExistentQueue")
    )
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]

    topic_name = ctx.unique_name("sim2real-xsvc-encdest-")
    topic_arn = sns.create_topic(
        Name=topic_name,
        Attributes={"KmsMasterKeyId": key_arn},
        Tags=[_TAG],
    )["TopicArn"]
    ctx.on_cleanup(_teardown(lambda t=topic_arn: _delete_topic(sns, t), "NotFound"))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:sns:{re.escape(ctx.region)}:{account}:{re.escape(topic_name)}", topic_arn
    ), f"CreateTopic returned ARN {topic_arn!r}, not the named topic in this account and Region"
    assert sns.get_topic_attributes(TopicArn=topic_arn)["Attributes"]["KmsMasterKeyId"] == key_arn, (
        "SNS does not report the customer managed key the topic was created with"
    )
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
                "Condition": {"StringEquals": {"AWS:SourceAccount": account}},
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

    config_set = ctx.unique_name("sim2real-xsvc-encdest-")
    sesv2.create_configuration_set(ConfigurationSetName=config_set, Tags=[_TAG])
    ctx.on_cleanup(
        _teardown(lambda c=config_set: sesv2.delete_configuration_set(ConfigurationSetName=c),
                  "NotFoundException")
    )

    def create_destination():
        return sesv2.create_configuration_set_event_destination(
            ConfigurationSetName=config_set,
            EventDestinationName=_DEST,
            EventDestination={
                "Enabled": True,
                "MatchingEventTypes": ["SEND", "DELIVERY"],
                "SnsDestination": {"TopicArn": topic_arn},
            },
        )

    code, message = _refusal(create_destination)
    expected = (
        f"Access denied to KMS key for SNS topic <{topic_arn}>. Verify the KMS key policy grants "
        f"Amazon SES the kms:GenerateDataKey and kms:Decrypt permissions."
    )
    assert (code, message) == ("BadRequestException", expected), (
        f"an event destination on a topic under a key that does not admit SES returned "
        f"{(code, message)!r}; expected {('BadRequestException', expected)!r}"
    )
    refused = _destinations(sesv2, config_set)
    assert _DEST not in refused, f"the refused call still created {_DEST!r}: {sorted(refused)}"

    # The one change: the key policy now lets SES generate and decrypt data keys.
    kms.put_key_policy(
        KeyId=key_id,
        PolicyName="default",
        Policy=json.dumps({
            "Version": "2012-10-17",
            "Statement": [_root_statement(account), _ses_statement(account)],
        }),
    )
    # A key policy change is eventually consistent: retry the identical call, bounded.
    end = _deadline(ctx)
    attempt = 0
    while True:
        attempt += 1
        try:
            create_destination()
            break
        except ClientError as exc:
            err = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
            if err != ("BadRequestException", expected) or attempt >= 10 or time.monotonic() > end:
                raise
        time.sleep(min(2.0 * attempt, 10.0))

    listed = _destinations(sesv2, config_set)
    assert _DEST in listed, f"accepted destination {_DEST!r} is not listed: {sorted(listed)}"
    assert listed[_DEST]["SnsDestination"]["TopicArn"] == topic_arn, (
        f"SES reports TopicArn {listed[_DEST]['SnsDestination']['TopicArn']!r}, "
        f"expected {topic_arn!r}"
    )

    end = _deadline(ctx)
    seen: list[dict] = []
    while True:
        seen.extend(_drain(sqs, queue_url))
        if seen or time.monotonic() > end:
            break
    assert seen, "no SES setup notification reached the queue subscribed to the encrypted topic"
    assert {b.get("TopicArn") for b in seen} == {topic_arn}, (
        f"notifications came from topics {sorted({str(b.get('TopicArn')) for b in seen})}, "
        f"expected only {topic_arn!r}"
    )
    messages = {b.get("Message") for b in seen}
    assert messages == {_SETUP_MESSAGE}, (
        f"the encrypted topic delivered messages {sorted(map(str, messages))!r}; "
        f"expected only {_SETUP_MESSAGE!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
