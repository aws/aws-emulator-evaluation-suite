"""send-bulk-email-malformed-replacement-data-entry-rejected-beside-sent-entry."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-bulk-email-malformed-replacement-data-entry-rejected-beside-sent-entry"
GROUP = "sending"
SERVICES = ["sesv2"]

_RECIPIENT = "success@simulator.amazonses.com"
_ZONE_MARK = {"Key": "sim2real-infra-dns-baseline", "Value": "true"}
_ENTRY_TAG = "bulk-entry"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _sending_domain(ctx, route53, sesv2) -> str:
    """Apex of the public hosted zone carrying the baseline mark, verified for sending in SES."""
    for page in route53.get_paginator("list_hosted_zones").paginate():
        for zone in page["HostedZones"]:
            if zone["Config"].get("PrivateZone"):
                continue
            zone_id = zone["Id"].rsplit("/", 1)[-1]
            marks = route53.list_tags_for_resource(ResourceType="hostedzone", ResourceId=zone_id)
            if _ZONE_MARK in marks["ResourceTagSet"]["Tags"]:
                apex = zone["Name"].rstrip(".")
                status = sesv2.get_email_identity(EmailIdentity=apex)["VerifiedForSendingStatus"]
                assert status is True, f"domain {apex!r} is not verified for sending: {status!r}"
                return apex
    raise AssertionError("no public hosted zone carries the baseline mark: no verified sending domain")


def _send_event_sink(ctx, sesv2, sns, sqs) -> tuple[str, str]:
    """A configuration set publishing SEND events through its own topic into its own queue."""
    name = ctx.unique_name("sim2real-bulkpart-")
    topic_arn = sns.create_topic(Name=name, Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))
    sns.set_topic_attributes(
        TopicArn=topic_arn,
        AttributeName="Policy",
        AttributeValue=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "ses.amazonaws.com"},
                "Action": "sns:Publish",
                "Resource": topic_arn,
                "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
            }],
        }),
    )
    queue_url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(
        lambda: sqs.delete_queue(QueueUrl=queue_url),
        "AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist",
    ))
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
    sub_arn = sns.subscribe(
        TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn,
        Attributes={"RawMessageDelivery": "true"}, ReturnSubscriptionArn=True,
    )["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=sub_arn), "NotFound"))
    sesv2.create_configuration_set(
        ConfigurationSetName=name, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )
    ctx.on_cleanup(_teardown(
        lambda: sesv2.delete_configuration_set(ConfigurationSetName=name), "NotFoundException"
    ))
    sesv2.create_configuration_set_event_destination(
        ConfigurationSetName=name,
        EventDestinationName="send-events",
        EventDestination={
            "Enabled": True,
            "MatchingEventTypes": ["SEND"],
            "SnsDestination": {"TopicArn": topic_arn},
        },
    )
    return name, queue_url


def _drain(sqs, queue_url) -> list[dict]:
    """The SES events now readable from the queue, each deleted once read."""
    events = []
    for msg in sqs.receive_message(
        QueueUrl=queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=2
    ).get("Messages", []):
        sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=msg["ReceiptHandle"])
        # SES also publishes a plain-text notice when it validates the topic.
        try:
            body = json.loads(msg["Body"])
        except ValueError:
            continue
        if isinstance(body, dict) and "mail" in body:
            events.append(body)
    return events


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
    "requires:dns-baseline",
)
def run(ctx) -> None:
    """SendBulkEmail refuses only the entry whose ReplacementTemplateData is not JSON, in that entry's
    own result slot, while the entry before it is sent: the one SEND event published carries the
    sent entry's own tag and MessageId, and none carries the refused entry's tag.

    Reference: https://docs.aws.amazon.com/ses/latest/APIReference-V2/API_SendBulkEmail.html
    Reference: https://docs.aws.amazon.com/ses/latest/dg/monitor-using-event-publishing.html
    """
    route53 = ctx.client("route53")
    sesv2 = ctx.client("sesv2")
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    domain = _sending_domain(ctx, route53, sesv2)
    sender = f"{ctx.unique_name('sim2real-bulkpart-')}@{domain}"
    config_set, queue_url = _send_event_sink(ctx, sesv2, sns, sqs)

    answer = sesv2.send_bulk_email(
        FromEmailAddress=sender,
        ConfigurationSetName=config_set,
        DefaultContent={"Template": {
            "TemplateContent": {"Subject": "Entry {{slot}}", "Text": "slot={{slot}}"},
            "TemplateData": json.dumps({"slot": "default"}),
        }},
        BulkEmailEntries=[
            {
                "Destination": {"ToAddresses": [_RECIPIENT]},
                "ReplacementTags": [{"Name": _ENTRY_TAG, "Value": "sent"}],
                "ReplacementEmailContent": {
                    "ReplacementTemplate": {"ReplacementTemplateData": json.dumps({"slot": "one"})}
                },
            },
            {
                "Destination": {"ToAddresses": [_RECIPIENT]},
                "ReplacementTags": [{"Name": _ENTRY_TAG, "Value": "refused"}],
                "ReplacementEmailContent": {
                    "ReplacementTemplate": {"ReplacementTemplateData": '{"slot": "two"'}
                },
            },
        ],
    )
    results = answer["BulkEmailEntryResults"]
    assert len(results) == 2, f"expected one result per entry (2), got {len(results)}: {results!r}"
    sent, refused = results
    assert (refused["Status"], refused.get("Error")) == (
        "INVALID_PARAMETER", "The template data is invalid"
    ), f"the second entry's slot must hold its refusal, got {refused!r}"
    assert not refused.get("MessageId"), f"a refused entry carries no MessageId, got {refused!r}"
    assert sent["Status"] == "SUCCESS", f"the first entry must be sent, got {sent!r}"
    message_id = sent.get("MessageId")
    assert isinstance(message_id, str) and len(message_id) > 20, (
        f"the sent entry's MessageId must be an SES message id, got {message_id!r}"
    )

    # The refused entry has no MessageId and SES exposes no read of a message or its events, so no
    # structural barrier or not-found read can bound its absence: the twin entry sent in the same
    # request is the control, and its SEND latency L sets a window of at least 3L.
    started = time.monotonic()
    events: list[dict] = []
    deadline = started + 180
    while not any(e["mail"]["messageId"] == message_id for e in events):
        assert time.monotonic() < deadline, (
            f"no SEND event for the sent entry within 180 s; events seen: {events!r}"
        )
        events.extend(_drain(sqs, queue_url))
    latency = time.monotonic() - started
    window_end = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < window_end:
        events.extend(_drain(sqs, queue_url))
    # Every event read was deleted, so the queue itself must also hold nothing more.
    waiting = sqs.get_queue_attributes(
        QueueUrl=queue_url, AttributeNames=["ApproximateNumberOfMessages"]
    )["Attributes"]["ApproximateNumberOfMessages"]
    assert waiting == "0", f"the event queue still holds unread events after the window: {waiting!r}"

    # Delivery to the queue is at least once, so events are compared as a set.
    by_tag = {
        (tuple(e["mail"].get("tags", {}).get(_ENTRY_TAG, [])), e["mail"]["messageId"])
        for e in events
    }
    assert by_tag == {(("sent",), message_id)}, (
        f"only the sent entry's SEND event, tagged 'sent' and carrying its slot's MessageId, was "
        f"expected; got (tag, messageId) pairs {sorted(by_tag)!r}"
    )
    destination = {tuple(e["mail"]["destination"]) for e in events}
    assert destination == {(_RECIPIENT,)}, (
        f"the SEND event must address the sent entry's own recipient, got {destination!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
