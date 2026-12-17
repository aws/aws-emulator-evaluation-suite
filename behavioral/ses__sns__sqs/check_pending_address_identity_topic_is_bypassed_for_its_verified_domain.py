"""pending-address-identity-topic-is-bypassed-for-its-verified-domain."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pending-address-identity-topic-is-bypassed-for-its-verified-domain"
GROUP = "notifications"
SERVICES = ["ses", "sns", "sqs"]

_ZONE_TAG = {"Key": "sim2real-infra-dns-baseline", "Value": "true"}
_RECIPIENT = "success@simulator.amazonses.com"


def _gone_ok(undo, *codes):
    """Cleanup that tolerates only the resource's own not-found codes."""

    def _go():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return _go


def _sending_domain(route53, ses):
    """Apex of the public zone tagged as the account's DNS baseline, verified in SES."""
    for page in route53.get_paginator("list_hosted_zones").paginate():
        for zone in page["HostedZones"]:
            if zone["Config"].get("PrivateZone"):
                continue
            zone_id = zone["Id"].rsplit("/", 1)[-1]
            found = route53.list_tags_for_resource(ResourceType="hostedzone", ResourceId=zone_id)
            if _ZONE_TAG not in found["ResourceTagSet"]["Tags"]:
                continue
            apex = zone["Name"].rstrip(".")
            status = ses.get_identity_verification_attributes(Identities=[apex])[
                "VerificationAttributes"
            ].get(apex, {}).get("VerificationStatus")
            assert status == "Success", f"baseline domain is not verified for sending: {status!r}"
            return apex
    raise AssertionError(
        "no public hosted zone carries the DNS baseline tag, so there is no verified domain "
        "to send from"
    )


def _wired_topic(ctx, sns, sqs, label):
    """A topic SES may publish to, fanned out raw to a queue of its own; returns (topic, queue url)."""
    name = ctx.unique_name(f"sim2real-xsvc-{label}-")
    topic = sns.create_topic(Name=name, Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_gone_ok(lambda a=topic: sns.delete_topic(TopicArn=a), "NotFound"))
    assert re.fullmatch(
        rf"arn:[\w-]+:sns:{re.escape(ctx.region)}:{ctx.account}:{re.escape(name)}", topic
    ), f"CreateTopic returned an ARN of unexpected form: {topic!r}"
    sns.set_topic_attributes(TopicArn=topic, AttributeName="Policy", AttributeValue=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "ses.amazonaws.com"},
            "Action": "sns:Publish",
            "Resource": topic,
            "Condition": {"StringEquals": {"AWS:SourceAccount": ctx.account}},
        }],
    }))
    url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_gone_ok(
        lambda u=url: sqs.delete_queue(QueueUrl=u), "AWS.SimpleQueueService.NonExistentQueue"
    ))
    assert re.fullmatch(rf"https?://[^/]+/{ctx.account}/{re.escape(name)}", url), (
        f"CreateQueue returned a QueueUrl of unexpected form: {url!r}"
    )
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    assert re.fullmatch(
        rf"arn:[\w-]+:sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(name)}", arn
    ), f"GetQueueAttributes returned a QueueArn of unexpected form: {arn!r}"
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "sns.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": topic}},
        }],
    })})
    sub = sns.subscribe(
        TopicArn=topic, Protocol="sqs", Endpoint=arn,
        Attributes={"RawMessageDelivery": "true"}, ReturnSubscriptionArn=True,
    )["SubscriptionArn"]
    ctx.on_cleanup(_gone_ok(lambda s=sub: sns.unsubscribe(SubscriptionArn=s), "NotFound"))
    return topic, url


def _drain(sqs, url):
    """One short receive, every message deleted; the raw bodies received."""
    out = []
    for msg in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1).get(
        "Messages", []
    ):
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
        out.append(msg["Body"])
    return out


def _about(bodies, message_id):
    """The JSON notifications among ``bodies`` whose mail is ``message_id``.

    SES also publishes plain-text setup notices to a topic it is given; those name no mail.
    """
    out = []
    for raw in bodies:
        try:
            body = json.loads(raw)
        except ValueError:
            continue
        if isinstance(body, dict) and body.get("mail", {}).get("messageId") == message_id:
            out.append(body)
    return out


@tags(
    "axis:negative-delivery",
    "cap:c1",
    "concern:data-plane",
    "concern:eventing",
    "plane:data",
    "dp:api",
    "requires:dns-baseline",
)
def run(ctx) -> None:
    """A pending address identity's send goes out under its verified domain: the domain is the
    mail's sourceArn, the address's Delivery topic gets SES's setup notice but not the send's
    notification, and a configuration set destination on the same send gets its event.

    Reference: https://docs.aws.amazon.com/ses/latest/dg/configure-sns-notifications.html
    Reference: https://docs.aws.amazon.com/ses/latest/dg/event-publishing-retrieving-sns-contents.html
    """
    ses = ctx.client("ses")
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    domain = _sending_domain(ctx.client("route53"), ses)

    sender = f"{ctx.unique_name('sim2real-xsvc-pend-').lower()}@{domain}"
    ses.verify_email_identity(EmailAddress=sender)
    ctx.on_cleanup(lambda s=sender: ses.delete_identity(Identity=s))
    status = ses.get_identity_verification_attributes(Identities=[sender])[
        "VerificationAttributes"
    ][sender]["VerificationStatus"]
    assert status == "Pending", f"a never-confirmed address identity reads {status!r}, not Pending"

    identity_topic, identity_queue = _wired_topic(ctx, sns, sqs, "idn")
    event_topic, event_queue = _wired_topic(ctx, sns, sqs, "evt")

    ses.set_identity_notification_topic(
        Identity=sender, NotificationType="Delivery", SnsTopic=identity_topic
    )
    stored = ses.get_identity_notification_attributes(Identities=[sender])[
        "NotificationAttributes"
    ][sender]
    assert stored.get("DeliveryTopic") == identity_topic, (
        f"the address identity did not keep its Delivery topic: {stored!r}"
    )

    # Control on the identity wiring: SES publishes a setup notice to a topic it is given.
    started = time.monotonic()
    notices = []
    while not notices:
        notices = _drain(sqs, identity_queue)
        if not notices and time.monotonic() - started > 240:
            raise AssertionError("SES published no setup notice to the identity's topic in 240s")
    assert len(notices) == 1, f"expected one setup notice on the identity's topic: {notices!r}"
    notice = json.loads(notices[0])
    assert notice["notificationType"] == "AmazonSnsSubscriptionSucceeded", f"notice: {notice!r}"
    for part in (f"'{identity_topic}'", "'Delivery'", f"'{sender}'"):
        assert part in notice["message"], f"the setup notice does not name {part}: {notice!r}"

    config_set = ctx.unique_name("sim2real-xsvc-pend-")
    ses.create_configuration_set(ConfigurationSet={"Name": config_set})
    ctx.on_cleanup(_gone_ok(
        lambda c=config_set: ses.delete_configuration_set(ConfigurationSetName=c),
        "ConfigurationSetDoesNotExist",
    ))
    ses.create_configuration_set_event_destination(
        ConfigurationSetName=config_set,
        EventDestination={
            "Name": "delivery-to-sns",
            "Enabled": True,
            "MatchingEventTypes": ["delivery"],
            "SNSDestination": {"TopicARN": event_topic},
        },
    )

    message_id = ses.send_email(
        Source=sender,
        Destination={"ToAddresses": [_RECIPIENT]},
        Message={
            "Subject": {"Data": ctx.unique_name("sim2real-pend-")},
            "Body": {"Text": {"Data": "delivery notification routing"}},
        },
        ConfigurationSetName=config_set,
    )["MessageId"]
    assert re.fullmatch(r"[0-9a-f]{16}-[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}-[0-9a-f]{6}", message_id), (
        f"SendEmail returned a MessageId of unexpected form: {message_id!r}"
    )

    # The configuration set destination sees the same send: it is the barrier for the absence.
    started = time.monotonic()
    event = None
    while event is None:
        for body in _about(_drain(sqs, event_queue), message_id):
            event = body
        if event is None and time.monotonic() - started > 240:
            raise AssertionError("the configuration set destination got no delivery event in 240s")
    latency = time.monotonic() - started

    domain_arn = f"arn:{identity_topic.split(':')[1]}:ses:{ctx.region}:{ctx.account}:identity/{domain}"
    assert event["eventType"] == "Delivery", f"configuration set event: {event!r}"
    assert event["mail"]["source"] == sender, f"mail.source was {event['mail']['source']!r}"
    assert event["mail"]["sourceArn"] == domain_arn, (
        f"the send was attributed to {event['mail']['sourceArn']!r}, not the verified domain "
        f"identity {domain_arn!r}"
    )

    window = max(10.0, 3 * latency)
    stray = []
    deadline = time.monotonic() + window
    while time.monotonic() < deadline:
        stray.extend(_drain(sqs, identity_queue))
    assert stray == [], (
        f"the pending address identity's Delivery topic published {len(stray)} message(s) "
        f"within {window:.0f}s: {stray!r}"
    )
    depth = sqs.get_queue_attributes(
        QueueUrl=identity_queue,
        AttributeNames=["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"],
    )["Attributes"]
    assert depth == {
        "ApproximateNumberOfMessages": "0", "ApproximateNumberOfMessagesNotVisible": "0"
    }, f"the identity's queue still holds messages after the window: {depth!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
