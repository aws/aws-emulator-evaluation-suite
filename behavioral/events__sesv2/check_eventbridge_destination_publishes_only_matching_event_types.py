"""eventbridge-destination-publishes-only-matching-event-types."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "eventbridge-destination-publishes-only-matching-event-types"
GROUP = "configuration-set-event-destinations"
SERVICES = ["events", "sesv2"]

_BASELINE_TAG = {"Key": "sim2real-infra-dns-baseline", "Value": "true"}
_RECIPIENT = "success@simulator.amazonses.com"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _sending_domain(route53, ses) -> str:
    """Apex of the public zone carrying the DNS baseline tag, verified for sending in SES."""
    for page in route53.get_paginator("list_hosted_zones").paginate():
        for zone in page["HostedZones"]:
            if zone["Config"].get("PrivateZone"):
                continue
            zone_id = zone["Id"].rsplit("/", 1)[-1]
            found = route53.list_tags_for_resource(ResourceType="hostedzone", ResourceId=zone_id)
            if _BASELINE_TAG in found["ResourceTagSet"]["Tags"]:
                domain = zone["Name"].rstrip(".")
                identity = ses.get_email_identity(EmailIdentity=domain)
                assert identity["VerifiedForSendingStatus"] is True, (
                    f"the baseline domain is not verified for sending: {identity['VerificationStatus']!r}"
                )
                return domain
    raise AssertionError(
        "no public hosted zone carries the DNS baseline tag, so the account has no verified sending domain"
    )


def _drain(sqs, queue_url: str, seen: dict) -> None:
    """Move every SES event on the queue into ``seen`` keyed by (messageId, detail-type)."""
    for _ in range(5):
        batch = sqs.receive_message(
            QueueUrl=queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=1
        ).get("Messages", [])
        if not batch:
            return
        for msg in batch:
            event = json.loads(msg["Body"])
            key = (event["detail"]["mail"]["messageId"], event["detail-type"])
            seen[key] = event
            sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=msg["ReceiptHandle"])


def _types_for(seen: dict, message_id: str) -> set:
    return {dtype for (mid, dtype) in seen if mid == message_id}


def _wait(predicate, sqs, queue_url, seen, budget_s: float):
    """Drain until ``predicate()`` holds: the seconds it took, or None once ``budget_s`` ran out."""
    start = time.monotonic()
    while True:
        _drain(sqs, queue_url, seen)
        if predicate():
            return time.monotonic() - start
        if time.monotonic() - start > budget_s:
            return None
        time.sleep(2)


def _send_until(send, subject, done, sqs, queue_url, seen, ctx):
    """Send up to three messages until one satisfies ``done(message_id)``.

    Returns (every id sent, seconds the satisfying one took); raises when none does.
    """
    sent_ids: list = []
    for _ in range(3):
        sent_ids.append(send(subject))
        took = _wait(lambda: done(sent_ids[-1]), sqs, queue_url, seen, _budget(ctx, 90.0))
        if took is not None:
            return sent_ids, took
    found = {mid: sorted(_types_for(seen, mid)) for mid in sent_ids}
    raise AssertionError(f"none of {len(sent_ids)} messages drew the expected events: {found!r}")


def _budget(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 60.0))


@tags(
    "axis:negative-delivery",
    "cap:c1",
    "concern:data-plane",
    "concern:eventing",
    "dp:api",
    "plane:data",
    "requires:dns-baseline",
)
def run(ctx) -> None:
    """SES publishes to the default event bus only the event types its EventBridge destination
    matches: a DELIVERY-only destination yields no Email Sent event, and widening it adds one.

    Reference: https://docs.aws.amazon.com/ses/latest/dg/monitoring-eventbridge.html
    """
    events = ctx.client("events")
    ses = ctx.client("sesv2")
    sqs = ctx.client("sqs")
    domain = _sending_domain(ctx.client("route53"), ses)
    sender = f"{ctx.unique_name('sim2real-xsvc-from-')}@{domain}"

    config_set = ctx.unique_name("sim2real-xsvc-evcs-")
    bus_arn = events.describe_event_bus(Name="default")["Arn"]
    assert bus_arn.endswith(":event-bus/default"), "DescribeEventBus returned an ARN not naming the default bus"
    ses.create_configuration_set(
        ConfigurationSetName=config_set, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )
    ctx.on_cleanup(_teardown(
        lambda: ses.delete_configuration_set(ConfigurationSetName=config_set), "NotFoundException"
    ))
    destination_name = "bridge-default-bus"
    ses.create_configuration_set_event_destination(
        ConfigurationSetName=config_set,
        EventDestinationName=destination_name,
        EventDestination={
            "Enabled": True,
            "MatchingEventTypes": ["DELIVERY"],
            "EventBridgeDestination": {"EventBusArn": bus_arn},
        },
    )

    queue_name = ctx.unique_name("sim2real-xsvc-sesev-")
    queue_url = sqs.create_queue(QueueName=queue_name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(
        lambda: sqs.delete_queue(QueueUrl=queue_url), "AWS.SimpleQueueService.NonExistentQueue"
    ))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=queue_url, AttributeNames=["QueueArn"]
    )["Attributes"]["QueueArn"]

    rule_name = ctx.unique_name("sim2real-xsvc-sesrule-")
    pattern = {
        "source": ["aws.ses"],
        "detail": {"mail": {"tags": {"ses:configuration-set": [config_set]}}},
    }
    rule_arn = events.put_rule(
        Name=rule_name, EventPattern=json.dumps(pattern), State="ENABLED",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=rule_name), "ResourceNotFoundException"))
    assert rule_arn.endswith(f":rule/{rule_name}"), "PutRule returned an ARN not naming the new rule"

    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
        }],
    }
    sqs.set_queue_attributes(QueueUrl=queue_url, Attributes={"Policy": json.dumps(policy)})
    put = events.put_targets(Rule=rule_name, Targets=[{"Id": "ses-events", "Arn": queue_arn}])
    ctx.on_cleanup(_teardown(
        lambda: events.remove_targets(Rule=rule_name, Ids=["ses-events"]), "ResourceNotFoundException"
    ))
    assert put["FailedEntryCount"] == 0, f"PutTargets failed: {put['FailedEntries']!r}"

    def send(subject: str) -> str:
        message_id = ses.send_email(
            FromEmailAddress=sender,
            Destination={"ToAddresses": [_RECIPIENT]},
            Content={"Simple": {
                "Subject": {"Data": subject},
                "Body": {"Text": {"Data": "Event type filtering on an EventBridge destination."}},
            }},
            ConfigurationSetName=config_set,
        )["MessageId"]
        assert isinstance(message_id, str) and message_id, f"SendEmail returned MessageId {message_id!r}"
        return message_id

    seen: dict = {}
    # A new or changed destination reaches the sending path after a lag no API reports, so a
    # message that drew no event at all is followed by another, at most three in each phase.
    narrow_ids, latency = _send_until(
        send, "delivery events only", lambda mid: "Email Delivered" in _types_for(seen, mid),
        sqs, queue_url, seen, ctx,
    )
    first = narrow_ids[-1]
    delivered = seen[(first, "Email Delivered")]
    assert delivered["source"] == "aws.ses", f"event source is {delivered['source']!r}"
    assert delivered["account"] == ctx.account, "the event names an account other than the sender's"
    assert delivered["region"] == ctx.region, f"event region is {delivered['region']!r}"
    assert delivered["detail"]["mail"]["destination"] == [_RECIPIENT], (
        f"event mail.destination is {delivered['detail']['mail']['destination']!r}"
    )
    assert delivered["detail"]["eventType"] == "Delivery", (
        f"Email Delivered carries eventType {delivered['detail']['eventType']!r}"
    )

    # Email Sent precedes delivery, so a window of 3x the delivery latency covers any late Sent.
    window_end = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < window_end:
        _drain(sqs, queue_url, seen)
        time.sleep(1)
    narrow_types = {mid: _types_for(seen, mid) for mid in narrow_ids}
    assert all("Email Sent" not in t for t in narrow_types.values()), (
        f"a DELIVERY-only destination published Email Sent: {narrow_types!r}"
    )

    ses.update_configuration_set_event_destination(
        ConfigurationSetName=config_set,
        EventDestinationName=destination_name,
        EventDestination={
            "Enabled": True,
            "MatchingEventTypes": ["SEND", "DELIVERY"],
            "EventBridgeDestination": {"EventBusArn": bus_arn},
        },
    )
    stored = ses.get_configuration_set_event_destinations(
        ConfigurationSetName=config_set
    )["EventDestinations"]
    assert [sorted(d["MatchingEventTypes"]) for d in stored] == [["DELIVERY", "SEND"]], (
        f"the widened destination reads back as {stored!r}"
    )

    wide_ids, _ = _send_until(
        send, "send and delivery events",
        lambda mid: _types_for(seen, mid) == {"Email Sent", "Email Delivered"},
        sqs, queue_url, seen, ctx,
    )
    second = wide_ids[-1]
    sent = seen[(second, "Email Sent")]
    assert sent["detail"]["eventType"] == "Send", (
        f"Email Sent carries eventType {sent['detail']['eventType']!r}"
    )
    assert sent["detail"]["mail"]["source"] == sender, (
        f"event mail.source is {sent['detail']['mail']['source']!r}, not the sending address"
    )
    late = {mid: _types_for(seen, mid) for mid in narrow_ids}
    assert all("Email Sent" not in t for t in late.values()), (
        f"a message sent before the update gained an Email Sent event: {late!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
