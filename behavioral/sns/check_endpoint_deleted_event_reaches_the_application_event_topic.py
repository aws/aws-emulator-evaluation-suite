"""endpoint-deleted-event-reaches-the-application-event-topic."""
from __future__ import annotations

import hashlib
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "endpoint-deleted-event-reaches-the-application-event-topic"
GROUP = "platform-application-events"
SERVICES = ["sns"]

_TAG = [{"Key": "sim2real", "Value": "sns-endpoint-deleted-event"}]

_SETTLE_S = 30.0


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


def _channel(seed: str) -> str:
    """A numeric Baidu channel id derived from a run-unique name."""
    return str(int(hashlib.sha256(seed.encode()).hexdigest(), 16))[:18]


def _event_queue(ctx, sns, sqs, topic_arn: str) -> str:
    """A queue subscribed to ``topic_arn`` that admits only that topic's deliveries."""
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-behav-epdel-q-"),
        tags={"sim2real": "sns-endpoint-deleted-event"},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
        "Action": "sqs:SendMessage", "Resource": queue_arn,
        "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}}}]}
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})
    sub = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn,
                        ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda s=sub: sns.unsubscribe(SubscriptionArn=s), "NotFound"))
    return url


def _poll(ctx, read, ok, what: str):
    """Read until ``ok(value)``; raises with the last value once the bounded wait runs out."""
    left = ctx.time_left()
    cap = 90.0 if left is None else max(5.0, min(90.0, left - 60.0))
    deadline = time.monotonic() + cap
    value = read()
    while not ok(value):
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what}: not within {cap:.0f}s; last read {value!r}")
        time.sleep(2.0)
        value = read()
    return value


def _gone(ctx, read) -> tuple[str, str]:
    """(code, message) once ``read`` is refused; a delete may take a moment to be seen."""

    def attempt():
        try:
            read()
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        return None

    return _poll(ctx, attempt, lambda v: v is not None, "the deleted endpoint stops reading")


def _collect(ctx, sqs, url: str, done, what: str) -> list[dict]:
    """Every notification envelope the queue yields until ``done(envelopes)`` holds."""
    left = ctx.time_left()
    cap = 120.0 if left is None else max(5.0, min(120.0, left - 60.0))
    deadline = time.monotonic() + cap
    envelopes: list[dict] = []
    while not done(envelopes):
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what}: not seen within {cap:.0f}s; got {envelopes!r}")
        resp = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5)
        for msg in resp.get("Messages", []):
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
            envelopes.append(json.loads(msg["Body"]))
    return envelopes


def _drain(sqs, url: str) -> list[dict]:
    """Every envelope that still arrives over a bounded settle window, so absence is observed."""
    deadline = time.monotonic() + _SETTLE_S
    envelopes: list[dict] = []
    while time.monotonic() < deadline:
        resp = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5)
        for msg in resp.get("Messages", []):
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
            envelopes.append(json.loads(msg["Body"]))
    return envelopes


@tags("axis:happy-path", "cap:c1", "concern:eventing", "concern:data-plane",
      "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Deleting a platform endpoint publishes an EndpointDeleted event naming that endpoint
    to the application's EventEndpointDeleted topic, while its sibling endpoint stays readable.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/application-event-notifications.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")

    topic_arn = sns.create_topic(Name=ctx.unique_name("sim2real-behav-epdel-t-"),
                                 Tags=_TAG)["TopicArn"]
    ctx.on_cleanup(_teardown(lambda t=topic_arn: sns.delete_topic(TopicArn=t), "NotFound"))
    url = _event_queue(ctx, sns, sqs, topic_arn)

    app_arn = sns.create_platform_application(
        Name=ctx.unique_name("sim2real-behav-epdel-app-"), Platform="BAIDU",
        Attributes={"PlatformPrincipal": ctx.unique_name("principal-"),
                    "PlatformCredential": ctx.unique_name("credential-")},
    )["PlatformApplicationArn"]
    ctx.on_cleanup(_teardown(
        lambda a=app_arn: sns.delete_platform_application(PlatformApplicationArn=a), "NotFound"))
    sns.set_platform_application_attributes(
        PlatformApplicationArn=app_arn, Attributes={"EventEndpointDeleted": topic_arn})
    # The attribute set on an existing application becomes readable only after a delay.
    configured = _poll(
        ctx, lambda: sns.get_platform_application_attributes(
            PlatformApplicationArn=app_arn)["Attributes"],
        lambda attrs: attrs.get("EventEndpointDeleted") == topic_arn,
        "EventEndpointDeleted reads back as the configured topic")
    assert configured.get("EventEndpointDeleted") == topic_arn, (
        f"EventEndpointDeleted read back as {configured.get('EventEndpointDeleted')!r}, "
        f"expected the topic it was set to"
    )

    endpoints = []
    for label in ("doomed", "kept"):
        channel = _channel(ctx.unique_name(f"sim2real-{label}-"))
        arn = sns.create_platform_endpoint(
            PlatformApplicationArn=app_arn, Token=channel,
            Attributes={"ChannelId": channel, "UserId": ctx.unique_name("user-")},
        )["EndpointArn"]
        ctx.on_cleanup(_teardown(lambda e=arn: sns.delete_endpoint(EndpointArn=e), "NotFound"))
        endpoints.append(arn)
    doomed, kept = endpoints

    sns.delete_endpoint(EndpointArn=doomed)

    def _names_doomed(envs: list[dict]) -> bool:
        return any(json.loads(e.get("Message", "{}")).get("EndpointArn") == doomed
                   for e in envs)

    envelopes = _collect(ctx, sqs, url, _names_doomed, "an EndpointDeleted event")
    envelopes += _drain(sqs, url)
    events = [json.loads(e["Message"]) for e in envelopes]
    mine = [ev for ev in events if ev.get("EndpointArn") == doomed]
    assert {ev.get("EventType") for ev in mine} == {"EndpointDeleted"}, (
        f"the event naming the deleted endpoint carried EventType "
        f"{[ev.get('EventType') for ev in mine]!r}, expected only 'EndpointDeleted'"
    )
    assert {e.get("TopicArn") for e in envelopes} == {topic_arn}, (
        f"events arrived through {sorted({e.get('TopicArn') for e in envelopes})!r}, "
        f"expected only the configured event topic"
    )
    assert all(e.get("Type") == "Notification" for e in envelopes), (
        f"event envelopes carried Type {[e.get('Type') for e in envelopes]!r}"
    )
    assert all(ev.get("EndpointArn") != kept for ev in events), (
        f"an event named the endpoint that was never deleted: {events!r}"
    )
    event = mine[0]
    shape = {k: event.get(k) for k in ("Type", "Resource", "Service")}
    assert shape == {"Type": "EndpointDeleted", "Resource": app_arn, "Service": "SNS"}, (
        f"the EndpointDeleted event carried {shape!r}, expected Type 'EndpointDeleted', the "
        f"application ARN as Resource and Service 'SNS'"
    )

    gone = _gone(ctx, lambda: sns.get_endpoint_attributes(EndpointArn=doomed))
    assert gone == ("NotFound", "Endpoint does not exist"), (
        f"reading the deleted endpoint gave {gone!r}"
    )
    still = sns.get_endpoint_attributes(EndpointArn=kept)["Attributes"]
    assert still.get("Enabled") == "true", (
        f"the sibling endpoint read back Enabled={still.get('Enabled')!r}, expected 'true'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
