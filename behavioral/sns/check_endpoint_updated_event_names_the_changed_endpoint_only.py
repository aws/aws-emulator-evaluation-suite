"""endpoint-updated-event-names-the-changed-endpoint-only."""
from __future__ import annotations

import hashlib
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "endpoint-updated-event-names-the-changed-endpoint-only"
GROUP = "platform-application-events"
SERVICES = ["sns"]

_TAG = [{"Key": "sim2real", "Value": "sns-endpoint-updated-event"}]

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
        QueueName=ctx.unique_name("sim2real-behav-epupd-q-"),
        tags={"sim2real": "sns-endpoint-updated-event"},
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


@tags("axis:happy-path", "cap:c1", "concern:eventing", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Changing one platform endpoint's CustomUserData publishes an EndpointUpdated event naming
    that endpoint to the EventEndpointUpdated topic, and the new value reads back.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/application-event-notifications.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")

    topic_arn = sns.create_topic(Name=ctx.unique_name("sim2real-behav-epupd-t-"),
                                 Tags=_TAG)["TopicArn"]
    ctx.on_cleanup(_teardown(lambda t=topic_arn: sns.delete_topic(TopicArn=t), "NotFound"))
    url = _event_queue(ctx, sns, sqs, topic_arn)

    app_arn = sns.create_platform_application(
        Name=ctx.unique_name("sim2real-behav-epupd-app-"), Platform="BAIDU",
        Attributes={"PlatformPrincipal": ctx.unique_name("principal-"),
                    "PlatformCredential": ctx.unique_name("credential-"),
                    "EventEndpointUpdated": topic_arn},
    )["PlatformApplicationArn"]
    ctx.on_cleanup(_teardown(
        lambda a=app_arn: sns.delete_platform_application(PlatformApplicationArn=a), "NotFound"))

    endpoints = []
    for label in ("changed", "untouched"):
        channel = _channel(ctx.unique_name(f"sim2real-{label}-"))
        arn = sns.create_platform_endpoint(
            PlatformApplicationArn=app_arn, Token=channel, CustomUserData="before",
            Attributes={"ChannelId": channel, "UserId": ctx.unique_name("user-")},
        )["EndpointArn"]
        ctx.on_cleanup(_teardown(lambda e=arn: sns.delete_endpoint(EndpointArn=e), "NotFound"))
        endpoints.append(arn)
    changed, untouched = endpoints

    sns.set_endpoint_attributes(EndpointArn=changed, Attributes={"CustomUserData": "after"})

    def _names_changed(envs: list[dict]) -> bool:
        return any(json.loads(e.get("Message", "{}")).get("EndpointArn") == changed
                   for e in envs)

    envelopes = _collect(ctx, sqs, url, _names_changed, "an EndpointUpdated event")
    envelopes += _drain(sqs, url)
    events = [json.loads(e["Message"]) for e in envelopes]
    mine = [ev for ev in events if ev.get("EndpointArn") == changed]
    shapes = [{k: ev.get(k) for k in ("EventType", "Type", "Resource", "Service")}
              for ev in mine]
    want = {"EventType": "EndpointUpdated", "Type": "EndpointUpdated", "Resource": app_arn,
            "Service": "SNS"}
    assert shapes and all(sh == want for sh in shapes), (
        f"the events naming the changed endpoint carried {shapes!r}, expected {want!r}"
    )
    assert {e.get("TopicArn") for e in envelopes} == {topic_arn}, (
        f"events arrived through {sorted({e.get('TopicArn') for e in envelopes})!r}, "
        f"expected only the configured EventEndpointUpdated topic"
    )
    strays = [ev for ev in events if ev.get("EndpointArn") != changed]
    assert strays == [], f"events named an endpoint that was never updated: {strays!r}"

    now = _poll(ctx, lambda: sns.get_endpoint_attributes(EndpointArn=changed)["Attributes"],
                lambda a: a.get("CustomUserData") == "after", "the update reads back")
    assert now.get("CustomUserData") == "after", (
        f"the updated endpoint reads CustomUserData {now.get('CustomUserData')!r}, "
        f"expected 'after'"
    )
    other = _poll(ctx, lambda: sns.get_endpoint_attributes(EndpointArn=untouched)["Attributes"],
                  lambda a: a.get("CustomUserData") == "before", "the untouched value reads")
    assert other.get("CustomUserData") == "before", (
        f"the untouched endpoint reads CustomUserData {other.get('CustomUserData')!r}, "
        f"expected 'before'"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
