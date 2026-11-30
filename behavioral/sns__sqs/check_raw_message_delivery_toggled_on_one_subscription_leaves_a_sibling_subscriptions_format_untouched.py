"""raw-message-delivery-toggled-on-one-subscription-leaves-a-sibling-subscriptions-format-untouched."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = (
    "raw-message-delivery-toggled-on-one-subscription-leaves-a-sibling-subscriptions-format-untouched"
)

GROUP = "raw-delivery"

SERVICES = ["sns", "sqs"]

_DELIVERY_DEADLINE_S = 120.0


@tags("axis:happy-path", "cap:c1", "concern:eventing", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Flipping RawMessageDelivery on one SQS subscription switches that subscription's own
    deliveries (envelope, then bare body with attributes as SQS attributes, then envelope again)
    without ever changing the format a second, untouched subscription on the same topic receives.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/sns-large-payload-raw-message-delivery.html
    """
    sns = ctx.client("sns")
    topic = _make_topic(ctx)
    toggled = _make_queue(ctx, allow_topic=topic)
    control = _make_queue(ctx, allow_topic=topic)
    toggled_sub = _subscribe(ctx, topic, toggled["arn"])
    control_sub = _subscribe(ctx, topic, control["arn"])

    _await_format(ctx, topic, toggled["url"], control["url"], raw=False)

    sns.set_subscription_attributes(SubscriptionArn=toggled_sub, AttributeName="RawMessageDelivery",
                                    AttributeValue="true")
    attrs = sns.get_subscription_attributes(SubscriptionArn=toggled_sub)["Attributes"]
    assert attrs["RawMessageDelivery"] == "true", (
        f"the toggled subscription reads RawMessageDelivery={attrs['RawMessageDelivery']!r} "
        "after setting true"
    )
    control_attrs = sns.get_subscription_attributes(SubscriptionArn=control_sub)["Attributes"]
    assert control_attrs.get("RawMessageDelivery", "false") == "false", (
        "the untouched sibling subscription must still read RawMessageDelivery=false, got "
        f"{control_attrs.get('RawMessageDelivery')!r}"
    )

    _await_format(ctx, topic, toggled["url"], control["url"], raw=True)

    sns.set_subscription_attributes(SubscriptionArn=toggled_sub, AttributeName="RawMessageDelivery",
                                    AttributeValue="false")
    _await_format(ctx, topic, toggled["url"], control["url"], raw=False)


def _await_format(ctx, topic: str, toggled_url: str, control_url: str, *, raw: bool) -> None:
    """Publish fresh markers until the toggled queue sees one in the wanted format; on every
    iteration, every message the untouched control queue returns is asserted to still be the SNS
    envelope, so the sibling is proven unaffected for the whole propagation window, not just once.

    A message published while the toggled subscription's attribute change propagates may arrive
    at the toggled queue in either format, so only its first delivery in the wanted format is
    judged.
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    stage = "raw" if raw else "envelope"
    sent: dict[str, str] = {}
    deadline = time.monotonic() + _DELIVERY_DEADLINE_S
    while True:
        if time.monotonic() > deadline:
            raise AssertionError(
                f"no publish arrived at the toggled queue in the {stage} format within "
                f"{_DELIVERY_DEADLINE_S}s; sent {sorted(sent.values())!r}"
            )
        marker = ctx.unique_name(f"sim2real-{stage}-")
        sent[sns.publish(TopicArn=topic, Message=marker, MessageAttributes={
            "stage": {"DataType": "String", "StringValue": stage}})["MessageId"]] = marker

        for m in _receive(sqs, control_url):
            body = m["Body"]
            assert body.startswith("{") and json.loads(body).get("Type") == "Notification", (
                "the untouched sibling subscription must never receive a raw body, even while "
                f"the toggled subscription's format is in flux, got {body[:200]!r}"
            )

        for m in _receive(sqs, toggled_url):
            body = m["Body"]
            if raw and body in sent.values():
                assert m.get("MessageAttributes") == {
                    "stage": {"StringValue": "raw", "DataType": "String"}}, (
                    "raw delivery must hand the publish's attribute over as an SQS message "
                    f"attribute, got {m.get('MessageAttributes')!r}"
                )
                return
            if not raw and body.startswith("{"):
                env = json.loads(body)
                if env.get("MessageId") in sent:
                    assert env["Message"] == sent[env["MessageId"]], (
                        f"the envelope for {env['MessageId']} carries Message {env['Message']!r}, "
                        f"published {sent[env['MessageId']]!r}"
                    )
                    assert env["MessageAttributes"] == {"stage": {"Type": "String", "Value": stage}}, (
                        "the envelope must carry the publish's attribute, got "
                        f"{env.get('MessageAttributes')!r}"
                    )
                    return


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=2.0, description="condition"):
    """Poll probe() until predicate(result); raises naming the last observation."""
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description} not met within {timeout_s}s; last {last!r}")
        time.sleep(interval_s)


def _make_topic(ctx) -> str:
    """A topic under ctx.unique_name, deleted on cleanup. Returns its ARN."""
    sns = ctx.client("sns")
    arn = sns.create_topic(Name=ctx.unique_name("sim2real-scn-subtopic-"),
                           Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=arn), "NotFound"))
    return arn


def _make_queue(ctx, *, allow_topic=None) -> dict:
    """A queue under ctx.unique_name, deleted on cleanup. Returns {"url", "arn", "name"}.

    With ``allow_topic`` the queue policy grants sns.amazonaws.com SendMessage scoped to that topic.
    """
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-scn-subq-")
    url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    if allow_topic:
        sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "sns.amazonaws.com"},
                "Action": "sqs:SendMessage",
                "Resource": arn,
                "Condition": {"ArnEquals": {"aws:SourceArn": allow_topic}},
            }],
        })})
    return {"url": url, "arn": arn, "name": name}


def _subscribe(ctx, topic_arn: str, endpoint: str, **attributes) -> str:
    """Subscribe an SQS endpoint and register the unsubscribe. Returns the SubscriptionArn."""
    sns = ctx.client("sns")
    kw = {"Attributes": attributes} if attributes else {}
    arn = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=endpoint,
                        ReturnSubscriptionArn=True, **kw)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=arn), "NotFound"))
    return arn


def _receive(sqs, url: str) -> list[dict]:
    """One long-poll receive whose messages are deleted; returns them."""
    msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2,
                               MessageAttributeNames=["All"]).get("Messages", [])
    for m in msgs:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return msgs


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
