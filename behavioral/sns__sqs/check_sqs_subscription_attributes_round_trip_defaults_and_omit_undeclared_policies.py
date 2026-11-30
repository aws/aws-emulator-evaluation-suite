"""sqs-subscription-attributes-round-trip-defaults-and-omit-undeclared-policies."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "sqs-subscription-attributes-round-trip-defaults-and-omit-undeclared-policies"

GROUP = "subscriber-count"

SERVICES = ["sns", "sqs"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A RedrivePolicy declared in Subscribe's own Attributes reads back at once with no
    separate SetSubscriptionAttributes write, the confirmation and delivery defaults hold
    regardless, and FilterPolicy, FilterPolicyScope and DeliveryPolicy stay absent, undeclared.

    Reference: https://docs.aws.amazon.com/sns/latest/api/API_Subscribe.html
    """
    topic = _make_topic(ctx)
    q = _make_queue(ctx)
    dlq = _make_queue(ctx)
    redrive = {"deadLetterTargetArn": dlq["arn"]}
    arn = _subscribe(ctx, topic, "sqs", q["arn"], Attributes={"RedrivePolicy": json.dumps(redrive)})

    attrs = ctx.client("sns").get_subscription_attributes(SubscriptionArn=arn)["Attributes"]

    declared = {k: attrs.get(k) for k in ("SubscriptionArn", "TopicArn", "Protocol", "Endpoint", "Owner")}
    want = {"SubscriptionArn": arn, "TopicArn": topic, "Protocol": "sqs", "Endpoint": q["arn"],
            "Owner": ctx.account}
    assert declared == want, f"the subscription's identity attributes are {declared!r}, expected {want!r}"

    defaults = {k: attrs.get(k) for k in ("PendingConfirmation", "ConfirmationWasAuthenticated",
                                           "RawMessageDelivery")}
    assert defaults == {"PendingConfirmation": "false", "ConfirmationWasAuthenticated": "true",
                        "RawMessageDelivery": "false"}, (
        f"a RedrivePolicy declared at Subscribe time must not disturb the confirmation or "
        f"delivery defaults, got {defaults!r}"
    )

    got_redrive = json.loads(attrs.get("RedrivePolicy") or "{}")
    assert got_redrive == redrive, (
        f"the RedrivePolicy declared at Subscribe time should read back without a separate "
        f"SetSubscriptionAttributes call, got {got_redrive!r}, expected {redrive!r}"
    )

    invented = sorted(k for k in ("FilterPolicy", "FilterPolicyScope", "DeliveryPolicy") if k in attrs)
    assert invented == [], (
        f"undeclared attributes {invented!r} are present on a subscription that declared only "
        f"RedrivePolicy: { {k: attrs[k] for k in invented}!r}"
    )


def _make_topic(ctx, *, region=None, fifo=False) -> str:
    """A topic under ctx.unique_name, deleted on cleanup. Returns its ARN."""
    sns = ctx.client("sns", region=region)
    name = ctx.unique_name("sim2real-scn-subtopic-") + (".fifo" if fifo else "")
    attrs = {"FifoTopic": "true"} if fifo else {}
    arn = sns.create_topic(Name=name, Attributes=attrs,
                           Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(lambda: sns.delete_topic(TopicArn=arn))
    return arn


def _make_queue(ctx, *, region=None, fifo=False, allow_topic=None) -> dict:
    """A queue under ctx.unique_name, deleted on cleanup. Returns {"url", "arn"}.

    With `allow_topic`, the queue policy grants sns.amazonaws.com SendMessage scoped to that topic
    by aws:SourceArn -- the statement CDK's SqsSubscription synthesises, and what delivery needs.
    """
    sqs = ctx.client("sqs", region=region)
    name = ctx.unique_name("sim2real-scn-subq-") + (".fifo" if fifo else "")
    attrs = {"FifoQueue": "true"} if fifo else {}
    url = sqs.create_queue(QueueName=name, Attributes=attrs,
                          tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(lambda: sqs.delete_queue(QueueUrl=url))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    if allow_topic:
        _allow_topic(ctx, url, arn, allow_topic, region=region)
    return {"url": url, "arn": arn}


def _allow_topic(ctx, url: str, queue_arn: str, topic_arn: str, *, region=None) -> None:
    """Grant the topic SendMessage on the queue, and poll until the policy reads back."""
    sqs = ctx.client("sqs", region=region)
    policy = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "sns.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}},
        }],
    })
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": policy})
    deadline = time.monotonic() + 60.0
    while True:
        got = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["Policy"]).get("Attributes", {}).get("Policy")
        if got and topic_arn in got:
            return
        if time.monotonic() >= deadline:
            raise AssertionError(f"queue policy on {queue_arn} never named {topic_arn}")
        time.sleep(2.0)


def _subscribe(ctx, topic_arn: str, protocol: str, endpoint: str, *, region=None, **kw) -> str:
    """Subscribe and register the unsubscribe. Returns the SubscriptionArn.

    Unsubscribe is registered explicitly rather than left to DeleteTopic: measured on real AWS, a
    deleted topic's subscriptions keep appearing in ListSubscriptions for well over 90 s, so a
    topic-only teardown leaves the account-wide listing -- the very thing this suite derives from --
    carrying orphans into the next run.
    """
    sns = ctx.client("sns", region=region)
    arn = sns.subscribe(TopicArn=topic_arn, Protocol=protocol, Endpoint=endpoint, **kw)["SubscriptionArn"]
    if arn.startswith("arn:"):
        ctx.on_cleanup(lambda: sns.unsubscribe(SubscriptionArn=arn))
    return arn


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
