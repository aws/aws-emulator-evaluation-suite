"""topic-names-differing-only-in-letter-case-are-distinct-topics."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "topic-names-differing-only-in-letter-case-are-distinct-topics"
GROUP = "topic-identity"
SERVICES = ["sns"]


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


def _queue_for(ctx, sqs, topic_arn: str, label: str) -> tuple[str, str]:
    """A queue of the check's own that only ``topic_arn`` may send to; returns (url, arn)."""
    url = sqs.create_queue(
        QueueName=ctx.unique_name(f"sim2real-case-{label}-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "sns.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}},
        }],
    }
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})
    return url, arn


def _receive(sqs, url: str) -> list[str]:
    """Notification bodies from one short receive of ``url``, each deleted once read."""
    bodies = []
    for msg in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                                   WaitTimeSeconds=1).get("Messages", []):
        bodies.append(json.loads(msg["Body"])["Message"])
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return bodies


def _latency(ctx, sqs, url: str, wanted: str, start: float, budget_s: float = 90.0) -> tuple[float, set[str]]:
    """Seconds from ``start`` until ``wanted`` reached ``url``, and the bodies read on the way."""
    left = ctx.time_left()
    deadline = time.monotonic() + (budget_s if left is None else max(5.0, min(budget_s, left - 30.0)))
    seen: set[str] = set()
    while wanted not in seen:
        if time.monotonic() > deadline:
            raise AssertionError(f"waited for {wanted!r} at the queue, saw only {sorted(seen)!r}")
        seen.update(_receive(sqs, url))
    return time.monotonic() - start, seen


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:eventing", "dp:api", "plane:data")
def run(ctx) -> None:
    """Topic names are case-sensitive: a name and its lower-case form create two topics with two
    ARNs, and a publish to either reaches only the queue subscribed to that topic.

    Reference: https://docs.aws.amazon.com/sns/latest/api/API_CreateTopic.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    mixed = ctx.unique_name("sim2real-CaseTopic-")
    lower = mixed.lower()
    assert mixed != lower, f"the generated name {mixed!r} has no upper-case letter to fold"

    arns = {}
    for name in (mixed, lower):
        arn = sns.create_topic(Name=name, Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
        ctx.on_cleanup(_teardown(lambda a=arn: sns.delete_topic(TopicArn=a), "NotFound"))
        arns[name] = arn
    expected = {n: f"arn:aws:sns:{ctx.region}:{ctx.account}:{n}" for n in (mixed, lower)}
    assert arns == expected, f"CreateTopic minted {arns!r}, expected each ARN to keep its own case"

    for name, arn in arns.items():
        echoed = sns.get_topic_attributes(TopicArn=arn)["Attributes"]["TopicArn"]
        assert echoed == arn, f"GetTopicAttributes on the {name!r} topic answered for {echoed!r}"

    urls = {}
    for label, name in (("mixed", mixed), ("lower", lower)):
        url, qarn = _queue_for(ctx, sqs, arns[name], label)
        sub = sns.subscribe(TopicArn=arns[name], Protocol="sqs", Endpoint=qarn,
                            ReturnSubscriptionArn=True)["SubscriptionArn"]
        ctx.on_cleanup(_teardown(lambda s=sub: sns.unsubscribe(SubscriptionArn=s), "NotFound"))
        urls[name] = url

    bodies = {name: f"to-{name}" for name in (mixed, lower)}
    start = time.monotonic()
    for name, body in bodies.items():
        sns.publish(TopicArn=arns[name], Message=body)

    seen, slowest = {}, 0.0
    for name in (mixed, lower):
        latency, seen[name] = _latency(ctx, sqs, urls[name], bodies[name], start)
        slowest = max(slowest, latency)
    # Standard topics do not order deliveries, so a cross-delivery is watched for on both queues
    # over a window sized from this run's own slowest measured delivery.
    deadline = time.monotonic() + max(10.0, 3.0 * slowest)
    while time.monotonic() < deadline:
        for name in (mixed, lower):
            seen[name].update(_receive(sqs, urls[name]))

    for name, other in ((mixed, lower), (lower, mixed)):
        assert bodies[other] not in seen[name], (
            f"the queue of the {name!r} topic received the other topic's message: {sorted(seen[name])!r}"
        )
        assert seen[name] == {bodies[name]}, (
            f"the queue of the {name!r} topic received {sorted(seen[name])!r}"
        )

    sns.delete_topic(TopicArn=arns[lower])
    try:
        sns.get_topic_attributes(TopicArn=arns[lower])
    except ClientError as exc:
        err = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError("the deleted lower-case topic still answers GetTopicAttributes")
    assert err == ("NotFound", "Topic does not exist"), f"the deleted lower-case topic answered {err!r}"
    kept = sns.get_topic_attributes(TopicArn=arns[mixed])["Attributes"]["TopicArn"]
    assert kept == arns[mixed], f"deleting the lower-case topic disturbed the mixed-case one: {kept!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
