"""wildcard-filter-is-anchored-spans-empty-runs-and-its-anything-but-twin-gets-the-rest."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "wildcard-filter-is-anchored-spans-empty-runs-and-its-anything-but-twin-gets-the-rest"
GROUP = "delivery"
SERVICES = ["sns"]

_GLOB = "log*.txt"
_SPANNED = ("log.txt", "logs/2024/app.txt")
_OUTSIDE = ("log.txt.bak", "oldlog.txt", "LOG1.txt")


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _queue(ctx, sqs, topic: str) -> tuple[str, str]:
    """A tagged queue the topic alone may send to; returns (url, arn)."""
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-behav-snsglob-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": topic}}}],
    })})
    return url, arn


def _drain(sqs, url: str) -> list[str]:
    """Bodies of whatever one long poll returns, each deleted once read."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1).get("Messages", [])
    for m in got:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return [m["Body"] for m in got]


@tags("axis:negative-delivery", "cap:c7", "concern:data-plane", "concern:eventing",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A wildcard filter is anchored at both ends, case-sensitive, and its star spans an empty run or
    slashes; its anything-but twin on the same topic receives exactly the values the glob withholds.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/string-value-matching.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")

    topic = sns.create_topic(Name=ctx.unique_name("sim2real-behav-snsglob-"),
                             Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda t=topic: sns.delete_topic(TopicArn=t), "NotFound"))

    policies = {"glob": {"file": [{"wildcard": _GLOB}]},
                "rest": {"file": [{"anything-but": {"wildcard": _GLOB}}]}}
    urls = {}
    for label, policy in policies.items():
        url, arn = _queue(ctx, sqs, topic)
        sub = sns.subscribe(TopicArn=topic, Protocol="sqs", Endpoint=arn, ReturnSubscriptionArn=True,
                            Attributes={"RawMessageDelivery": "true",
                                        "FilterPolicy": json.dumps(policy)})["SubscriptionArn"]
        ctx.on_cleanup(_teardown(lambda s=sub: sns.unsubscribe(SubscriptionArn=s), "NotFound"))
        stored = json.loads(sns.get_subscription_attributes(SubscriptionArn=sub)["Attributes"]["FilterPolicy"])
        assert stored == policy, f"the {label} policy read back as {stored!r}, not {policy!r}"
        urls[label] = url

    for value in _SPANNED + _OUTSIDE:
        sns.publish(TopicArn=topic, Message=value,
                    MessageAttributes={"file": {"DataType": "String", "StringValue": value}})

    want = {"glob": set(_SPANNED), "rest": set(_OUTSIDE)}
    seen: dict[str, list[str]] = {"glob": [], "rest": []}
    start = time.monotonic()
    while any(not want[k] <= set(seen[k]) for k in want):
        assert time.monotonic() - start < 90, f"expected deliveries {want!r} never all arrived; saw {seen!r}"
        for k in seen:
            seen[k].extend(_drain(sqs, urls[k]))
    # Each queue's stray copy is held off for three times the deliveries' own latency.
    hold = time.monotonic() + max(10.0, 3 * (time.monotonic() - start))
    while time.monotonic() < hold:
        for k in seen:
            seen[k].extend(_drain(sqs, urls[k]))
    got = {k: set(v) for k, v in seen.items()}
    assert got == want, f"the glob and its anything-but twin must split the values as {want!r}, got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
