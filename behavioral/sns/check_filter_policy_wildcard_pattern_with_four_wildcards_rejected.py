"""filter-policy-wildcard-pattern-with-four-wildcards-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "filter-policy-wildcard-pattern-with-four-wildcards-rejected"
GROUP = "filter-policy-limits"
SERVICES = ["sns"]

_THREE = {"file": [{"wildcard": "img-*-v*.p*"}]}
_FOUR = {"file": [{"wildcard": "img-*-v*.p*g*"}]}
_MATCHING = ("img-cat-v2.png", "img-a-b-v10.pdf")
_MISSING = ("doc-cat-v2.png", "img-cat-x2.png")
_TWIN = {"file": list(_MISSING)}


def _refusal(fn) -> tuple[str, str]:
    """Code and message of the refusal ``fn`` draws; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but succeeded: {answer!r}")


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


def _stored(sns, sub: str) -> dict:
    return json.loads(sns.get_subscription_attributes(SubscriptionArn=sub)["Attributes"]["FilterPolicy"])


def _drain(sqs, url: str) -> list[str]:
    """Bodies of whatever one long poll returns, each deleted once read."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2,
                              MessageAttributeNames=["All"]).get("Messages", [])
    for m in got:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return [m["Body"] for m in got]


def _subscribed_queue(ctx, sns, sqs, topic: str, policy: dict) -> dict:
    """A tagged queue only ``topic`` may send to, subscribed raw under ``policy``."""
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-behav-snswc4-"),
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
    sub = sns.subscribe(TopicArn=topic, Protocol="sqs", Endpoint=arn, ReturnSubscriptionArn=True,
                        Attributes={"RawMessageDelivery": "true",
                                    "FilterPolicy": json.dumps(policy)})["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda s=sub: sns.unsubscribe(SubscriptionArn=s), "NotFound"))
    assert _stored(sns, sub) == policy, f"the policy {policy!r} read back as {_stored(sns, sub)!r}"
    return {"url": url, "sub": sub}


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:eventing",
      "concern:data-plane", "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """A wildcard pattern holds at most three wildcards: four are refused and the stored three-wildcard
    policy stays, still delivering exactly the attribute values its glob spans while an exact-match
    twin on the same topic receives the values it withholds.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/subscription-filter-policy-constraints.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    topic = sns.create_topic(Name=ctx.unique_name("sim2real-behav-snswc4-"), Tags=tag)["TopicArn"]
    ctx.on_cleanup(_teardown(lambda t=topic: sns.delete_topic(TopicArn=t), "NotFound"))

    glob = _subscribed_queue(ctx, sns, sqs, topic, _THREE)
    sub = glob["sub"]
    # The twin's exact-match filter admits only the values the glob withholds.
    twin = _subscribed_queue(ctx, sns, sqs, topic, _TWIN)

    got = _refusal(lambda: sns.set_subscription_attributes(
        SubscriptionArn=sub, AttributeName="FilterPolicy", AttributeValue=json.dumps(_FOUR)))
    expected = ("InvalidParameter",
                "Invalid parameter: Wildcard complexity too high: pattern exceeds maximum allowed wildcards")
    assert got == expected, f"a four-wildcard pattern: expected {expected!r}, got {got!r}"
    assert _stored(sns, sub) == _THREE, (
        f"the refused update replaced the stored policy; it reads {_stored(sns, sub)!r}")

    for body in _MISSING + _MATCHING:
        sns.publish(TopicArn=topic, Message=body,
                    MessageAttributes={"file": {"DataType": "String", "StringValue": body}})

    seen: dict[str, set[str]] = {"glob": set(), "twin": set()}
    want = {"glob": set(_MATCHING), "twin": set(_MISSING)}
    queues = {"glob": glob["url"], "twin": twin["url"]}
    start = time.monotonic()
    while any(not want[k] <= seen[k] for k in want):
        assert time.monotonic() - start < 90, f"expected deliveries {want!r} never all arrived; saw {seen!r}"
        for k in queues:
            seen[k].update(_drain(sqs, queues[k]))
    # The twin already holds every withheld value; a stray copy on the glob queue is still held off
    # for three times the measured delivery latency.
    hold = time.monotonic() + max(10.0, 3 * (time.monotonic() - start))
    while time.monotonic() < hold:
        for k in queues:
            seen[k].update(_drain(sqs, queues[k]))
    assert seen == want, (
        f"the three-wildcard glob and its exact-match twin must split the values as {want!r}, got {seen!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
