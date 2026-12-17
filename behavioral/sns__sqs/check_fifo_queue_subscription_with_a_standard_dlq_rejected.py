"""fifo-queue-subscription-with-a-standard-dlq-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-queue-subscription-with-a-standard-dlq-rejected"
GROUP = "subscription-redrive"
SERVICES = ["sns", "sqs"]

_REFUSAL = (
    "Invalid parameter: Attributes Reason: RedrivePolicy: must use a FIFO queue as DLQ "
    "for a FIFO Subscription to a FIFO Topic."
)


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an acceptance raises, quoting the response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the subscription was accepted: {result!r}")


def _queue(ctx, sqs, name: str, fifo: bool) -> str:
    """Create a queue (FIFO when ``fifo``) and return its ARN."""
    attrs = {"FifoQueue": "true"} if fifo else {}
    url = sqs.create_queue(QueueName=name, Attributes=attrs, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(
        _teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                  "AWS.SimpleQueueService.NonExistentQueue")
    )
    got = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])
    arn = got["Attributes"]["QueueArn"]
    assert re.fullmatch(rf"arn:aws[-a-z]*:sqs:{ctx.region}:{ctx.account}:{re.escape(name)}", arn), (
        f"QueueArn for {name!r} has an unexpected form: {arn!r}"
    )
    return arn


def _subscribe(ctx, sns, topic_arn: str, endpoint: str, dlq_arn: str) -> str:
    sub = sns.subscribe(
        TopicArn=topic_arn, Protocol="sqs", Endpoint=endpoint,
        Attributes={"RedrivePolicy": json.dumps({"deadLetterTargetArn": dlq_arn})},
        ReturnSubscriptionArn=True,
    )["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda s=sub: sns.unsubscribe(SubscriptionArn=s), "NotFound"))
    assert re.fullmatch(rf"{re.escape(topic_arn)}:[0-9a-f]{{8}}(-[0-9a-f]{{4}}){{3}}"
                        r"-[0-9a-f]{12}",
                        sub), f"SubscriptionArn has an unexpected form: {sub!r}"
    return sub


def _endpoints(sns, topic_arn: str) -> set[str]:
    found: set[str] = set()
    for page in sns.get_paginator("list_subscriptions_by_topic").paginate(TopicArn=topic_arn):
        found |= {s["Endpoint"] for s in page["Subscriptions"]}
    return found


def _listed(ctx, sns, topic_arn: str, want: str) -> set[str]:
    """Poll the topic's subscriptions until ``want`` is listed; return the endpoints listed."""
    deadline = time.monotonic() + max(20.0, min(90.0, (ctx.time_left() or 900.0) - 30))
    while True:
        found = _endpoints(sns, topic_arn)
        if want in found:
            return found
        if time.monotonic() > deadline:
            raise AssertionError(f"{want!r} never listed under the topic; saw {sorted(found)!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A FIFO queue subscribed to a FIFO topic must name a FIFO DLQ: a standard DLQ is refused
    with InvalidParameter and no subscription is made, while a FIFO DLQ is accepted.
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    base = ctx.unique_name("sim2real-xsvc-fifo-dlq-")

    std_dlq = _queue(ctx, sqs, f"{base}-sdlq", fifo=False)
    fifo_dlq = _queue(ctx, sqs, f"{base}-fdlq.fifo", fifo=True)
    control_ep = _queue(ctx, sqs, f"{base}-ep1.fifo", fifo=True)
    refused_ep = _queue(ctx, sqs, f"{base}-ep2.fifo", fifo=True)

    topic_name = f"{base}.fifo"
    topic_arn = sns.create_topic(
        Name=topic_name, Attributes={"FifoTopic": "true"},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))
    assert re.fullmatch(rf"arn:aws[-a-z]*:sns:{ctx.region}:{ctx.account}:{re.escape(topic_name)}",
                        topic_arn), f"TopicArn has an unexpected form: {topic_arn!r}"

    # Control: the FIFO endpoint with a FIFO DLQ is accepted and stores the policy.
    control = _subscribe(ctx, sns, topic_arn, control_ep, fifo_dlq)
    attrs = sns.get_subscription_attributes(SubscriptionArn=control)["Attributes"]
    assert json.loads(attrs["RedrivePolicy"]) == {"deadLetterTargetArn": fifo_dlq}, (
        f"control subscription stored RedrivePolicy {attrs.get('RedrivePolicy')!r}"
    )

    # The one break: a standard DLQ for a FIFO endpoint.
    got = _refusal(lambda: sns.subscribe(
        TopicArn=topic_arn, Protocol="sqs", Endpoint=refused_ep,
        Attributes={"RedrivePolicy": json.dumps({"deadLetterTargetArn": std_dlq})},
        ReturnSubscriptionArn=True,
    ))
    assert got == ("InvalidParameter", _REFUSAL), f"a standard DLQ for a FIFO endpoint gave {got!r}"

    listed = _listed(ctx, sns, topic_arn, control_ep)
    assert refused_ep not in listed, (
        f"the refused endpoint is listed under the topic anyway: {sorted(listed)!r}"
    )

    # The same endpoint with a FIFO DLQ is accepted.
    restored = _subscribe(ctx, sns, topic_arn, refused_ep, fifo_dlq)
    attrs = sns.get_subscription_attributes(SubscriptionArn=restored)["Attributes"]
    assert (attrs["Endpoint"], json.loads(attrs["RedrivePolicy"])) == (
        refused_ep, {"deadLetterTargetArn": fifo_dlq},
    ), f"the restored subscription reads back as {attrs!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
