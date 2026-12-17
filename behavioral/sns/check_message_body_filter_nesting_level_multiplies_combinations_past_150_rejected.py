"""message-body-filter-nesting-level-multiplies-combinations-past-150-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "message-body-filter-nesting-level-multiplies-combinations-past-150-rejected"
GROUP = "filter-policy-limits"
SERVICES = ["sns"]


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


def _values(count: int) -> list[str]:
    return [f"sku-{i:03d}" for i in range(count)]


def _deep(count: int) -> dict:
    """One leaf three levels down holding ``count`` values: count x 3 combinations."""
    return {"order": {"line": {"sku": _values(count)}}}


def _stored(sns, sub: str) -> dict:
    return json.loads(sns.get_subscription_attributes(SubscriptionArn=sub)["Attributes"]["FilterPolicy"])


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Under FilterPolicyScope=MessageBody a leaf's nesting level multiplies its value count: 50 values
    three levels deep (150) are stored, 51 (153) refused, while 51 values at the top level are stored.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/subscription-filter-policy-constraints.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")

    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-behav-snsnest-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    topic = sns.create_topic(Name=ctx.unique_name("sim2real-behav-snsnest-"),
                             Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda t=topic: sns.delete_topic(TopicArn=t), "NotFound"))

    at_limit = _deep(50)
    sub = sns.subscribe(TopicArn=topic, Protocol="sqs", Endpoint=queue_arn, ReturnSubscriptionArn=True,
                        Attributes={"FilterPolicyScope": "MessageBody",
                                    "FilterPolicy": json.dumps(at_limit)})["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda s=sub: sns.unsubscribe(SubscriptionArn=s), "NotFound"))
    assert _stored(sns, sub) == at_limit, "50 values three levels deep (150 combinations) must be stored"

    got = _refusal(lambda: sns.set_subscription_attributes(
        SubscriptionArn=sub, AttributeName="FilterPolicy", AttributeValue=json.dumps(_deep(51))))
    expected = ("InvalidParameter", "Invalid parameter: FilterPolicy: Filter policy is too complex")
    assert got == expected, f"51 values three levels deep: expected {expected!r}, got {got!r}"
    assert _stored(sns, sub) == at_limit, "the refused update replaced the stored policy"

    flat = {"sku": _values(51)}
    sns.set_subscription_attributes(SubscriptionArn=sub, AttributeName="FilterPolicy",
                                    AttributeValue=json.dumps(flat))
    assert _stored(sns, sub) == flat, "the same 51 values at the top level (51 combinations) must be stored"
    scope = sns.get_subscription_attributes(SubscriptionArn=sub)["Attributes"].get("FilterPolicyScope")
    assert scope == "MessageBody", f"the subscription's scope read back as {scope!r}, not 'MessageBody'"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
