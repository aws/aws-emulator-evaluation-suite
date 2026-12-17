"""filter-policy-wildcard-complexity-over-one-hundred-points-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "filter-policy-wildcard-complexity-over-one-hundred-points-rejected"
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


def _globs(field: str, count: int) -> dict:
    """``count`` single-wildcard patterns on one attribute: (1 point each) x count patterns."""
    return {field: [{"wildcard": f"{field}{i}-*"} for i in range(count)]}


def _stored(sns, sub: str) -> dict:
    return json.loads(sns.get_subscription_attributes(SubscriptionArn=sub)["Attributes"]["FilterPolicy"])


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Wildcard complexity (per field: summed pattern points x pattern count) is capped at 100 across
    the policy: 10x10 and 7x7+7x7 are stored, 11x11 and 7x7+8x8 are refused, the stored policy kept.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/subscription-filter-policy-constraints.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")

    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-behav-snswcx-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    topic = sns.create_topic(Name=ctx.unique_name("sim2real-behav-snswcx-"),
                             Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda t=topic: sns.delete_topic(TopicArn=t), "NotFound"))

    one_field_at = _globs("a", 10)
    sub = sns.subscribe(TopicArn=topic, Protocol="sqs", Endpoint=queue_arn, ReturnSubscriptionArn=True,
                        Attributes={"FilterPolicy": json.dumps(one_field_at)})["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda s=sub: sns.unsubscribe(SubscriptionArn=s), "NotFound"))
    assert _stored(sns, sub) == one_field_at, "ten single-wildcard patterns (100 points) must be stored"

    expected = ("InvalidParameter", "Invalid parameter: Wildcard complexity too high")
    for label, over in (("11 patterns on one field", _globs("a", 11)),
                        ("7 and 8 patterns on two fields", {**_globs("a", 7), **_globs("b", 8)})):
        got = _refusal(lambda p=over: sns.set_subscription_attributes(
            SubscriptionArn=sub, AttributeName="FilterPolicy", AttributeValue=json.dumps(p)))
        assert got == expected, f"{label}: expected {expected!r}, got {got!r}"
        assert _stored(sns, sub) == one_field_at, (
            f"{label}: the refused update replaced the stored policy")

    two_fields_at = {**_globs("a", 7), **_globs("b", 7)}
    sns.set_subscription_attributes(SubscriptionArn=sub, AttributeName="FilterPolicy",
                                    AttributeValue=json.dumps(two_fields_at))
    assert _stored(sns, sub) == two_fields_at, "7 and 7 patterns on two fields (98 points) must be stored"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
