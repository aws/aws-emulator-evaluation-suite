"""create-topic-with-a-delivery-policy-over-3600-seconds-of-retries-rejected-and-creates-nothing."""
from __future__ import annotations

import json
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-topic-with-a-delivery-policy-over-3600-seconds-of-retries-rejected-and-creates-nothing"
GROUP = "delivery-policy"
SERVICES = ["sns"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; a success raises with what it returned."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _retry_policy(**fields) -> str:
    return json.dumps({"http": {"defaultHealthyRetryPolicy": fields}})


def _stored_retry_policy(sns, topic_arn: str) -> dict:
    """The healthy retry policy the topic's stored DeliveryPolicy holds."""
    raw = sns.get_topic_attributes(TopicArn=topic_arn)["Attributes"].get("DeliveryPolicy")
    assert raw, f"the topic reports no DeliveryPolicy: {raw!r}"
    return json.loads(raw)["http"]["defaultHealthyRetryPolicy"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateTopic carrying an HTTP retry policy of more than 3600 s of retries is refused and
    creates no topic; the same name with exactly 3600 s creates the topic holding that policy.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/sns-message-delivery-retries.html
    """
    sns = ctx.client("sns")
    name = ctx.unique_name("sim2real-behav-sns-createdp-")
    arn = f"arn:{sns.meta.partition}:sns:{ctx.region}:{ctx.account}:{name}"
    # Registered before the refused create, so an accepted one is still deleted.
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=arn), "NotFound"))
    tag_list = [{"Key": "sim2real", "Value": CHECK}]
    over = {"minDelayTarget": 120, "maxDelayTarget": 120, "numRetries": 31,
            "numMinDelayRetries": 31}
    got = _refusal(lambda: sns.create_topic(
        Name=name, Tags=tag_list, Attributes={"DeliveryPolicy": _retry_policy(**over)}))
    assert got == ("InvalidParameter",
                   "Invalid parameter: Attributes Reason: DeliveryPolicy: "
                   "http.defaultHealthyRetryPolicy: Total policy retry time cannot be greater "
                   "than 3600 seconds"), (
        f"CreateTopic with 31 retries of 120 s was refused with {got!r}"
    )
    got = _refusal(lambda: sns.get_topic_attributes(TopicArn=arn))
    assert got == ("NotFound", "Topic does not exist"), (
        f"the refused CreateTopic left a readable topic: {got!r}"
    )

    at_limit = dict(over, numRetries=30, numMinDelayRetries=30)
    created = sns.create_topic(
        Name=name, Tags=tag_list, Attributes={"DeliveryPolicy": _retry_policy(**at_limit)}
    )["TopicArn"]
    assert re.fullmatch(
        rf"arn:[^:]+:sns:{re.escape(ctx.region)}:{ctx.account}:{re.escape(name)}", created
    ), f"CreateTopic returned {created!r}, not an ARN for topic {name!r}"
    assert created == arn, f"CreateTopic returned {created!r}, not the ARN its name gives"
    stored = _stored_retry_policy(sns, created)
    assert stored == at_limit, f"30 retries of 120 s were stored as {stored!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
