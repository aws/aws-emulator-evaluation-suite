"""subscribe-sms-to-a-number-outside-e164-rejected-and-creates-nothing."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "subscribe-sms-to-a-number-outside-e164-rejected-and-creates-nothing"
GROUP = "subscription-validation"
SERVICES = ["sns"]

_TAG = {"Key": "sim2real", "Value": "subscribe-sms-e164"}
_MAILBOX = "success@simulator.amazonses.com"
# Letters where digits belong, so no reading of it is a dialable number.
_NOT_E164 = "sim2real-not-a-number"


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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises naming its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {answer!r}")


def _listed(sns, topic_arn: str) -> list:
    """Every (Protocol, Endpoint) listed under the topic, all pages."""
    rows = []
    for page in sns.get_paginator("list_subscriptions_by_topic").paginate(TopicArn=topic_arn):
        rows.extend((s["Protocol"], s["Endpoint"]) for s in page["Subscriptions"])
    return rows


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Subscribe with the sms protocol and an endpoint that is not an E.164 number is refused
    with InvalidParameter and lists nothing, while the same topic accepts another subscriber.

    Reference: https://docs.aws.amazon.com/sns/latest/api/API_Subscribe.html
    Reference: https://docs.aws.amazon.com/sns/latest/dg/sms_sending-overview.html
    """
    sns = ctx.client("sns")
    topic_arn = sns.create_topic(Name=ctx.unique_name("sim2real-subsms-"), Tags=[_TAG])["TopicArn"]
    # Deleting the topic also removes any subscription under it, pending or not.
    ctx.on_cleanup(_teardown(lambda a=topic_arn: sns.delete_topic(TopicArn=a), "NotFound"))

    got = _refusal(lambda: sns.subscribe(TopicArn=topic_arn, Protocol="sms", Endpoint=_NOT_E164))
    expected = ("InvalidParameter", f"Invalid SMS endpoint: {_NOT_E164}")
    assert got == expected, f"Subscribe sms {_NOT_E164!r} answered {got!r}, expected {expected!r}"

    accepted = sns.subscribe(TopicArn=topic_arn, Protocol="email", Endpoint=_MAILBOX)
    assert accepted.get("SubscriptionArn") == "pending confirmation", (
        f"the control subscriber was answered {accepted!r}, expected 'pending confirmation'"
    )

    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(60.0, left - 30.0))
    rows = _listed(sns, topic_arn)
    while not rows:
        if time.monotonic() > deadline:
            raise AssertionError("the control subscription never listed under its topic")
        time.sleep(1.0)
        rows = _listed(sns, topic_arn)
    assert rows == [("email", _MAILBOX)], (
        f"the topic lists {rows!r}; expected only the control subscriber and no sms endpoint"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
