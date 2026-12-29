"""subscribe-email-with-a-malformed-address-rejected-and-creates-nothing."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "subscribe-email-with-a-malformed-address-rejected-and-creates-nothing"
GROUP = "subscription-validation"
SERVICES = ["sns"]

_TAG = {"Key": "sim2real", "Value": "subscribe-email-malformed"}
_MAILBOX = "success@simulator.amazonses.com"
# No "@", so no reading of it names a mailbox.
_MALFORMED = "sim2real-not-a-mailbox"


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


def _endpoints(sns, topic_arn: str) -> list:
    """Every (Protocol, Endpoint, SubscriptionArn) listed under the topic, all pages."""
    rows = []
    for page in sns.get_paginator("list_subscriptions_by_topic").paginate(TopicArn=topic_arn):
        rows.extend((s["Protocol"], s["Endpoint"], s["SubscriptionArn"]) for s in page["Subscriptions"])
    return rows


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Subscribe with the email protocol and an endpoint that is not an address is refused with
    InvalidParameter and lists nothing, while a well-formed address is accepted as pending.

    Reference: https://docs.aws.amazon.com/sns/latest/api/API_Subscribe.html
    """
    sns = ctx.client("sns")
    topic_arn = sns.create_topic(Name=ctx.unique_name("sim2real-submail-"), Tags=[_TAG])["TopicArn"]
    # Deleting the topic also removes a subscription still pending confirmation.
    ctx.on_cleanup(_teardown(lambda a=topic_arn: sns.delete_topic(TopicArn=a), "NotFound"))

    got = _refusal(lambda: sns.subscribe(TopicArn=topic_arn, Protocol="email", Endpoint=_MALFORMED))
    expected = ("InvalidParameter", "Invalid parameter: Email address")
    assert got == expected, f"Subscribe email {_MALFORMED!r} answered {got!r}, expected {expected!r}"

    accepted = sns.subscribe(TopicArn=topic_arn, Protocol="email", Endpoint=_MAILBOX)
    assert accepted.get("SubscriptionArn") == "pending confirmation", (
        f"a well-formed address was answered {accepted!r}, expected 'pending confirmation'"
    )

    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(60.0, left - 30.0))
    rows = _endpoints(sns, topic_arn)
    while not rows:
        if time.monotonic() > deadline:
            raise AssertionError("the accepted email subscription never listed under its topic")
        time.sleep(1.0)
        rows = _endpoints(sns, topic_arn)
    assert rows == [("email", _MAILBOX, "PendingConfirmation")], (
        f"the topic lists {rows!r}; expected only the accepted address, pending"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
