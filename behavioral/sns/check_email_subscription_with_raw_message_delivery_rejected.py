"""email-subscription-with-raw-message-delivery-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "email-subscription-with-raw-message-delivery-rejected"
GROUP = "subscription-attributes"
SERVICES = ["sns"]

_LABEL = [{"Key": "sim2real", "Value": "sns-email-raw-delivery"}]
_MAILBOX = "success@simulator.amazonses.com"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on anything but the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises AssertionError instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _email_rows(ctx, sns, topic_arn: str, want: int) -> list[dict]:
    """The topic's email-family subscriptions, polled until ``want`` rows are listed."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(60.0, left - 30.0))
    while True:
        rows = []
        for page in sns.get_paginator("list_subscriptions_by_topic").paginate(TopicArn=topic_arn):
            rows += [s for s in page["Subscriptions"] if s["Protocol"].startswith("email")]
        if len(rows) >= want or time.monotonic() > deadline:
            return rows
        time.sleep(1.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Subscribe refuses RawMessageDelivery for the email and email-json protocols with
    InvalidParameter, whether true or false, and creates nothing; without it the email pends.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/sns-large-payload-raw-message-delivery.html
    """
    sns = ctx.client("sns")
    topic_arn = sns.create_topic(Name=ctx.unique_name("sim2real-sns-emailraw-"),
                                 Tags=_LABEL)["TopicArn"]
    # Deleting the topic also removes its pending email subscriptions, which cannot be unsubscribed.
    ctx.on_cleanup(_teardown(lambda a=topic_arn: sns.delete_topic(TopicArn=a), "NotFound"))

    for protocol in ("email", "email-json"):
        for flag in ("true", "false"):
            got = _refusal(lambda p=protocol, f=flag: sns.subscribe(
                TopicArn=topic_arn, Protocol=p, Endpoint=_MAILBOX,
                Attributes={"RawMessageDelivery": f}, ReturnSubscriptionArn=True))
            want = ("InvalidParameter", "Invalid parameter: Attributes Reason: Delivery "
                    f"protocol [{protocol}] does not support raw message delivery.")
            assert got == want, (
                f"{protocol} with RawMessageDelivery={flag!r}: expected {want!r}, got {got!r}")
    assert _email_rows(ctx, sns, topic_arn, 0) == [], "a refused subscribe left a subscription"

    pending = sns.subscribe(TopicArn=topic_arn, Protocol="email",
                            Endpoint=_MAILBOX)["SubscriptionArn"]
    assert pending == "pending confirmation", (
        f"an email subscribe without the attribute must pend, got SubscriptionArn {pending!r}")
    rows = _email_rows(ctx, sns, topic_arn, 1)
    listed = [(r["Protocol"], r["Endpoint"], r["SubscriptionArn"]) for r in rows]
    assert listed == [("email", _MAILBOX, "PendingConfirmation")], (
        f"the topic must list exactly the one pending email subscription, got {listed!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
