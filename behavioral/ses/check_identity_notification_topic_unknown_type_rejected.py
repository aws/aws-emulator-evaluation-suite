"""identity-notification-topic-unknown-type-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "identity-notification-topic-unknown-type-rejected"
GROUP = "identity"
SERVICES = ["ses"]


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that tolerates only the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _publishable_topic(ctx, sns, label: str) -> str:
    """An SNS topic whose policy lets SES in this account publish to it."""
    name = ctx.unique_name(f"sim2real-ntype-{label}-")
    arn = sns.create_topic(Name=name, Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda a=arn: sns.delete_topic(TopicArn=a), "NotFound"))
    assert re.fullmatch(
        rf"arn:[^:]+:sns:{re.escape(ctx.region)}:{re.escape(ctx.account)}:{re.escape(name)}", arn
    ), f"CreateTopic answered {arn!r}, not the ARN of topic {name!r} in this account and Region"
    statement = {
        "Effect": "Allow",
        "Principal": {"Service": "ses.amazonaws.com"},
        "Action": "SNS:Publish",
        "Resource": arn,
        "Condition": {"StringEquals": {"AWS:SourceAccount": ctx.account}},
    }
    sns.set_topic_attributes(
        TopicArn=arn,
        AttributeName="Policy",
        AttributeValue=json.dumps({"Version": "2012-10-17", "Statement": [statement]}),
    )
    return arn


def _topics(ses, identity: str) -> dict:
    """The identity's three notification topic slots, None where unset."""
    attrs = ses.get_identity_notification_attributes(Identities=[identity])["NotificationAttributes"]
    assert identity in attrs, f"no notification attributes for {identity!r}: {attrs!r}"
    return {k: attrs[identity].get(f"{k}Topic") for k in ("Bounce", "Complaint", "Delivery")}


def _settled(ses, identity: str, want: dict) -> dict:
    """The topic slots once they equal ``want``, or the last read when 30 s pass first."""
    deadline = time.monotonic() + 30
    while True:
        slots = _topics(ses, identity)
        if slots == want or time.monotonic() > deadline:
            return slots
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """SetIdentityNotificationTopic accepts only Bounce, Complaint or Delivery as NotificationType;
    another event name is refused and leaves every topic slot as it was.

    Reference: https://docs.aws.amazon.com/ses/latest/APIReference/API_SetIdentityNotificationTopic.html
    """
    ses = ctx.client("ses")
    sns = ctx.client("sns")
    sender = f"{ctx.unique_name('sim2real-ntype-')}@example.com"
    ses.verify_email_identity(EmailAddress=sender)
    ctx.on_cleanup(lambda s=sender: ses.delete_identity(Identity=s))

    bounce_arn = _publishable_topic(ctx, sns, "b")
    delivery_arn = _publishable_topic(ctx, sns, "d")
    ses.set_identity_notification_topic(Identity=sender, NotificationType="Bounce", SnsTopic=bounce_arn)
    ses.set_identity_notification_topic(
        Identity=sender, NotificationType="Delivery", SnsTopic=delivery_arn
    )
    want = {"Bounce": bounce_arn, "Complaint": None, "Delivery": delivery_arn}
    before = _settled(ses, sender, want)
    assert before == want, (
        f"each NotificationType must fill only its own slot; got {before!r}"
    )

    refused = _refusal(
        lambda: ses.set_identity_notification_topic(
            Identity=sender, NotificationType="Open", SnsTopic=bounce_arn
        )
    )
    assert refused == (
        "ValidationError",
        "1 validation error detected: Value at 'notificationType' failed to satisfy constraint: "
        "Member must satisfy enum value set: [Bounce, Complaint, Delivery]",
    ), f"an unknown NotificationType 'Open' was answered with {refused!r}"
    after = _topics(ses, sender)
    assert after == before, f"the refused call changed the topic slots from {before!r} to {after!r}"

    # The legal neighbour: the same call naming the one unset type succeeds and fills that slot.
    ses.set_identity_notification_topic(
        Identity=sender, NotificationType="Complaint", SnsTopic=bounce_arn
    )
    want = {"Bounce": bounce_arn, "Complaint": bounce_arn, "Delivery": delivery_arn}
    filled = _settled(ses, sender, want)
    assert filled == want, (
        f"NotificationType 'Complaint' must set only the Complaint slot; got {filled!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
