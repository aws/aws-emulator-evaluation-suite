"""identity-notification-topic-refuses-a-fifo-topic."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "identity-notification-topic-refuses-a-fifo-topic"
GROUP = "notifications"
SERVICES = ["ses", "sns"]


def _gone_ok(undo, *codes):
    """Cleanup that tolerates only the resource's own not-found codes."""

    def _go():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return _go


def _refusal(call):
    """(Code, Message) of the ClientError ``call`` raises; a success is itself a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted, answering {answer!r}")


def _topic(ctx, sns, name, **attributes):
    arn = sns.create_topic(
        Name=name, Attributes=attributes, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["TopicArn"]
    ctx.on_cleanup(_gone_ok(lambda a=arn: sns.delete_topic(TopicArn=a), "NotFound"))
    assert re.fullmatch(
        rf"arn:[\w-]+:sns:{re.escape(ctx.region)}:{ctx.account}:{re.escape(name)}", arn
    ), f"CreateTopic returned an ARN of unexpected form: {arn!r}"
    return arn


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """SetIdentityNotificationTopic refuses a FIFO topic with InvalidParameterValue and keeps the
    standard topic already attached; SES publishes notifications only to standard topics.

    Reference: https://docs.aws.amazon.com/ses/latest/dg/configure-sns-notifications.html
    """
    ses = ctx.client("ses")
    sns = ctx.client("sns")

    address = f"{ctx.unique_name('sim2real-xsvc-fifo-').lower()}@example.com"
    ses.verify_email_identity(EmailAddress=address)
    ctx.on_cleanup(lambda a=address: ses.delete_identity(Identity=a))

    base = ctx.unique_name("sim2real-xsvc-fifo-")
    standard = _topic(ctx, sns, base)
    fifo = _topic(ctx, sns, f"{base}.fifo", FifoTopic="true")
    assert sns.get_topic_attributes(TopicArn=fifo)["Attributes"].get("FifoTopic") == "true", (
        "the .fifo topic was not created as a FIFO topic"
    )

    # Legal neighbour: the standard topic of the same base name is accepted and stored.
    ses.set_identity_notification_topic(Identity=address, NotificationType="Bounce", SnsTopic=standard)
    before = ses.get_identity_notification_attributes(Identities=[address])[
        "NotificationAttributes"
    ][address]
    assert before.get("BounceTopic") == standard, f"standard topic not stored: {before!r}"

    got = _refusal(lambda: ses.set_identity_notification_topic(
        Identity=address, NotificationType="Bounce", SnsTopic=fifo
    ))
    assert got == ("InvalidParameterValue", f"SNS topic {fifo} is invalid."), (
        f"a FIFO topic was refused with {got!r}"
    )

    after = ses.get_identity_notification_attributes(Identities=[address])[
        "NotificationAttributes"
    ][address]
    assert after.get("BounceTopic") == standard, (
        f"the refused FIFO topic replaced the stored Bounce topic: {after!r}"
    )

    # The refusal is about the topic type, not the notification slot: Delivery refuses it too.
    got_delivery = _refusal(lambda: ses.set_identity_notification_topic(
        Identity=address, NotificationType="Delivery", SnsTopic=fifo
    ))
    assert got_delivery == ("InvalidParameterValue", f"SNS topic {fifo} is invalid."), (
        f"a FIFO Delivery topic was refused with {got_delivery!r}"
    )
    final = ses.get_identity_notification_attributes(Identities=[address])[
        "NotificationAttributes"
    ][address]
    assert "DeliveryTopic" not in final, f"a Delivery topic was stored after the refusal: {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
