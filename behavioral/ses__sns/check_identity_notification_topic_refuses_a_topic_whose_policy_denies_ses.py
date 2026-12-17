"""identity-notification-topic-refuses-a-topic-whose-policy-denies-ses."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "identity-notification-topic-refuses-a-topic-whose-policy-denies-ses"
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


def _policy(topic, account, *, deny_ses):
    statements = [{
        "Sid": "OwnerManages",
        "Effect": "Allow",
        "Principal": {"AWS": account},
        "Action": ["sns:Publish", "sns:GetTopicAttributes", "sns:SetTopicAttributes", "sns:Subscribe"],
        "Resource": topic,
    }, {
        "Sid": "SesPublishes",
        "Effect": "Allow",
        "Principal": {"Service": "ses.amazonaws.com"},
        "Action": "sns:Publish",
        "Resource": topic,
        "Condition": {"StringEquals": {"AWS:SourceAccount": account}},
    }]
    if deny_ses:
        statements.append({
            "Sid": "SesBlocked",
            "Effect": "Deny",
            "Principal": {"Service": "ses.amazonaws.com"},
            "Action": "sns:Publish",
            "Resource": topic,
        })
    return json.dumps({"Version": "2012-10-17", "Statement": statements})


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """SetIdentityNotificationTopic refuses a topic whose policy explicitly denies SES sns:Publish,
    beside an allow, and the identical call succeeds once the deny is removed.

    Reference: https://docs.aws.amazon.com/ses/latest/dg/configure-sns-notifications.html
    """
    ses = ctx.client("ses")
    sns = ctx.client("sns")

    address = f"{ctx.unique_name('sim2real-xsvc-deny-').lower()}@example.com"
    ses.verify_email_identity(EmailAddress=address)
    ctx.on_cleanup(lambda a=address: ses.delete_identity(Identity=a))

    topic = _topic(ctx, sns, ctx.unique_name("sim2real-xsvc-deny-"))
    sns.set_topic_attributes(
        TopicArn=topic, AttributeName="Policy",
        AttributeValue=_policy(topic, ctx.account, deny_ses=True),
    )
    held = json.loads(sns.get_topic_attributes(TopicArn=topic)["Attributes"]["Policy"])
    assert "SesBlocked" in {s.get("Sid") for s in held["Statement"]}, f"deny not stored: {held!r}"

    got = _refusal(lambda: ses.set_identity_notification_topic(
        Identity=address, NotificationType="Complaint", SnsTopic=topic
    ))
    assert got == ("InvalidParameterValue", f"SNS topic {topic} is invalid."), (
        f"a topic denying SES was refused with {got!r}"
    )
    unset = ses.get_identity_notification_attributes(Identities=[address])[
        "NotificationAttributes"
    ][address]
    assert "ComplaintTopic" not in unset, f"the refused topic was stored: {unset!r}"

    sns.set_topic_attributes(
        TopicArn=topic, AttributeName="Policy",
        AttributeValue=_policy(topic, ctx.account, deny_ses=False),
    )
    # A topic policy change propagates without a readable signal: retry the identical call, bounded.
    for attempt in range(8):
        try:
            ses.set_identity_notification_topic(
                Identity=address, NotificationType="Complaint", SnsTopic=topic
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValue" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 16))
    stored = ses.get_identity_notification_attributes(Identities=[address])[
        "NotificationAttributes"
    ][address]
    assert stored.get("ComplaintTopic") == topic, (
        f"after the deny was removed the topic was not stored: {stored!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
