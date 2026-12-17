"""identity-notification-topic-on-a-cmk-needs-a-key-grant-for-ses."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "identity-notification-topic-on-a-cmk-needs-a-key-grant-for-ses"
GROUP = "notifications"
SERVICES = ["kms", "ses", "sns"]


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


def _retire_key(kms, key_id):
    """Schedule the key's deletion at the shortest window; an already-pending key is confirmed."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "NotFoundException":
            return
        if code != "KMSInvalidStateException":
            raise
        state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
        if state != "PendingDeletion":
            raise


def _key_policy(account, partition, *, ses_may_use):
    statements = [{
        "Sid": "AccountAdministers",
        "Effect": "Allow",
        "Principal": {"AWS": f"arn:{partition}:iam::{account}:root"},
        "Action": "kms:*",
        "Resource": "*",
    }]
    if ses_may_use:
        statements.append({
            "Sid": "SesPublishesEncrypted",
            "Effect": "Allow",
            "Principal": {"Service": "ses.amazonaws.com"},
            "Action": ["kms:GenerateDataKey", "kms:Decrypt"],
            "Resource": "*",
        })
    return json.dumps({"Version": "2012-10-17", "Statement": statements})


@tags(
    "axis:rejection",
    "cap:c7",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """SetIdentityNotificationTopic refuses a topic encrypted with a customer key whose policy does
    not let SES use it, and the identical call succeeds once the key policy grants SES.

    Reference: https://docs.aws.amazon.com/ses/latest/dg/configure-sns-notifications.html
    """
    kms = ctx.client("kms")
    ses = ctx.client("ses")
    sns = ctx.client("sns")

    key = kms.create_key(
        Description=ctx.unique_name("sim2real-xsvc-cmk-"),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    ctx.on_cleanup(lambda k=key["KeyId"]: _retire_key(kms, k))
    key_arn = key["Arn"]
    assert re.fullmatch(
        rf"arn:[\w-]+:kms:{re.escape(ctx.region)}:{ctx.account}:key/[0-9a-f-]{{36}}", key_arn
    ), f"CreateKey returned an ARN of unexpected form: {key_arn!r}"
    partition = key_arn.split(":")[1]
    kms.put_key_policy(
        KeyId=key_arn, PolicyName="default",
        Policy=_key_policy(ctx.account, partition, ses_may_use=False),
    )

    address = f"{ctx.unique_name('sim2real-xsvc-cmk-').lower()}@example.com"
    ses.verify_email_identity(EmailAddress=address)
    ctx.on_cleanup(lambda a=address: ses.delete_identity(Identity=a))

    name = ctx.unique_name("sim2real-xsvc-cmk-")
    topic = sns.create_topic(
        Name=name, Attributes={"KmsMasterKeyId": key_arn},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TopicArn"]
    ctx.on_cleanup(_gone_ok(lambda a=topic: sns.delete_topic(TopicArn=a), "NotFound"))
    assert sns.get_topic_attributes(TopicArn=topic)["Attributes"].get("KmsMasterKeyId") == key_arn, (
        "the topic does not report the customer key it was created with"
    )

    got = _refusal(lambda: ses.set_identity_notification_topic(
        Identity=address, NotificationType="Bounce", SnsTopic=topic
    ))
    assert got == ("InvalidParameterValue", f"SNS topic {topic} is invalid."), (
        f"a topic on a key SES may not use was refused with {got!r}"
    )
    unset = ses.get_identity_notification_attributes(Identities=[address])[
        "NotificationAttributes"
    ][address]
    assert "BounceTopic" not in unset, f"the refused topic was stored: {unset!r}"

    kms.put_key_policy(
        KeyId=key_arn, PolicyName="default",
        Policy=_key_policy(ctx.account, partition, ses_may_use=True),
    )
    # A key policy change propagates without a readable signal: retry the identical call, bounded.
    for attempt in range(8):
        try:
            ses.set_identity_notification_topic(
                Identity=address, NotificationType="Bounce", SnsTopic=topic
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValue" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 16))
    stored = ses.get_identity_notification_attributes(Identities=[address])[
        "NotificationAttributes"
    ][address]
    assert stored.get("BounceTopic") == topic, (
        f"after the key policy granted SES the topic was not stored: {stored!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
