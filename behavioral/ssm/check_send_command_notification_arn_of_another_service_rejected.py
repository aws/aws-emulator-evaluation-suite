"""send-command-notification-arn-of-another-service-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-command-notification-arn-of-another-service-rejected"
GROUP = "run-command-notifications"
SERVICES = ["ssm"]

# A well-formed instance id no account owns, so no accepted request can run anything.
_ABSENT_INSTANCE = "i-0f00000000000000a"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an accepted call raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but was accepted: {answer!r}")


def _notifier(ctx, iam, sns):
    """The check's own topic and a role Run Command may use to publish to it."""
    topic_name = ctx.unique_name("sim2real-rc-status-")
    topic_arn = sns.create_topic(Name=topic_name, Tags=[{"Key": "sim2real", "Value": CHECK}])[
        "TopicArn"
    ]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))
    assert re.fullmatch(
        rf"arn:aws:sns:{re.escape(ctx.region)}:{ctx.account}:{re.escape(topic_name)}", topic_arn
    ), f"CreateTopic returned a TopicArn of unexpected shape ({len(topic_arn)} chars)"
    role_name = ctx.unique_name("sim2real-rc-notify-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "ssm.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws:iam::{ctx.account}:role/{re.escape(role_name)}", role_arn), (
        f"CreateRole returned a role Arn of unexpected shape ({len(role_arn)} chars)"
    )
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName="publish",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "sns:Publish", "Resource": topic_arn}],
        }),
    )
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="publish"),
            "NoSuchEntity",
        )
    )
    return topic_arn, role_arn


def _command_document(ctx, ssm) -> str:
    name = ctx.unique_name("sim2real-rc-noop-")
    content = {
        "schemaVersion": "2.2",
        "description": "Runs the shell builtin true.",
        "mainSteps": [
            {"action": "aws:runShellScript", "name": "noop", "inputs": {"runCommand": ["true"]}}
        ],
    }
    ssm.create_document(
        Name=name,
        DocumentType="Command",
        DocumentFormat="JSON",
        Content=json.dumps(content),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=name), "InvalidDocument"))
    return name


def _past_notification_checks(ssm, request: dict) -> tuple[str, str]:
    """The refusal of a request whose notification settings are valid, once the new role has
    propagated (a fresh role first reads as InvalidRole)."""
    for attempt in range(8):
        got = _refusal(lambda: ssm.send_command(**request))
        if got[0] != "InvalidRole" or attempt == 7:
            return got
        time.sleep(2 ** min(attempt, 4))
    return got


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """SendCommand refuses a NotificationArn that is not an SNS topic ARN with
    InvalidNotificationConfig, while the same request naming an SNS topic passes that validation.
    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/monitoring-sns-rc-send.html
    """
    ssm = ctx.client("ssm")
    topic_arn, role_arn = _notifier(ctx, ctx.client("iam"), ctx.client("sns"))
    document = _command_document(ctx, ssm)
    topic_name = topic_arn.rsplit(":", 1)[1]

    def request(notification_arn: str) -> dict:
        return {
            "InstanceIds": [_ABSENT_INSTANCE],
            "DocumentName": document,
            "ServiceRoleArn": role_arn,
            "NotificationConfig": {
                "NotificationArn": notification_arn,
                "NotificationEvents": ["All"],
                "NotificationType": "Command",
            },
        }

    control = _past_notification_checks(ssm, request(topic_arn))
    assert control == ("InvalidInstanceId", "Instances not in a valid state for account"), (
        f"with the SNS topic the request was refused as {control!r}; it should pass the "
        "notification checks and stop only at the absent instance"
    )

    queue_arn = f"arn:aws:sqs:{ctx.region}:{ctx.account}:{topic_name}"
    code, message = _refusal(lambda: ssm.send_command(**request(queue_arn)))
    assert (code, message) == (
        "InvalidNotificationConfig",
        f"NotificationArn is invalid, should be arn:aws:sns:{ctx.region}:<accountId>:<topic>.",
    ), f"an SQS ARN as NotificationArn was refused as {(code, message)!r}"

    again = _past_notification_checks(ssm, request(topic_arn))
    assert again == control, (
        f"restoring the SNS topic ARN gave {again!r}, not the control's {control!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
