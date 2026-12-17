"""send-command-notification-without-service-role-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-command-notification-without-service-role-rejected"
GROUP = "run-command-service-role"
SERVICES = ["ssm"]

_LABEL = [{"Key": "sim2real", "Value": CHECK}]


def _teardown(undo, *not_found: str):
    """Run ``undo()`` at cleanup; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """Code and message of the refusal ``fn`` meets; an accepted send fails the check."""
    try:
        sent = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the send was expected to be refused, yet it was accepted: {sent!r}")


def _accepted(fn) -> str:
    """The command id once the new role is usable; it reads as InvalidRole until IAM propagates."""
    last = None
    for attempt in range(8):
        try:
            return fn()["Command"]["CommandId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRole":
                raise
            last = exc.response["Error"]["Message"]
        time.sleep(2 ** min(attempt, 4))
    raise AssertionError(f"the role was still refused after propagation: {last!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """SendCommand with a NotificationConfig but no ServiceRoleArn is refused with InvalidRole and
    creates no command, while the same request carrying a role SSM may assume is accepted.
    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/monitoring-sns-notifications.html
    """
    ssm, iam, sns = ctx.client("ssm"), ctx.client("iam"), ctx.client("sns")
    topic = sns.create_topic(Name=ctx.unique_name("sim2real-rcnorole-"), Tags=_LABEL)["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic), "NotFound"))

    role = ctx.unique_name("sim2real-rcnorole-")
    role_arn = iam.create_role(
        RoleName=role,
        Tags=_LABEL,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "ssm.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }],
        }),
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role,
        PolicyName="notify",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "sns:Publish", "Resource": topic}],
        }),
    )
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="notify"), "NoSuchEntity")
    )

    document = ctx.unique_name("sim2real-rcnorole-doc-")
    ssm.create_document(
        Name=document,
        DocumentType="Command",
        DocumentFormat="JSON",
        Content=json.dumps({
            "schemaVersion": "2.2",
            "description": "Prints the date.",
            "mainSteps": [
                {"action": "aws:runShellScript", "name": "stamp", "inputs": {"runCommand": ["date"]}}
            ],
        }),
        Tags=_LABEL,
    )
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=document), "InvalidDocument"))
    # Targets a tag that only this check could have set and set on nothing, so no node runs it.
    marker = ctx.unique_name("sim2real-rcnorole-sel-")
    request = {
        "DocumentName": document,
        "Targets": [{"Key": f"tag:{marker}", "Values": [marker]}],
        "NotificationConfig": {
            "NotificationArn": topic,
            "NotificationEvents": ["Success", "Failed"],
            "NotificationType": "Invocation",
        },
    }

    first = _accepted(lambda: ssm.send_command(ServiceRoleArn=role_arn, **request))

    got = _refusal(lambda: ssm.send_command(**request))
    assert got == ("InvalidRole", "ServiceRoleArn is a required parameter to enable notification."), (
        f"a notification request with no ServiceRoleArn was refused as {got!r}"
    )

    second = _accepted(lambda: ssm.send_command(ServiceRoleArn=role_arn, **request))
    assert second != first, "two accepted sends returned the same CommandId"

    deadline = time.monotonic() + 60
    while True:
        listed = {
            c["CommandId"]
            for page in ssm.get_paginator("list_commands").paginate(
                Filters=[{"key": "DocumentName", "value": document}]
            )
            for c in page["Commands"]
        }
        if listed == {first, second} or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert listed == {first, second}, (
        f"the document has {len(listed)} command(s); expected only the two accepted sends "
        f"(both present: {first in listed and second in listed})"
    )

    for command_id in (first, second):
        deadline = time.monotonic() + 120
        while True:
            command = ssm.list_commands(CommandId=command_id)["Commands"][0]
            if command["Status"] not in ("Pending", "InProgress", "Cancelling"):
                break
            assert time.monotonic() < deadline, f"a nodeless command stayed {command['Status']!r}"
            time.sleep(2)
        assert (command["Status"], command["TargetCount"]) == ("Success", 0), (
            f"a command matching no node ended {command['Status']!r} "
            f"with {command['TargetCount']} target(s)"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
