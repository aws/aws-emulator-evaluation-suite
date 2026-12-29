"""send-command-notification-role-that-does-not-exist-rejected."""
from __future__ import annotations

import json
import re
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-command-notification-role-that-does-not-exist-rejected"
GROUP = "run-command"
SERVICES = ["ssm"]

_COMMAND_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_TERMINAL = ("Success", "Cancelled", "Failed", "TimedOut")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; an acceptance raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was accepted, answering {result.get('Command', result)!r}")


def _send_once_role_is_usable(ssm, request: dict, deadline: float) -> dict:
    """Sends until the new role is visible to Systems Manager, which refuses it as InvalidRole at first."""
    delay = 2.0
    for _ in range(10):
        try:
            return ssm.send_command(**request)["Command"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRole" or time.monotonic() > deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 1.5, 15.0)
    raise AssertionError("a role that now exists was still refused as InvalidRole after 10 sends")


def _commands_marked(ssm, marker: str, since: datetime, deadline: float) -> dict:
    """Every command carrying ``marker`` as its comment, invoked since ``since``, by id."""
    found, token = {}, None
    while True:
        assert time.monotonic() < deadline, "ListCommands was still paging at the deadline"
        page = ssm.list_commands(
            Filters=[{"key": "InvokedAfter", "value": since.strftime("%Y-%m-%dT%H:%M:%SZ")}],
            **({"NextToken": token} if token else {}),
        )
        for command in page["Commands"]:
            if command.get("Comment") == marker:
                found[command["CommandId"]] = command
        token = page.get("NextToken")
        if not token:
            return found


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """SendCommand with notifications refuses a ServiceRoleArn naming no role with InvalidRole and
    records no command; once a role of that name exists and trusts Systems Manager, the identical
    request is accepted and lists that role and topic.
    """
    ssm = ctx.client("ssm")
    iam = ctx.client("iam")
    sns = ctx.client("sns")
    left = ctx.time_left()
    left = 300.0 if left is None else left
    deadline = time.monotonic() + max(30.0, left - 60.0)
    since = datetime.now(timezone.utc) - timedelta(minutes=5)

    topic_arn = sns.create_topic(
        Name=ctx.unique_name("sim2real-behav-cmdnotify-"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TopicArn"]
    ctx.on_cleanup(_teardown(lambda t=topic_arn: sns.delete_topic(TopicArn=t), "NotFound"))

    role_name = ctx.unique_name("sim2real-behav-cmdnotify-")
    role_arn = f"arn:aws:iam::{ctx.account}:role/{role_name}"
    marker = ctx.unique_name("sim2real-nodeless-")
    request = {
        "DocumentName": "AWS-RunShellScript",
        "Parameters": {"commands": ["echo notified"]},
        # A tag only this check could set, on no node, so nothing runs the command.
        "Targets": [{"Key": f"tag:{marker}", "Values": [marker]}],
        "Comment": marker,
        "ServiceRoleArn": role_arn,
        "NotificationConfig": {
            "NotificationArn": topic_arn,
            "NotificationEvents": ["All"],
            "NotificationType": "Command",
        },
    }

    refused = _refusal(lambda: ssm.send_command(**request))
    assert refused == ("InvalidRole", "ServiceRoleArn is not valid"), (
        f"a notification ServiceRoleArn naming no role was refused as {refused!r}"
    )
    assert _commands_marked(ssm, marker, since, deadline) == {}, (
        "the refused request left a command carrying its comment"
    )

    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "ssm.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda n=role_name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    publish = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sns:Publish", "Resource": topic_arn}],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="publish", PolicyDocument=json.dumps(publish))
    ctx.on_cleanup(_teardown(
        lambda n=role_name: iam.delete_role_policy(RoleName=n, PolicyName="publish"), "NoSuchEntity"
    ))

    accepted = _send_once_role_is_usable(ssm, request, deadline)
    command_id = accepted["CommandId"]
    assert _COMMAND_ID.fullmatch(command_id), f"CommandId {command_id!r} is not a UUID"
    assert (accepted["ServiceRole"], accepted["NotificationConfig"]["NotificationArn"]) == (
        role_arn, topic_arn
    ), "the accepted command does not carry the role and topic it was sent with"

    while True:
        listed = _commands_marked(ssm, marker, since, deadline)
        status = listed.get(command_id, {}).get("Status")
        if status in _TERMINAL:
            break
        assert time.monotonic() < deadline, f"the nodeless command still reads {status!r}"
        time.sleep(2)
    assert set(listed) == {command_id}, (
        f"commands carrying the comment: {len(listed)}, expected only the accepted one"
    )
    final = listed[command_id]
    assert (final["Status"], final["TargetCount"], final["ServiceRole"]) == (
        "Success", 0, role_arn
    ), (
        f"the accepted command ended {(final['Status'], final['TargetCount'])!r}, "
        "expected Success over no targets under the new role"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
