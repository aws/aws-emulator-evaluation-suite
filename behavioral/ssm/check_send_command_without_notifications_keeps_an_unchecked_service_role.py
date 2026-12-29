"""send-command-without-notifications-keeps-an-unchecked-service-role."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-command-without-notifications-keeps-an-unchecked-service-role"
GROUP = "run-command"
SERVICES = ["ssm"]

_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_DONE = ("Success", "Cancelled", "Failed", "TimedOut")


def _code_and_message(fn) -> tuple[str, str]:
    """The refusal ``fn`` raises as ``(code, message)``; an acceptance raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the request was accepted: {answer.get('Command')!r}")


def _delete_topic(sns, arn: str) -> None:
    """Deletes the topic; only its own not-found answer counts as already gone."""
    try:
        sns.delete_topic(TopicArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFound":
            raise


def _command(ssm, command_id: str) -> dict:
    """The one command ListCommands reports for ``command_id``."""
    found = ssm.list_commands(CommandId=command_id)["Commands"]
    assert [c["CommandId"] for c in found] == [command_id], (
        f"ListCommands for one id returned {len(found)} command(s)"
    )
    return found[0]


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Without a NotificationConfig, SendCommand stores a ServiceRoleArn naming no role unchecked and
    runs the command; asking for notifications through the same missing role is refused with InvalidRole.
    """
    ssm = ctx.client("ssm")
    sns = ctx.client("sns")
    left = ctx.time_left()
    left = 300.0 if left is None else left
    deadline = time.monotonic() + max(30.0, left - 30.0)

    absent_role = f"arn:aws:iam::{ctx.account}:role/{ctx.unique_name('sim2real-behav-norole-')}"
    selector = ctx.unique_name("sim2real-untargeted-")
    base = {
        "DocumentName": "AWS-RunShellScript",
        "Parameters": {"commands": ["echo unchecked"]},
        # Matches no node: the tag key and value exist only in this request.
        "Targets": [{"Key": f"tag:{selector}", "Values": [selector]}],
        "ServiceRoleArn": absent_role,
    }

    sent = ssm.send_command(Comment=f"{selector}-plain", **base)["Command"]
    command_id = sent["CommandId"]
    assert _UUID.fullmatch(command_id), f"CommandId {command_id!r} is not a UUID"
    assert sent["ServiceRole"] == absent_role, (
        "the accepted command does not echo the ServiceRoleArn it was sent with"
    )
    assert sent.get("NotificationConfig", {}).get("NotificationArn", "") == "", (
        f"a command sent without notifications carries {sent.get('NotificationConfig')!r}"
    )

    while True:
        stored = _command(ssm, command_id)
        if stored["Status"] in _DONE:
            break
        assert time.monotonic() < deadline, f"the untargeted command still reads {stored['Status']!r}"
        time.sleep(2)
    assert (stored["Status"], stored["TargetCount"], stored["ServiceRole"]) == (
        "Success", 0, absent_role
    ), (
        f"the untargeted command ended {(stored['Status'], stored['TargetCount'])!r}, "
        "expected Success over no targets, still naming the role it was given"
    )

    topic_arn = sns.create_topic(
        Name=ctx.unique_name("sim2real-behav-cmdtopic-"), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["TopicArn"]
    ctx.on_cleanup(lambda t=topic_arn: _delete_topic(sns, t))
    refused = _code_and_message(lambda: ssm.send_command(
        Comment=f"{selector}-notify",
        NotificationConfig={"NotificationArn": topic_arn, "NotificationEvents": ["All"]},
        **base,
    ))
    assert refused == ("InvalidRole", "ServiceRoleArn is not valid"), (
        f"notifications through a role that does not exist were refused as {refused!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
