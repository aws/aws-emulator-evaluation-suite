"""delete-command-policy-listing-two-commands-denies-a-third."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-command-policy-listing-two-commands-denies-a-third"
GROUP = "authorization"
SERVICES = ["iot"]

_SESSION = "sim2real-command-deleter"


def _refusal(fn):
    """The (code, message) ``fn`` was refused with; a call that succeeds raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the request to be refused, but it succeeded: {result!r}")


def _gone_ok(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _retire_command(iot, command_id):
    """Delete the command unless it is already gone or already pending deletion."""
    try:
        if iot.get_command(commandId=command_id).get("pendingDeletion"):
            return
        iot.delete_command(commandId=command_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _until_allowed(fn, attempts=10):
    """Retry ``fn`` while a new role, its policy or its session keys have not yet propagated."""
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("AccessDenied", "AccessDeniedException", "UnrecognizedClientException"):
                raise
            if attempt == attempts - 1:
                raise
            time.sleep(min(2 ** attempt, 8))
    raise AssertionError("unreachable")


@tags(
    "axis:rejection",
    "cap:c7",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """An identity policy listing two command ARNs under Resource lets its holder delete both of
    them, while DeleteCommand on a third command is denied and leaves it intact.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/iot-remote-command-create-manage.html
    """
    iot = ctx.client("iot")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    labels = [{"Key": "sim2real", "Value": CHECK}]

    arns = {}
    for slot in ("first", "second", "third"):
        command_id = ctx.unique_name(f"sim2real-cmd-{slot}-")
        arns[command_id] = iot.create_command(
            commandId=command_id,
            namespace="AWS-IoT",
            payload={"content": f'{{"slot": "{slot}"}}'.encode(), "contentType": "application/json"},
            tags=labels,
        )["commandArn"]
        ctx.on_cleanup(lambda c=command_id: _retire_command(iot, c))
    first, second, third = list(arns)

    role_name = ctx.unique_name("sim2real-cmd-deleter-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust), Tags=labels
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    allow_two = {
        "Version": "2012-10-17",
        "Statement": {
            "Effect": "Allow",
            "Action": "iot:DeleteCommand",
            "Resource": [arns[first], arns[second]],
        },
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="delete-two-commands", PolicyDocument=json.dumps(allow_two))
    ctx.on_cleanup(
        _gone_ok(
            lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="delete-two-commands"),
            "NoSuchEntity",
        )
    )

    creds = _until_allowed(
        lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName=_SESSION)["Credentials"]
    )
    holder = ctx.client(
        "iot",
        creds={
            "aws_access_key_id": creds["AccessKeyId"],
            "aws_secret_access_key": creds["SecretAccessKey"],
            "aws_session_token": creds["SessionToken"],
        },
    )

    # A command that was never deprecated is scheduled for deletion: 202.
    deleted_first = _until_allowed(lambda: holder.delete_command(commandId=first))
    assert deleted_first["statusCode"] == 202, f"first listed command: statusCode {deleted_first.get('statusCode')!r}"
    deleted_second = holder.delete_command(commandId=second)
    assert deleted_second["statusCode"] == 202, f"second listed command: statusCode {deleted_second.get('statusCode')!r}"

    code, message = _refusal(lambda: holder.delete_command(commandId=third))
    assert code == "AccessDeniedException", f"unlisted command: code {code!r}"
    # The caller's session ARN sits between the fixed prefix and the denied action and resource.
    denial_tail = (
        f" is not authorized to perform: iot:DeleteCommand on resource: {arns[third]} "
        "because no identity-based policy allows the iot:DeleteCommand action"
    )
    assert message.startswith("User: arn:aws:sts::") and message.endswith(denial_tail), (
        f"unlisted command: message of {len(message or '')} characters does not name the denied "
        "DeleteCommand on the third command"
    )

    for command_id in (first, second):
        state = iot.get_command(commandId=command_id)
        assert state.get("pendingDeletion") is True, (
            f"a listed command deleted by the role must be pending deletion: {state.get('pendingDeletion')!r}"
        )
    kept = iot.get_command(commandId=third)
    assert not kept.get("pendingDeletion") and not kept.get("deprecated"), (
        f"the denied command must be untouched: pendingDeletion={kept.get('pendingDeletion')!r}, "
        f"deprecated={kept.get('deprecated')!r}"
    )

    # The same call succeeds for a caller whose policy covers the third command.
    deleted_third = iot.delete_command(commandId=third)
    assert deleted_third["statusCode"] == 202, f"third command, own credentials: {deleted_third.get('statusCode')!r}"
    assert iot.get_command(commandId=third).get("pendingDeletion") is True, "third command not pending deletion"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
