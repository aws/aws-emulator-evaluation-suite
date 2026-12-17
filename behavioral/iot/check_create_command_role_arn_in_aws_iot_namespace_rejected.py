"""create-command-role-arn-in-aws-iot-namespace-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-command-role-arn-in-aws-iot-namespace-rejected"
GROUP = "commands"
SERVICES = ["iot"]


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected CreateCommand to be refused, it returned {got!r}")


def _drop_command(iot, command_id):
    try:
        iot.delete_command(commandId=command_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


_BODY = json.dumps({"action": "blink", "times": 3}).encode()


def _payload():
    return {"content": _BODY, "contentType": "application/json"}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A command in the AWS-IoT namespace takes no roleArn: CreateCommand naming one is refused
    and leaves no command, while the same request without it creates a command in AWS-IoT.

    Reference: https://docs.aws.amazon.com/iot/latest/apireference/API_CreateCommand.html
    """
    iot = ctx.client("iot")
    refused_id = ctx.unique_name("sim2real-cmdrole-x-")
    control_id = ctx.unique_name("sim2real-cmdrole-ok-")
    role_arn = f"arn:aws:iam::{ctx.account}:role/{ctx.unique_name('sim2real-cmdrole-')}"

    try:
        got = iot.create_command(
            commandId=refused_id, namespace="AWS-IoT", payload=_payload(), roleArn=role_arn,
            tags=[{"Key": "sim2real", "Value": CHECK}],
        )
    except ClientError as exc:
        err = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
    else:
        ctx.on_cleanup(lambda c=refused_id: _drop_command(iot, c))
        raise AssertionError(f"CreateCommand with roleArn in AWS-IoT was accepted: {got!r}")
    expected = ("ValidationException", "AWS-IoT namespace does not support 'roleArn' option")
    assert err == expected, f"CreateCommand with roleArn answered {err!r}, expected {expected!r}"

    missing = _refusal(lambda: iot.get_command(commandId=refused_id))
    assert missing == ("ResourceNotFoundException", f"Command {refused_id} cannot be found."), (
        f"GetCommand on the refused command id answered {missing!r}"
    )

    created = iot.create_command(
        commandId=control_id, namespace="AWS-IoT", payload=_payload(),
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda c=control_id: _drop_command(iot, c))
    assert created["commandId"] == control_id, f"control CreateCommand returned {created!r}"

    read = iot.get_command(commandId=control_id)
    assert read["namespace"] == "AWS-IoT", f"control command namespace is {read.get('namespace')!r}"
    assert "roleArn" not in read, f"control command carries a roleArn: {read.get('roleArn')!r}"
    stored = read["payload"]["content"]
    assert stored == _BODY, f"control command payload reads back as {stored!r}, sent {_BODY!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
