"""static-command-without-payload-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "static-command-without-payload-rejected"
GROUP = "command-validation"
SERVICES = ["iot"]

_LOCK = b'{"action": "lock", "door": "front"}'


def _teardown(undo, *not_found: str):
    """A cleanup running undo(); any failure other than the named not-found codes raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _rejection(attempt) -> tuple[str, str]:
    """(code, message) of the refused attempt; a successful one raises with its reply."""
    try:
        reply = attempt()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call went through although a refusal was expected: {reply!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An AWS-IoT command with no payload is refused and never exists, while the same id
    with a static payload is created and GetCommand returns that payload byte for byte.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/iot-remote-command-create-manage.html
    """
    iot = ctx.client("iot")
    command_id = ctx.unique_name("sim2real-static-cmd-")
    ctx.on_cleanup(_teardown(lambda: iot.delete_command(commandId=command_id),
                             "ResourceNotFoundException"))

    refused = _rejection(lambda: iot.create_command(
        commandId=command_id, namespace="AWS-IoT", displayName="lock front door",
        tags=[{"Key": "sim2real", "Value": "iot-static-command"}]))
    assert refused == ("ValidationException", "The 'payload' field of the command is required "
                       "when using the 'AWS-IoT' namespace."), (
        f"a static command with no payload was answered {refused!r}")

    code, text = _rejection(lambda: iot.get_command(commandId=command_id))
    assert code == "ResourceNotFoundException" and text.startswith("Command ") and text.endswith(
        " cannot be found.") and command_id in text, (
        f"GetCommand after the refused create answered {(code, text)!r}, expected the id unknown")

    made = iot.create_command(
        commandId=command_id, namespace="AWS-IoT", displayName="lock front door",
        payload={"content": _LOCK, "contentType": "application/json"},
        tags=[{"Key": "sim2real", "Value": "iot-static-command"}])
    assert made["commandId"] == command_id, f"CreateCommand answered id {made['commandId']!r}"

    read = iot.get_command(commandId=command_id)
    assert read["payload"] == {"content": _LOCK, "contentType": "application/json"}, (
        f"GetCommand returned payload {read.get('payload')!r}; expected the static payload sent")
    assert "payloadTemplate" not in read, (
        f"a static command reads back a payloadTemplate {read['payloadTemplate']!r}")
    assert read["namespace"] == "AWS-IoT", f"namespace read back as {read.get('namespace')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
