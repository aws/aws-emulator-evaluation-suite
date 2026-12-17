"""deleted-command-stays-readable-and-holds-its-id."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-command-stays-readable-and-holds-its-id"
GROUP = "command-lifecycle"
SERVICES = ["iot"]

_REBOOT = b'{"op": "reboot", "delay": 5}'


def _teardown(undo, *not_found: str):
    """A cleanup running undo(); only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll(read, done, limit_s: float):
    """read() until done(value) holds, at most every 2 s; raises with the last value on timeout."""
    stop = time.monotonic() + limit_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"condition not reached in {limit_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _refused(call) -> tuple[str, str]:
    """(code, message) of a refused call; an accepted call raises."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted although a refusal was expected: {reply!r}")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Deleting a command that was never deprecated only schedules its removal: GetCommand still
    resolves the id, now deprecated and pendingDeletion, with its payload, and the id cannot be reused.

    Reference: https://docs.aws.amazon.com/iot/latest/apireference/API_DeleteCommand.html
    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/iot-remote-command-create-manage.html
    """
    iot = ctx.client("iot")
    command_id = ctx.unique_name("sim2real-pending-cmd-")
    body = {"content": _REBOOT, "contentType": "application/json"}
    iot.create_command(commandId=command_id, namespace="AWS-IoT", payload=body,
                       tags=[{"Key": "sim2real", "Value": "iot-pending-deletion"}])
    ctx.on_cleanup(_teardown(lambda: iot.delete_command(commandId=command_id),
                             "ResourceNotFoundException"))

    live = iot.get_command(commandId=command_id)
    assert live.get("pendingDeletion") is False, (
        f"a live command reads pendingDeletion={live.get('pendingDeletion')!r}, expected False")
    assert live.get("deprecated") is False, (
        f"a live command reads deprecated={live.get('deprecated')!r}, expected False")

    iot.delete_command(commandId=command_id)

    held = _poll(lambda: iot.get_command(commandId=command_id),
                 lambda got: got.get("pendingDeletion") is True, 60.0)
    assert held["commandId"] == command_id, f"GetCommand resolved id {held['commandId']!r}"
    assert held["payload"] == body, (
        f"the command pending deletion reads payload {held.get('payload')!r}, expected {body!r}")
    assert held.get("deprecated") is True, (
        f"the deleted command reads deprecated={held.get('deprecated')!r}, expected True")

    code, text = _refused(lambda: iot.create_command(
        commandId=command_id, namespace="AWS-IoT", payload=body))
    assert code == "ConflictException" and text.startswith("Command ") and text.endswith(
        " already exists.") and command_id in text, (
        f"re-creating an id still pending deletion was answered {(code, text)!r}")

    again = iot.get_command(commandId=command_id)
    assert again.get("pendingDeletion") is True and again["payload"] == body, (
        f"after the refused re-create the command reads {again!r}; expected it unchanged")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
