"""delete-command-again-while-pending-deletion-accepted."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-command-again-while-pending-deletion-accepted"
GROUP = "command"
SERVICES = ["iot"]


def _poll(read, done, *, budget_s: float):
    """Read until ``done`` holds or the budget ends; returns the last value read."""
    deadline = time.monotonic() + budget_s
    value = read()
    while not done(value) and time.monotonic() < deadline:
        time.sleep(2)
        value = read()
    return value


def _retire_command(iot, command_id: str):
    """Delete the command unless it is already gone or already scheduled for deletion."""

    def undo() -> None:
        try:
            state = iot.get_command(commandId=command_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if not state.get("pendingDeletion"):
            iot.delete_command(commandId=command_id)

    return undo


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A repeat DeleteCommand on a command already pending deletion is accepted again with 202,
    not 204, and the command stays readable with pendingDeletion set.

    Reference: https://docs.aws.amazon.com/iot/latest/apireference/API_DeleteCommand.html
    """
    iot = ctx.client("iot")
    command_id = ctx.unique_name("sim2real-cmdredel-")
    iot.create_command(
        commandId=command_id,
        namespace="AWS-IoT",
        payload={"content": b'{"step": "retire"}', "contentType": "application/json"},
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_retire_command(iot, command_id))

    first = iot.delete_command(commandId=command_id)
    assert first["statusCode"] == 202, f"the first DeleteCommand answered {first['statusCode']!r}"
    pending = _poll(
        lambda: iot.get_command(commandId=command_id),
        lambda c: c.get("pendingDeletion") is True,
        budget_s=60,
    )
    assert pending.get("pendingDeletion") is True, (
        f"after DeleteCommand the command reports pendingDeletion={pending.get('pendingDeletion')!r}"
    )

    again = iot.delete_command(commandId=command_id)
    assert again["statusCode"] == 202, (
        f"the repeat DeleteCommand answered {again['statusCode']!r}, not 202"
    )

    after = iot.get_command(commandId=command_id)
    assert after.get("pendingDeletion") is True, (
        f"the repeat delete left pendingDeletion={after.get('pendingDeletion')!r}"
    )
    assert after["commandId"] == command_id, "the command read back under another id"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
