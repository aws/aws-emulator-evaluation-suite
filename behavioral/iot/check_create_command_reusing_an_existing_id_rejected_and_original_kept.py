"""create-command-reusing-an-existing-id-rejected-and-original-kept."""
from __future__ import annotations

import base64

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-command-reusing-an-existing-id-rejected-and-original-kept"
GROUP = "commands"
SERVICES = ["iot"]

_FIRST = b'{"lock": "front-door"}'
_SECOND = b'{"lock": "back-door"}'


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """The (code, message) ``fn`` is refused with; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _content(got: dict) -> bytes:
    """The command payload's bytes as GetCommand reports them."""
    raw = got["payload"]["content"]
    return raw if isinstance(raw, (bytes, bytearray)) else base64.b64decode(raw)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A command id identifies one command: CreateCommand with an id already in use is refused with
    ConflictException, the stored command keeps its first display name and payload, and the same
    definition under a fresh id is created.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/iot-remote-command-create-manage.html
    """
    iot = ctx.client("iot")
    tag_list = [{"Key": "sim2real", "Value": CHECK}]

    taken = ctx.unique_name("sim2real-cmddup-")
    iot.create_command(
        commandId=taken, namespace="AWS-IoT", displayName="first definition",
        payload={"content": _FIRST, "contentType": "application/json"}, tags=tag_list,
    )
    ctx.on_cleanup(_teardown(lambda: iot.delete_command(commandId=taken), "ResourceNotFoundException"))

    def second(command_id):
        return iot.create_command(
            commandId=command_id, namespace="AWS-IoT", displayName="second definition",
            payload={"content": _SECOND, "contentType": "application/json"}, tags=tag_list,
        )

    got = _refusal(lambda: second(taken))
    assert got == ("ConflictException", f"Command {taken} already exists."), (
        f"reusing a command id answered {got!r}, expected ConflictException "
        f"'Command <commandId> already exists.'"
    )

    kept = iot.get_command(commandId=taken)
    assert kept["displayName"] == "first definition", (
        f"after the refused create the command's displayName is {kept.get('displayName')!r}, "
        f"expected the first definition's 'first definition'"
    )
    assert _content(kept) == _FIRST, (
        f"after the refused create the command's payload is {_content(kept)!r}, expected {_FIRST!r}"
    )

    fresh = ctx.unique_name("sim2real-cmddup-")
    made = second(fresh)
    ctx.on_cleanup(_teardown(lambda: iot.delete_command(commandId=fresh), "ResourceNotFoundException"))
    assert made["commandId"] == fresh, (
        f"the same definition under an unused id answered commandId {made.get('commandId')!r}"
    )
    neighbour = iot.get_command(commandId=fresh)
    assert (neighbour["displayName"], _content(neighbour)) == ("second definition", _SECOND), (
        f"the command created under the unused id reads back as "
        f"({neighbour.get('displayName')!r}, {_content(neighbour)!r}), expected the second definition"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
