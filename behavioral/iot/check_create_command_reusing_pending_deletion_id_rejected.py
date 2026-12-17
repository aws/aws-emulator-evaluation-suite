"""create-command-reusing-pending-deletion-id-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-command-reusing-pending-deletion-id-rejected"
GROUP = "state-machine"
SERVICES = ["iot"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(call) -> tuple:
    """(code, message) of the refusal; an accepted call raises with what came back."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call answered {answer!r}")


def _payload(text: str) -> dict:
    return {"content": json.dumps({"mode": text}).encode(), "contentType": "application/json"}


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """While a deleted command is pending deletion its id stays taken: CreateCommand with that id is
    refused and the old command reads unchanged, while a fresh id with the same request is created.
    """
    iot = ctx.client("iot")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    held = ctx.unique_name("sim2real-ccr-held-")
    iot.create_command(commandId=held, namespace="AWS-IoT", payload=_payload("eco"), tags=tag)
    ctx.on_cleanup(_teardown(lambda: iot.delete_command(commandId=held), "ResourceNotFoundException"))
    gone = iot.delete_command(commandId=held)
    assert gone["statusCode"] == 202, f"DeleteCommand answered statusCode {gone['statusCode']!r}"

    got = _refused(lambda: iot.create_command(
        commandId=held, namespace="AWS-IoT", payload=_payload("turbo"), tags=tag))
    code, message = got
    assert code == "ConflictException", f"CreateCommand reusing the pending-deletion id answered {code!r}"
    assert message.startswith("Command ") and message.endswith(" already exists."), (
        f"the ConflictException message reads {message.replace(held, '<commandId>')!r}"
    )
    assert held in message, "the ConflictException message does not name the requested commandId"
    old = iot.get_command(commandId=held)
    assert (old["pendingDeletion"], json.loads(old["payload"]["content"])) == (True, {"mode": "eco"}), (
        f"after the refused create the held id reads pendingDeletion {old['pendingDeletion']!r} "
        f"payload {old['payload']['content']!r}"
    )

    fresh = ctx.unique_name("sim2real-ccr-fresh-")
    made = iot.create_command(commandId=fresh, namespace="AWS-IoT", payload=_payload("turbo"),
                              tags=tag)
    ctx.on_cleanup(_teardown(lambda: iot.delete_command(commandId=fresh), "ResourceNotFoundException"))
    assert made["commandId"] == fresh, f"the control create answered commandId {made['commandId']!r}"
    seen = iot.get_command(commandId=fresh)
    assert (seen["pendingDeletion"], json.loads(seen["payload"]["content"])) == (False, {"mode": "turbo"}), (
        f"the control command reads pendingDeletion {seen['pendingDeletion']!r} "
        f"payload {seen['payload']['content']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
