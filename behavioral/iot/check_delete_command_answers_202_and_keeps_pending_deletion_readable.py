"""delete-command-answers-202-and-keeps-pending-deletion-readable."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-command-answers-202-and-keeps-pending-deletion-readable"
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


def _make_command(iot, command_id: str, verb: str) -> str:
    created = iot.create_command(
        commandId=command_id,
        namespace="AWS-IoT",
        payload={"content": json.dumps({"do": verb}).encode(), "contentType": "application/json"},
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    return created["commandArn"]


def _listed_ids(iot) -> set:
    pages = iot.get_paginator("list_commands").paginate(namespace="AWS-IoT")
    return {c["commandId"] for page in pages for c in page.get("commands", [])}


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DeleteCommand on a command never deprecated, and on one deprecated moments ago, answers
    statusCode 202 and leaves each readable as deprecated and pendingDeletion, payload intact.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/iot-remote-command-create-manage.html
    """
    iot = ctx.client("iot")

    plain = ctx.unique_name("sim2real-dc-plain-")
    retired = ctx.unique_name("sim2real-dc-retired-")
    for command_id, verb in ((plain, "blink"), (retired, "beep")):
        _make_command(iot, command_id, verb)
        ctx.on_cleanup(_teardown(lambda c=command_id: iot.delete_command(commandId=c),
                                 "ResourceNotFoundException"))

    iot.update_command(commandId=retired, deprecated=True)
    before = iot.get_command(commandId=retired)
    assert (before["deprecated"], before["pendingDeletion"]) == (True, False), (
        f"the deprecated command reads (deprecated, pendingDeletion) "
        f"{(before['deprecated'], before['pendingDeletion'])!r} before its delete"
    )

    for command_id, verb in ((plain, "blink"), (retired, "beep")):
        answer = iot.delete_command(commandId=command_id)
        assert answer["statusCode"] == 202, (
            f"DeleteCommand on {command_id} answered statusCode {answer['statusCode']!r}, expected 202"
        )
        after = iot.get_command(commandId=command_id)
        assert (after["commandId"], after["deprecated"], after["pendingDeletion"]) == (
            command_id, True, True
        ), (
            f"after the delete {command_id} reads (commandId, deprecated, pendingDeletion) "
            f"{(after['commandId'], after['deprecated'], after['pendingDeletion'])!r}"
        )
        kept = json.loads(after["payload"]["content"])
        assert kept == {"do": verb}, f"the pending-deletion payload of {command_id} reads {kept!r}"

    listed = _listed_ids(iot)
    assert {plain, retired} <= listed, (
        f"ListCommands omits pending-deletion commands {sorted({plain, retired} - listed)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
