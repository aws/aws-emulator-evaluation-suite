"""delete-undeprecated-command-schedules-pending-deletion."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-undeprecated-command-schedules-pending-deletion"
GROUP = "commands"
SERVICES = ["iot"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(read, accept, what: str, budget_s: float = 60.0):
    """Repeat ``read()`` until ``accept`` holds on its result; raise naming the last result."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if accept(got):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held within {budget_s}s; last read {got!r}")
        time.sleep(2)


def _listed(iot, command_id: str) -> list:
    pages = iot.get_paginator("list_commands").paginate(namespace="AWS-IoT")
    return [c for page in pages for c in page["commands"] if c["commandId"] == command_id]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Deleting a command that was never deprecated answers 202 and schedules the deletion:
    the command stays readable and listed, now deprecated and pending deletion.

    Reference: https://docs.aws.amazon.com/iot/latest/apireference/API_DeleteCommand.html
    """
    iot = ctx.client("iot")
    command_id = ctx.unique_name("sim2real-cmd-sched-")
    iot.create_command(
        commandId=command_id,
        namespace="AWS-IoT",
        displayName="Valve close",
        payload={"content": b'{"valve":"close"}', "contentType": "application/json"},
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: iot.delete_command(commandId=command_id),
                             "ResourceNotFoundException"))

    before = iot.get_command(commandId=command_id)
    assert (before["deprecated"], before["pendingDeletion"]) == (False, False), (
        "a new command should be neither deprecated nor pending deletion, got "
        f"deprecated={before.get('deprecated')!r} pendingDeletion={before.get('pendingDeletion')!r}"
    )

    answer = iot.delete_command(commandId=command_id)
    assert answer["statusCode"] == 202, (
        f"deleting a command that was never deprecated should be scheduled (202), got {answer['statusCode']!r}"
    )

    after = _until(lambda: iot.get_command(commandId=command_id),
                   lambda r: r.get("pendingDeletion") is True, "pendingDeletion on the deleted command")
    assert after["deprecated"] is True, (
        f"a command scheduled for deletion should read as deprecated, got {after.get('deprecated')!r}"
    )
    assert after["displayName"] == "Valve close", (
        f"the scheduled command should keep its display name, got {after.get('displayName')!r}"
    )

    listed = _until(lambda: _listed(iot, command_id),
                    lambda rows: len(rows) == 1 and rows[0].get("pendingDeletion") is True,
                    "the pending-deletion listing")
    assert listed[0]["deprecated"] is True, (
        f"the listing should show the scheduled command as deprecated, got {listed[0]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
