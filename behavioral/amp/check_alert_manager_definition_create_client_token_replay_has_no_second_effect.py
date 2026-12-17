"""alert-manager-definition-create-client-token-replay-has-no-second-effect."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "alert-manager-definition-create-client-token-replay-has-no-second-effect"
GROUP = "idempotency"
SERVICES = ["amp"]

_WORKSPACE_ID = re.compile(r"ws-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")

_DEFINITION = (
    b"alertmanager_config: |\n"
    b"  route:\n"
    b"    receiver: 'replay-sink'\n"
    b"  receivers:\n"
    b"    - name: 'replay-sink'\n"
)


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _settle(read, done, *, budget_s: float = 180.0):
    deadline = time.monotonic() + budget_s
    value = read()
    while not done(value):
        if time.monotonic() > deadline:
            raise AssertionError(f"no terminal value within {budget_s}s; last read {value!r}")
        time.sleep(2)
        value = read()
    return value


def _remove_workspace(amp, workspace_id: str) -> None:
    """Delete the workspace and wait until a read no longer finds it."""
    _teardown(lambda: amp.delete_workspace(workspaceId=workspace_id), "ResourceNotFoundException")()
    deadline = time.monotonic() + 240
    while True:
        try:
            amp.describe_workspace(workspaceId=workspace_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"workspace {workspace_id!r} still readable 240s after its delete")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """A CreateAlertManagerDefinition resent with its clientToken and identical data succeeds and
    changes nothing, while a fresh token for the same create is refused with ConflictException.
    """
    amp = ctx.client("amp")
    workspace_id = amp.create_workspace(
        alias=ctx.unique_name("sim2real-amp-amtok-"), tags={"sim2real": CHECK}
    )["workspaceId"]
    ctx.on_cleanup(lambda: _remove_workspace(amp, workspace_id))
    assert _WORKSPACE_ID.fullmatch(workspace_id), (
        f"CreateWorkspace answered a {len(workspace_id)}-character id that is not ws-<uuid>"
    )
    _settle(
        lambda: amp.describe_workspace(workspaceId=workspace_id)["workspace"]["status"]["statusCode"],
        lambda s: s == "ACTIVE",
    )

    token = ctx.unique_name("amtok-")
    first = amp.create_alert_manager_definition(workspaceId=workspace_id, data=_DEFINITION, clientToken=token)
    assert first["status"]["statusCode"] in ("CREATING", "ACTIVE"), f"first create answered {first['status']!r}"

    def _definition():
        return amp.describe_alert_manager_definition(workspaceId=workspace_id)["alertManagerDefinition"]

    before = _settle(_definition, lambda d: d["status"]["statusCode"] == "ACTIVE")
    assert before["status"]["statusCode"] == "ACTIVE", f"definition settled at {before['status']!r}"

    # The same request again, same token and same data: accepted as the original, not a second create.
    replay = amp.create_alert_manager_definition(workspaceId=workspace_id, data=_DEFINITION, clientToken=token)
    assert replay["status"]["statusCode"] in ("CREATING", "ACTIVE"), f"the replay answered {replay['status']!r}"

    after = _settle(_definition, lambda d: d["status"]["statusCode"] == "ACTIVE")
    assert after["status"]["statusCode"] == "ACTIVE", f"after the replay the definition is {after['status']!r}"
    assert after["data"] == _DEFINITION, f"after the replay the definition data reads {after['data']!r}"
    assert after["createdAt"] == before["createdAt"], (
        f"createdAt moved from {before['createdAt']!r} to {after['createdAt']!r}: the replay created again"
    )
    assert after["modifiedAt"] == before["modifiedAt"], (
        f"modifiedAt moved from {before['modifiedAt']!r} to {after['modifiedAt']!r}: the replay wrote again"
    )

    # Control: the identical create under a token never used is a real second create, and is refused.
    got = _refusal(lambda: amp.create_alert_manager_definition(
        workspaceId=workspace_id, data=_DEFINITION, clientToken=ctx.unique_name("amtok-other-")))
    assert got == ("ConflictException", "This alert manager definition already exists for this workspace."), got


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
