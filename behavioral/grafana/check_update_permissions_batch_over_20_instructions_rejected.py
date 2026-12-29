"""update-permissions-batch-over-20-instructions-rejected."""
from __future__ import annotations

import hashlib
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-permissions-batch-over-20-instructions-rejected"
GROUP = "permissions"
SERVICES = ["grafana"]

BATCH_MAX = 20


def _instructions(seed: str, count: int) -> list:
    """``count`` ADD instructions, each for a distinct user id of the documented UUID form."""
    batch = []
    for i in range(count):
        user_id = str(uuid.UUID(hashlib.md5(f"{seed}/{i}".encode()).hexdigest()))
        batch.append({
            "action": "ADD",
            "role": "VIEWER",
            "users": [{"id": user_id, "type": "SSO_USER"}],
        })
    return batch


def _error_of(fn):
    """(code, message) from the refusal of ``fn``; success is unexpected and raises."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"UpdatePermissions was accepted: {got!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdatePermissions refuses an updateInstructionBatch of 21 entries with BadRequestException
    before resolving the workspace, while exactly 20 entries pass validation and reach
    ResourceNotFoundException for a workspace id nobody holds.
    """
    grafana = ctx.client("grafana")
    seed = ctx.unique_name("sim2real-batch-")
    workspace_id = "g-" + hashlib.sha256(seed.encode()).hexdigest()[:10]

    code, message = _error_of(
        lambda: grafana.update_permissions(
            workspaceId=workspace_id, updateInstructionBatch=_instructions(seed, BATCH_MAX + 1)
        )
    )
    assert code == "BadRequestException", (
        f"a batch of {BATCH_MAX + 1} instructions gave {code!r}: {message!r}"
    )
    assert message == "Invalid request body", f"oversized batch message was {message!r}"

    code, message = _error_of(
        lambda: grafana.update_permissions(
            workspaceId=workspace_id, updateInstructionBatch=_instructions(seed, BATCH_MAX)
        )
    )
    assert code == "ResourceNotFoundException", (
        f"a batch of {BATCH_MAX} instructions on an absent workspace gave {code!r}: {message!r}"
    )
    expected = f"Workspace with id={workspace_id} of account={ctx.account} does not exist."
    assert message == expected, f"message {message!r} differs from {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
