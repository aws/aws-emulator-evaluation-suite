"""list-permissions-user-id-off-pattern-rejected."""
from __future__ import annotations

import hashlib
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-permissions-user-id-off-pattern-rejected"
GROUP = "permissions"
SERVICES = ["grafana"]

USER_ID_PATTERN = (
    "^([0-9a-fA-F]{10}-|)[A-Fa-f0-9]{8}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{12}$"
)


def _refused(fn):
    """Return (code, message) of the ClientError ``fn`` raises; raise if it is accepted."""
    try:
        reply = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request was accepted, returning {reply!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListPermissions checks userId against the identity-store id pattern before the workspace
    lookup: one non-hex character gives ValidationException, the well-formed id ResourceNotFound.
    """
    grafana = ctx.client("grafana")
    seed = hashlib.sha256(ctx.unique_name("sim2real-perm-").encode()).hexdigest()
    workspace_id = f"g-{seed[:10]}"
    user_id = str(uuid.UUID(seed[10:42]))
    off_pattern = "z" + user_id[1:]

    code, message = _refused(
        lambda: grafana.list_permissions(workspaceId=workspace_id, userId=off_pattern)
    )
    assert code == "ValidationException", f"userId {off_pattern!r} gave {code!r}: {message!r}"
    expected = f"The userId should satisfy the pattern {USER_ID_PATTERN}."
    assert message == expected, f"pattern refusal said {message!r}, expected {expected!r}"

    code, message = _refused(
        lambda: grafana.list_permissions(workspaceId=workspace_id, userId=user_id)
    )
    assert code == "ResourceNotFoundException", (
        f"a well-formed userId on a workspace no one created gave {code!r}: {message!r}"
    )
    expected = f"Workspace with id={workspace_id} of account={ctx.account} does not exist."
    assert message == expected, f"got message {message!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
