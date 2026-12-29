"""update-permissions-unknown-workspace-not-found."""
from __future__ import annotations

import hashlib
import uuid

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "update-permissions-unknown-workspace-not-found"
GROUP = "rejection"
SERVICES = ["grafana"]


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises instead."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {out!r}")


def _unissued_workspace_id(ctx) -> str:
    """A well-formed workspace id derived from a fresh unique name, so no workspace holds it."""
    seed = ctx.unique_name("sim2real-perm-")
    return "g-" + hashlib.sha256(seed.encode()).hexdigest()[:10]


def _listed_ids(ctx, grafana) -> set[str]:
    """Every workspace id ListWorkspaces returns, following nextToken to the end."""
    ids: set[str] = set()
    token = None
    while (ctx.time_left() or 900.0) > 30:
        page = grafana.list_workspaces(**({"nextToken": token} if token else {}))
        ids.update(w["id"] for w in page["workspaces"])
        token = page.get("nextToken")
        if not token:
            return ids
    raise AssertionError("ran out of time paging ListWorkspaces")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Granting a role on a workspace id that names no workspace is refused as not found, and
    the permission list of that id is not found before and after: no grant was stored.

    Reference: https://docs.aws.amazon.com/grafana/latest/APIReference/API_UpdatePermissions.html
    """
    grafana = ctx.client("grafana")
    ws_id = _unissued_workspace_id(ctx)
    missing = (
        "ResourceNotFoundException",
        f"Workspace with id={ws_id} of account={ctx.account} does not exist.",
    )

    before = _refusal(lambda: grafana.list_permissions(workspaceId=ws_id))
    assert before == missing, f"ListPermissions before the grant gave {before!r}, expected {missing!r}"

    # A made-up identity id: the grant is refused for the workspace, so it reaches nobody.
    user = {"id": str(uuid.uuid5(uuid.NAMESPACE_URL, ws_id)), "type": "SSO_USER"}
    got = _refusal(lambda: grafana.update_permissions(
        workspaceId=ws_id,
        updateInstructionBatch=[{"action": "ADD", "role": "VIEWER", "users": [user]}],
    ))
    assert got == missing, f"UpdatePermissions gave {got!r}, expected {missing!r}"

    after = _refusal(lambda: grafana.list_permissions(workspaceId=ws_id))
    assert after == missing, f"ListPermissions after the refused grant gave {after!r}"

    listed = _listed_ids(ctx, grafana)
    assert ws_id not in listed, f"ListWorkspaces lists the never-created id among {len(listed)} ids"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
