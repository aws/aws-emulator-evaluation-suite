"""update-workspace-customer-managed-without-role-rejected."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "update-workspace-customer-managed-without-role-rejected"
GROUP = "validation"
SERVICES = ["grafana"]

_SETTLE_S = 900
_BUSY = {"CREATING", "UPDATING", "UPGRADING", "VERSION_UPDATING"}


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


def _pause(attempt: int) -> None:
    time.sleep(min(20.0, 2.0 * 1.5**attempt))


def _cap(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 120.0))


def _make_role(ctx) -> str:
    """A role the Grafana service may assume, deleted at the end."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-gfrole-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "grafana.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    return arn


def _create_workspace(grafana, **params) -> dict:
    """CreateWorkspace, retried while a new role is not yet usable by the service."""
    attempt = 0
    while True:
        try:
            return grafana.create_workspace(**params)["workspace"]
        except ClientError as exc:
            err = exc.response["Error"]
            propagating = err["Code"] == "ValidationException" and "Role" in err.get("Message", "")
            if not propagating or attempt >= 7:
                raise
        _pause(attempt)
        attempt += 1


def _drop_workspace(grafana, workspace_id: str) -> None:
    """Delete a workspace once it settles and wait until DescribeWorkspace no longer finds it."""
    deadline = time.monotonic() + _SETTLE_S
    deleted, attempt = False, 0
    while time.monotonic() < deadline:
        try:
            state = grafana.describe_workspace(workspaceId=workspace_id)["workspace"]["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if not deleted and state not in _BUSY and state != "DELETING":
            grafana.delete_workspace(workspaceId=workspace_id)
            deleted = True
        _pause(attempt)
        attempt += 1
    raise AssertionError(f"workspace {workspace_id} was still present after {_SETTLE_S}s")


def _settled(ctx, grafana, workspace_id: str) -> dict:
    """The workspace once it leaves every in-progress status."""
    deadline = time.monotonic() + _cap(ctx, _SETTLE_S)
    attempt = 0
    while True:
        ws = grafana.describe_workspace(workspaceId=workspace_id)["workspace"]
        if ws["status"] not in _BUSY:
            return ws
        if time.monotonic() > deadline:
            raise AssertionError(f"workspace still {ws['status']!r} when the wait ran out")
        _pause(attempt)
        attempt += 1


def _refused(fn):
    """The (code, message) a refused call raises; a call that succeeds fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {out!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateWorkspace refuses a switch to CUSTOMER_MANAGED permissions that names no role and the
    workspace stays SERVICE_MANAGED; the same switch naming the role is applied.
    """
    grafana = ctx.client("grafana")
    role_arn = _make_role(ctx)
    made = _create_workspace(
        grafana,
        accountAccessType="CURRENT_ACCOUNT",
        permissionType="SERVICE_MANAGED",
        authenticationProviders=["SAML"],
        workspaceName=ctx.unique_name("sim2real-perm-"),
        workspaceRoleArn=role_arn,
        tags={"sim2real": CHECK},
    )
    workspace_id = made["id"]
    ctx.on_cleanup(lambda: _drop_workspace(grafana, workspace_id))
    assert re.fullmatch(r"g-[0-9a-f]{10}", workspace_id), f"workspace id {workspace_id!r}"
    ws = _settled(ctx, grafana, workspace_id)
    assert ws["status"] == "ACTIVE", f"new workspace settled as {ws['status']!r}"

    got = _refused(
        lambda: grafana.update_workspace(
            workspaceId=workspace_id, permissionType="CUSTOMER_MANAGED"
        )
    )
    assert got == (
        "ValidationException",
        "When the permissionType is CUSTOMER_MANAGED a Workspace Role ARN should be provided.",
    ), f"role-less switch answered {got!r}"
    ws = _settled(ctx, grafana, workspace_id)
    assert ws["permissionType"] == "SERVICE_MANAGED", (
        f"a refused switch left permissionType {ws['permissionType']!r}"
    )

    grafana.update_workspace(
        workspaceId=workspace_id, permissionType="CUSTOMER_MANAGED", workspaceRoleArn=role_arn
    )
    ws = _settled(ctx, grafana, workspace_id)
    assert ws["status"] == "ACTIVE", f"workspace settled as {ws['status']!r} after the switch"
    assert ws["permissionType"] == "CUSTOMER_MANAGED", (
        f"the switch naming a role left permissionType {ws['permissionType']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
