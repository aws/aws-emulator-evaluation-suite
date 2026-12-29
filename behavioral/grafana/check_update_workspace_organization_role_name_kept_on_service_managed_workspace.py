"""update-workspace-organization-role-name-kept-on-service-managed-workspace."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-workspace-organization-role-name-kept-on-service-managed-workspace"
GROUP = "permissions"
SERVICES = ["grafana"]

_BUSY = ("CREATING", "UPDATING")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _deadline(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    left = 1800.0 if left is None else left
    return time.monotonic() + max(30.0, min(cap_s, left - 420.0))


def _idle(gr, workspace_id: str, deadline: float, want=None) -> dict:
    """The workspace description once it is idle and, when given, ``want`` holds for it."""
    pause = 2.0
    while True:
        ws = gr.describe_workspace(workspaceId=workspace_id)["workspace"]
        if ws["status"] not in _BUSY and (want is None or want(ws)):
            return ws
        if time.monotonic() > deadline:
            raise AssertionError(f"workspace stayed {ws['status']!r} past its deadline")
        time.sleep(pause)
        pause = min(pause * 2, 15.0)


def _drop_workspace(gr, workspace_id: str) -> None:
    """Delete the idle workspace and wait until DescribeWorkspace answers not-found."""
    deadline = time.monotonic() + 780.0
    pause = 2.0
    sent = False
    while True:
        try:
            status = gr.describe_workspace(workspaceId=workspace_id)["workspace"]["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if not sent and status not in _BUSY and status != "DELETING":
            try:
                gr.delete_workspace(workspaceId=workspace_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            sent = True
        if time.monotonic() > deadline:
            raise AssertionError(f"workspace still {status!r} when its delete window closed")
        time.sleep(pause)
        pause = min(pause * 2, 15.0)


def _role(ctx, iam, label: str) -> tuple[str, str]:
    name = ctx.unique_name(f"sim2real-orgrole-{label}-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "grafana.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"CreateRole returned an ARN of {len(arn)} characters not naming the role in this account"
    )
    return name, arn


def _new_workspace(ctx, gr, role_arn: str) -> str:
    """CreateWorkspace, retried while the service cannot yet use a role made moments ago."""
    pause = 2.0
    for attempt in range(8):
        try:
            return gr.create_workspace(
                accountAccessType="CURRENT_ACCOUNT",
                permissionType="SERVICE_MANAGED",
                authenticationProviders=["SAML"],
                workspaceName=ctx.unique_name("sim2real-orgrole-"),
                workspaceRoleArn=role_arn,
                tags={"sim2real": CHECK},
            )["workspace"]["id"]
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ValidationException" or "role" not in err.get("Message", "").lower():
                raise
            if attempt == 7:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 20.0)
    raise AssertionError("unreachable")


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateWorkspace stores organizationRoleName on a SERVICE_MANAGED workspace without changing
    its permissionType, and the stored name survives a later switch to CUSTOMER_MANAGED.

    Reference: https://docs.aws.amazon.com/grafana/latest/APIReference/API_UpdateWorkspace.html
    """
    gr = ctx.client("grafana")
    iam = ctx.client("iam")

    _, workspace_role = _role(ctx, iam, "ws")
    org_role, _ = _role(ctx, iam, "org")

    workspace_id = _new_workspace(ctx, gr, workspace_role)
    ctx.on_cleanup(lambda w=workspace_id: _drop_workspace(gr, w))
    assert re.fullmatch(r"g-[0-9a-f]{10}", workspace_id), (
        f"CreateWorkspace returned an id of {len(workspace_id)} characters off the g-<10 hex> form"
    )

    fresh = _idle(gr, workspace_id, _deadline(ctx, 1200.0))
    assert fresh["status"] == "ACTIVE", f"new workspace settled as {fresh['status']!r}"
    assert fresh.get("organizationRoleName") is None, (
        f"a new workspace reports organizationRoleName {fresh.get('organizationRoleName')!r}"
    )

    answer = gr.update_workspace(workspaceId=workspace_id, organizationRoleName=org_role)
    assert answer["workspace"]["id"] == workspace_id, (
        f"UpdateWorkspace answered for workspace id of length {len(answer['workspace']['id'])}"
    )
    named = _idle(gr, workspace_id, _deadline(ctx, 900.0),
                  lambda w: w.get("organizationRoleName") is not None)
    assert named["status"] == "ACTIVE", f"workspace settled as {named['status']!r} after the update"
    assert named.get("organizationRoleName") == org_role, (
        f"DescribeWorkspace organizationRoleName is {named.get('organizationRoleName')!r}, "
        f"expected {org_role!r}"
    )
    assert named["permissionType"] == "SERVICE_MANAGED", (
        f"permissionType became {named['permissionType']!r}; the update never named it"
    )
    assert named["accountAccessType"] == "CURRENT_ACCOUNT", (
        f"accountAccessType became {named['accountAccessType']!r}"
    )

    gr.update_workspace(
        workspaceId=workspace_id, permissionType="CUSTOMER_MANAGED", workspaceRoleArn=workspace_role
    )
    converted = _idle(gr, workspace_id, _deadline(ctx, 900.0),
                      lambda w: w["permissionType"] != "SERVICE_MANAGED")
    assert converted["status"] == "ACTIVE", (
        f"workspace settled as {converted['status']!r} after the permission change"
    )
    assert converted["permissionType"] == "CUSTOMER_MANAGED", (
        f"permissionType is {converted['permissionType']!r}, expected 'CUSTOMER_MANAGED'"
    )
    assert converted.get("organizationRoleName") == org_role, (
        f"organizationRoleName is {converted.get('organizationRoleName')!r} after the permission "
        f"change, expected {org_role!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
