"""create-workspace-client-token-reuse-with-changed-name-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-workspace-client-token-reuse-with-changed-name-rejected"
GROUP = "idempotency"
SERVICES = ["grafana"]

_ACTIVE_WAIT_S = 900
_GONE_WAIT_S = 900
# Statuses a workspace leaves on its own; a delete is sent only once it has left them.
_MOVING = {"CREATING", "UPDATING", "UPGRADING", "VERSION_UPDATING", "DELETING"}
_ID = re.compile(r"g-[0-9a-f]{10}")


def _make_role(ctx, iam):
    """An IAM role the workspace may assume, with no permissions attached."""
    name = ctx.unique_name("sim2real-gfn-idem-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "grafana.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]

    def drop_role() -> None:
        try:
            iam.delete_role(RoleName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    return arn, drop_role


def _create(grafana, request):
    """CreateWorkspace, retried only while Grafana cannot yet see the new role."""
    pause = 2.0
    for attempt in range(8):
        try:
            return grafana.create_workspace(**request)["workspace"]
        except ClientError as exc:
            err = exc.response["Error"]
            new_role = err["Code"] == "ValidationException" and "role" in err.get("Message", "").lower()
            if not new_role or attempt == 7:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 15.0)
    raise AssertionError("unreachable")


def _status_or_none(grafana, workspace_id):
    try:
        return grafana.describe_workspace(workspaceId=workspace_id)["workspace"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _poll(read, done, budget_s, what):
    """Read until ``done(value)``; raises with the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            seen = f"{len(value)} match(es)" if isinstance(value, set) else repr(value)
            raise AssertionError(f"{what} not reached in {budget_s}s; last read {seen}")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _deleter(ctx, grafana, workspace_id):
    """Teardown: wait out a transition, delete, then wait until DescribeWorkspace is not-found."""

    def delete() -> None:
        left = ctx.time_left()
        budget = _GONE_WAIT_S if left is None else max(60.0, min(_GONE_WAIT_S, left))
        status = _poll(lambda: _status_or_none(grafana, workspace_id),
                       lambda s: s is None or s not in _MOVING or s == "DELETING",
                       budget, "a settled status for the workspace")
        if status is not None and status != "DELETING":
            try:
                grafana.delete_workspace(workspaceId=workspace_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        _poll(lambda: _status_or_none(grafana, workspace_id), lambda s: s is None,
              budget, "deletion of the workspace")

    return delete


def _ids_named(grafana, name):
    found = set()
    for page in grafana.get_paginator("list_workspaces").paginate():
        found |= {w["id"] for w in page["workspaces"] if w.get("name") == name}
    return found


def _refusal(ctx, grafana, request):
    """(code, message) of a CreateWorkspace AWS refuses; an accepted one is torn down and fails."""
    try:
        made = grafana.create_workspace(**request)["workspace"]
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    ctx.on_cleanup(_deleter(ctx, grafana, made["id"]))
    raise AssertionError(
        f"CreateWorkspace was accepted with status {made.get('status')!r} and name {made.get('name')!r}"
    )


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """While a workspace is CREATING, CreateWorkspace reusing its clientToken with another
    workspaceName is refused with ConflictException and creates nothing; the identical replay
    still returns the first workspace.
    """
    grafana = ctx.client("grafana")
    iam = ctx.client("iam")

    role_arn, drop_role = _make_role(ctx, iam)
    ctx.on_cleanup(drop_role)

    name = ctx.unique_name("sim2real-gfn-tok-")
    other_name = f"{name}-renamed"
    token = ctx.unique_name("sim2real-tok-")[:64]
    request = {
        "accountAccessType": "CURRENT_ACCOUNT",
        "permissionType": "CUSTOMER_MANAGED",
        "authenticationProviders": ["SAML"],
        "workspaceRoleArn": role_arn,
        "workspaceName": name,
        "clientToken": token,
        "tags": {"sim2real": CHECK},
    }

    first = _create(grafana, request)
    first_id = first["id"]
    ctx.on_cleanup(_deleter(ctx, grafana, first_id))
    assert isinstance(first_id, str) and _ID.fullmatch(first_id), (
        "CreateWorkspace returned an id that is not g- followed by 10 hex digits"
    )

    same = grafana.create_workspace(**request)["workspace"]
    if same.get("id") != first_id:
        ctx.on_cleanup(_deleter(ctx, grafana, same["id"]))
    assert same.get("id") == first_id, "the identical replay returned a different workspace id"

    status = _status_or_none(grafana, first_id)
    assert status == "CREATING", (
        f"before the conflicting request the workspace is {status!r}, expected CREATING"
    )
    got = _refusal(ctx, grafana, dict(request, workspaceName=other_name))
    assert got == ("ConflictException", "Duplicate request for workspace"), (
        f"reusing the clientToken with another name gave {got!r}"
    )

    def listed():
        return {nm: _ids_named(grafana, nm) for nm in (name, other_name)}

    seen = _poll(listed, lambda m: first_id in m[name], 120.0,
                 "the created workspace in ListWorkspaces")
    assert seen[name] == {first_id}, (
        f"ListWorkspaces holds {len(seen[name])} workspaces named {name!r}, expected exactly one"
    )
    assert seen[other_name] == set(), (
        f"the refused request left {len(seen[other_name])} workspace(s) named {other_name!r}"
    )

    left = ctx.time_left()
    wait = _ACTIVE_WAIT_S if left is None else max(60.0, min(_ACTIVE_WAIT_S, left - 300.0))
    status = _poll(lambda: _status_or_none(grafana, first_id), lambda s: s not in _MOVING,
                   wait, "a terminal status for the created workspace")
    assert status == "ACTIVE", f"workspace settled on {status!r}, expected ACTIVE"
    kept = grafana.describe_workspace(workspaceId=first_id)["workspace"]["name"]
    assert kept == name, f"the workspace is named {kept!r} after the refused request, not {name!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
