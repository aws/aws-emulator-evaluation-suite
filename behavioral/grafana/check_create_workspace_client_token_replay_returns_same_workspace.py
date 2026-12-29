"""create-workspace-client-token-replay-returns-same-workspace."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-workspace-client-token-replay-returns-same-workspace"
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


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateWorkspace replayed with the same clientToken and identical parameters while the first
    workspace is CREATING returns that workspace, and only one workspace with the name exists.
    """
    grafana = ctx.client("grafana")
    iam = ctx.client("iam")

    role_arn, drop_role = _make_role(ctx, iam)
    ctx.on_cleanup(drop_role)

    name = ctx.unique_name("sim2real-gfn-idem-")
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
    assert first.get("status") == "CREATING", (
        f"CreateWorkspace returned status {first.get('status')!r}, expected CREATING"
    )
    sent = {
        "name": name,
        "accountAccessType": "CURRENT_ACCOUNT",
        "permissionType": "CUSTOMER_MANAGED",
        "workspaceRoleArn": role_arn,
    }
    for field, value in sent.items():
        assert first.get(field) == value, (
            f"CreateWorkspace returned {field} {first.get(field)!r}, expected {value!r}"
        )

    for replay in (1, 2):
        status = _status_or_none(grafana, first_id)
        assert status == "CREATING", (
            f"before replay {replay} the workspace is {status!r}, expected CREATING"
        )
        again = grafana.create_workspace(**request)["workspace"]
        if again.get("id") != first_id:
            ctx.on_cleanup(_deleter(ctx, grafana, again["id"]))
        assert again.get("id") == first_id, (
            f"replay {replay} with the same clientToken returned a different workspace id"
        )
        for field, value in sent.items():
            assert again.get(field) == value, (
                f"replay {replay} returned {field} {again.get(field)!r}, expected {value!r}"
            )

    ids = _poll(lambda: _ids_named(grafana, name), lambda found: first_id in found,
                120.0, "the created workspace in ListWorkspaces")
    assert ids == {first_id}, (
        f"ListWorkspaces holds {len(ids)} workspaces named {name!r}, expected exactly one"
    )

    left = ctx.time_left()
    wait = _ACTIVE_WAIT_S if left is None else max(60.0, min(_ACTIVE_WAIT_S, left - 300.0))
    status = _poll(lambda: _status_or_none(grafana, first_id), lambda s: s not in _MOVING,
                   wait, "a terminal status for the created workspace")
    assert status == "ACTIVE", f"workspace settled on {status!r}, expected ACTIVE"

    settled = _ids_named(grafana, name)
    assert settled == {first_id}, (
        f"after ACTIVE ListWorkspaces holds {len(settled)} workspaces named {name!r}, expected one"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
