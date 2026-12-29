"""empty-network-allow-lists-refuse-workspace-http-api."""
from __future__ import annotations

import json
import re
import ssl
import time
import urllib.error
import urllib.request

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "empty-network-allow-lists-refuse-workspace-http-api"
GROUP = "network-access"
SERVICES = ["grafana"]

_SETTLE_WAIT_S = 900
_REACH_WAIT_S = 300
_BUSY = {"CREATING", "UPDATING", "UPGRADING", "VERSION_UPDATING"}


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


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
    deadline = time.monotonic() + _SETTLE_WAIT_S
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
    raise AssertionError(f"workspace {workspace_id} was still present after {_SETTLE_WAIT_S}s")


def _settled(ctx, grafana, workspace_id: str) -> dict:
    """The workspace once it leaves every in-progress status."""
    deadline = time.monotonic() + _cap(ctx, _SETTLE_WAIT_S)
    attempt = 0
    while True:
        ws = grafana.describe_workspace(workspaceId=workspace_id)["workspace"]
        if ws["status"] not in _BUSY:
            return ws
        if time.monotonic() > deadline:
            raise AssertionError(f"workspace still {ws['status']!r} when the wait ran out")
        _pause(attempt)
        attempt += 1


def _get(ctx, url: str, token: str) -> tuple[int | None, str]:
    """(status, body) of one authenticated GET; None when nothing answered."""
    req = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}"})
    try:
        with urllib.request.urlopen(
            req, timeout=15, context=_ssl_context(ctx.http_verify)
        ) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")
    except OSError:
        return None, ""


def _until(ctx, url: str, token: str, done) -> tuple[int | None, str]:
    """GET until ``done(status)`` holds; the last answer is raised when the wait runs out."""
    deadline = time.monotonic() + _cap(ctx, _REACH_WAIT_S)
    attempt = 0
    while True:
        status, body = _get(ctx, url, token)
        if done(status):
            return status, body
        if time.monotonic() > deadline:
            raise AssertionError(f"GET {url} kept answering {status!r}: {body[:300]!r}")
        _pause(attempt)
        attempt += 1


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """With empty prefix-list and VPC-endpoint allow lists a workspace refuses even an authenticated
    HTTP API call, and removing the network access configuration lets the same call through again.
    """
    grafana = ctx.client("grafana")
    made = _create_workspace(
        grafana,
        accountAccessType="CURRENT_ACCOUNT",
        permissionType="SERVICE_MANAGED",
        authenticationProviders=["SAML"],
        workspaceName=ctx.unique_name("sim2real-nac-"),
        workspaceRoleArn=_make_role(ctx),
        tags={"sim2real": CHECK},
    )
    workspace_id = made["id"]
    ctx.on_cleanup(lambda: _drop_workspace(grafana, workspace_id))
    assert re.fullmatch(r"g-[0-9a-f]{10}", workspace_id), f"workspace id {workspace_id!r}"

    ws = _settled(ctx, grafana, workspace_id)
    assert ws["status"] == "ACTIVE", f"new workspace settled as {ws['status']!r}"
    host = ws["endpoint"]
    assert host.split(".")[:3] == [workspace_id, "grafana-workspace", ctx.region], (
        f"workspace endpoint {host!r}"
    )
    url = f"{ctx.endpoint_url(host)}/api/org"

    sa_name = ctx.unique_name("sim2real-sa-")
    account = grafana.create_workspace_service_account(
        workspaceId=workspace_id, name=sa_name, grafanaRole="VIEWER"
    )
    ctx.on_cleanup(_teardown(
        lambda: grafana.delete_workspace_service_account(
            workspaceId=workspace_id, serviceAccountId=account["id"]
        ),
        "ResourceNotFoundException",
    ))
    assert re.fullmatch(r"[1-9][0-9]*", account["id"]), f"service account id {account['id']!r}"
    assert (account["workspaceId"], account["name"], account["grafanaRole"]) == (
        workspace_id, sa_name, "VIEWER"
    ), f"service account echo {account!r}"
    token = grafana.create_workspace_service_account_token(
        workspaceId=workspace_id,
        serviceAccountId=account["id"],
        name=ctx.unique_name("sim2real-tok-"),
        secondsToLive=3600,
    )["serviceAccountToken"]["key"]
    assert isinstance(token, str) and re.fullmatch(r"\S+", token), "token key is empty or spaced"

    status, body = _until(ctx, url, token, lambda s: s == 200)
    org = json.loads(body)
    assert isinstance(org.get("id"), int) and org["id"] >= 1, f"open /api/org id: {body[:300]!r}"
    assert isinstance(org.get("name"), str) and org["name"].strip(), (
        f"open /api/org name: {body[:300]!r}"
    )

    grafana.update_workspace(
        workspaceId=workspace_id, networkAccessControl={"prefixListIds": [], "vpceIds": []}
    )
    ws = _settled(ctx, grafana, workspace_id)
    assert ws["status"] == "ACTIVE", f"workspace settled as {ws['status']!r} after the update"
    assert ws.get("networkAccessControl") == {"prefixListIds": [], "vpceIds": []}, (
        f"stored network access control: {ws.get('networkAccessControl')!r}"
    )
    status, body = _until(ctx, url, token, lambda s: s == 403)
    assert (status, body) == (403, "Forbidden"), f"blocked answer {status!r} {body[:400]!r}"

    grafana.update_workspace(workspaceId=workspace_id, removeNetworkAccessConfiguration=True)
    ws = _settled(ctx, grafana, workspace_id)
    assert ws["status"] == "ACTIVE", f"workspace settled as {ws['status']!r} after the removal"
    assert ws.get("networkAccessControl") is None, (
        f"network access control left after removal: {ws.get('networkAccessControl')!r}"
    )
    status, body = _until(ctx, url, token, lambda s: s == 200)
    reopened = json.loads(body)
    assert (reopened.get("id"), reopened.get("name")) == (org["id"], org["name"]), (
        f"reopened /api/org {body[:300]!r} differs from the org first served"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
