"""network-access-control-prefix-list-gates-workspace-endpoint-rejected."""
from __future__ import annotations

import json
import re
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "network-access-control-prefix-list-gates-workspace-endpoint-rejected"
GROUP = "network-access"
SERVICES = ["grafana"]

# A documentation range (RFC 5737): no runner sends from it.
_FOREIGN_RANGE = "198.51.100.0/24"
_BUSY = ("CREATING", "UPDATING")


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


class _KeepRedirect(urllib.request.HTTPRedirectHandler):
    """Report a redirect as the answer instead of following it."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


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


def _settled(gr, workspace_id: str, deadline: float, want=None) -> dict:
    """DescribeWorkspace once the workspace is idle and, when given, ``want`` holds for it."""
    pause = 2.0
    while True:
        ws = gr.describe_workspace(workspaceId=workspace_id)["workspace"]
        if ws["status"] not in _BUSY and (want is None or want(ws)):
            return ws
        if time.monotonic() > deadline:
            raise AssertionError(f"workspace still {ws['status']!r} at its deadline")
        time.sleep(pause)
        pause = min(pause * 2, 15.0)


def _remove_workspace(gr, workspace_id: str) -> None:
    """Delete the workspace once it is idle, then wait until DescribeWorkspace stops finding it."""
    deadline = time.monotonic() + 780.0
    pause = 2.0
    deleted = False
    while True:
        try:
            status = gr.describe_workspace(workspaceId=workspace_id)["workspace"]["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if not deleted and status not in _BUSY and status != "DELETING":
            try:
                gr.delete_workspace(workspaceId=workspace_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            deleted = True
        if time.monotonic() > deadline:
            raise AssertionError(f"workspace still {status!r} after its delete window")
        time.sleep(pause)
        pause = min(pause * 2, 15.0)


def _create_role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-nacgate-")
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
    return arn


def _prefix_list(ctx, ec2, cidrs: list[str]) -> str:
    pl_id = ec2.create_managed_prefix_list(
        PrefixListName=ctx.unique_name("sim2real-nacgate-"),
        AddressFamily="IPv4",
        MaxEntries=max(1, len(cidrs)),
        Entries=[{"Cidr": c} for c in cidrs],
        TagSpecifications=[{
            "ResourceType": "prefix-list", "Tags": [{"Key": "sim2real", "Value": CHECK}],
        }],
    )["PrefixList"]["PrefixListId"]
    ctx.on_cleanup(_teardown(
        lambda p=pl_id: ec2.delete_managed_prefix_list(PrefixListId=p),
        "InvalidPrefixListID.NotFound",
    ))
    assert re.fullmatch(r"pl-[0-9a-f]+", pl_id), (
        f"CreateManagedPrefixList returned an id of {len(pl_id)} characters off the pl-<hex> form"
    )
    return pl_id


def _create_workspace(ctx, gr, role_arn: str) -> str:
    """CreateWorkspace, retrying while a new role is not yet usable by the service."""
    pause = 2.0
    for attempt in range(8):
        try:
            ws = gr.create_workspace(
                accountAccessType="CURRENT_ACCOUNT",
                permissionType="SERVICE_MANAGED",
                authenticationProviders=["SAML"],
                workspaceName=ctx.unique_name("sim2real-nacgate-"),
                workspaceRoleArn=role_arn,
                tags={"sim2real": CHECK},
            )["workspace"]
            return ws["id"]
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ValidationException" or "role" not in err.get("Message", "").lower():
                raise
            if attempt == 7:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 20.0)
    raise AssertionError("unreachable")


def _status(ctx, url: str):
    """(status, Location) of an unauthenticated GET, or (None, None) when nothing answered."""
    opener = urllib.request.build_opener(
        _KeepRedirect(), urllib.request.HTTPSHandler(context=_ssl_context(ctx.http_verify))
    )
    try:
        with opener.open(url, timeout=15) as resp:
            return resp.status, resp.headers.get("Location")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.headers.get("Location")
    except OSError:
        return None, None


def _until_status(ctx, url: str, want: int, deadline: float):
    """Poll the endpoint until it answers ``want``; raise with the last answer at the deadline."""
    pause = 2.0
    last = (None, None)
    while True:
        last = _status(ctx, url)
        if last[0] == want:
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"workspace endpoint answered {last!r}, expected status {want}")
        time.sleep(pause)
        pause = min(pause * 2, 10.0)


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """With empty prefix-list and VPC-endpoint lists the workspace endpoint refuses every caller with
    403; a prefix list holding the caller's range admits it again, and one holding only another
    range refuses it, while vpceIds stays empty throughout.

    Reference: https://docs.aws.amazon.com/grafana/latest/userguide/AMG-configure-nac.html
    """
    gr = ctx.client("grafana")
    iam = ctx.client("iam")
    ec2 = ctx.client("ec2")

    role_arn = _create_role(ctx, iam)
    own_pl = _prefix_list(ctx, ec2, ctx.ingress_cidrs())
    foreign_pl = _prefix_list(ctx, ec2, [_FOREIGN_RANGE])

    workspace_id = _create_workspace(ctx, gr, role_arn)
    ctx.on_cleanup(lambda w=workspace_id: _remove_workspace(gr, w))
    assert re.fullmatch(r"g-[0-9a-f]{10}", workspace_id), (
        f"CreateWorkspace returned an id of {len(workspace_id)} characters off the g-<10 hex> form"
    )

    ws = _settled(gr, workspace_id, _deadline(ctx, 1200.0))
    assert ws["status"] == "ACTIVE", f"new workspace settled as {ws['status']!r}, expected ACTIVE"
    host = ws.get("endpoint") or ""
    under = rf"{re.escape(workspace_id)}\.grafana-workspace\.{re.escape(ctx.region)}\.[a-z0-9.-]+"
    assert re.fullmatch(under, host), (
        f"DescribeWorkspace endpoint has {len(host)} characters, not a host under grafana-workspace"
    )
    url = ctx.endpoint_url(host) + "/"

    _, location = _until_status(ctx, url, 302, _deadline(ctx, 300.0))
    assert location == "/login", (
        f"an open workspace redirected an anonymous GET to {location!r}, expected '/login'"
    )

    gr.update_workspace(
        workspaceId=workspace_id, networkAccessControl={"prefixListIds": [], "vpceIds": []}
    )
    blocked = _settled(gr, workspace_id, _deadline(ctx, 900.0),
                       lambda w: w.get("networkAccessControl") == {"prefixListIds": [], "vpceIds": []})
    assert blocked["networkAccessControl"] == {"prefixListIds": [], "vpceIds": []}, (
        f"DescribeWorkspace shows networkAccessControl {blocked.get('networkAccessControl')!r}"
    )
    _, location = _until_status(ctx, url, 403, _deadline(ctx, 300.0))
    assert location is None, f"a refused request still redirected to {location!r}"

    gr.update_workspace(
        workspaceId=workspace_id,
        networkAccessControl={"prefixListIds": [own_pl], "vpceIds": []},
    )
    admitted = _settled(gr, workspace_id, _deadline(ctx, 900.0),
                        lambda w: (w.get("networkAccessControl") or {}).get("prefixListIds") == [own_pl])
    assert admitted["networkAccessControl"] == {"prefixListIds": [own_pl], "vpceIds": []}, (
        f"DescribeWorkspace shows networkAccessControl {admitted.get('networkAccessControl')!r}"
    )
    _, location = _until_status(ctx, url, 302, _deadline(ctx, 300.0))
    assert location == "/login", (
        f"a caller inside the allowed prefix list was redirected to {location!r}, expected '/login'"
    )

    gr.update_workspace(
        workspaceId=workspace_id,
        networkAccessControl={"prefixListIds": [foreign_pl], "vpceIds": []},
    )
    elsewhere = _settled(gr, workspace_id, _deadline(ctx, 900.0),
                         lambda w: (w.get("networkAccessControl") or {}).get("prefixListIds") == [foreign_pl])
    assert elsewhere["networkAccessControl"] == {"prefixListIds": [foreign_pl], "vpceIds": []}, (
        f"DescribeWorkspace shows networkAccessControl {elsewhere.get('networkAccessControl')!r}"
    )
    _, location = _until_status(ctx, url, 403, _deadline(ctx, 300.0))
    assert location is None, f"a caller outside the allowed prefix list was redirected to {location!r}"
    assert elsewhere["status"] == "ACTIVE", (
        f"workspace settled as {elsewhere['status']!r} after the update, expected ACTIVE"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
