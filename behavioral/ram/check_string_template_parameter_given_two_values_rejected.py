"""string-template-parameter-given-two-values-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "string-template-parameter-given-two-values-rejected"
GROUP = "parameterized-permissions"
SERVICES = ["ram"]


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple:
    """``(code, message)`` of the ClientError ``fn`` raises; raises itself when ``fn`` succeeds."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded and returned {got!r}")


def _delete_share(ram, arn: str) -> None:
    """Delete the share, then wait until a read reports it DELETED."""
    ram.delete_resource_share(resourceShareArn=arn)
    deadline = time.monotonic() + 60
    while True:
        rows = ram.get_resource_shares(resourceOwner="SELF", resourceShareArns=[arn])["resourceShares"]
        if not rows or rows[0]["status"] == "DELETED":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"share status stayed {rows[0]['status']!r} after the delete")
        time.sleep(2)


def _not_deleted(ram, name: str) -> list:
    """ARNs of shares this account owns under ``name`` that are not deleted, all pages."""
    out, token = [], None
    while True:
        kwargs = {"resourceOwner": "SELF", "name": name}
        if token:
            kwargs["nextToken"] = token
        page = ram.get_resource_shares(**kwargs)
        out += [s["resourceShareArn"] for s in page["resourceShares"]
                if s["status"] not in ("DELETING", "DELETED")]
        token = page.get("nextToken")
        if not token:
            return out


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A STRING template parameter takes exactly one value: a share giving it two is refused with
    InvalidParameterException and none is made, while two values for a STRING_LIST are accepted.

    Reference: https://docs.aws.amazon.com/ram/latest/userguide/parameterized-managed-permissions.html
    """
    ram = ctx.client("ram")
    perm_name = ctx.unique_name("sim2real-ram-sv-")
    share_name = ctx.unique_name("sim2real-ram-sv-s-")
    tag = [{"key": "sim2real", "value": CHECK}]

    perm_arn = ram.create_permission(
        name=perm_name, resourceType="ssm:Parameter", tags=tag,
        policyTemplate=json.dumps({
            "Effect": "Allow", "Action": ["ssm:GetParameter"],
            "Condition": {"StringEquals": {"aws:PrincipalTag/owner": "@{owner}",
                                           "aws:PrincipalTag/lane": "@{lanes}"}}}),
        permissionTemplateParameters=[
            {"name": "owner", "type": "STRING", "description": "the one owner tag that may read"},
            {"name": "lanes", "type": "STRING_LIST", "description": "lane tags that may read"}],
    )["permission"]["arn"]
    ctx.on_cleanup(_teardown(lambda: ram.delete_permission(permissionArn=perm_arn),
                             "UnknownResourceException"))
    assert re.fullmatch(
        rf"arn:[^:]+:ram:{re.escape(ctx.region)}:{ctx.account}:permission/{re.escape(perm_name)}", perm_arn
    ), f"CreatePermission returned an ARN of unexpected shape ({len(perm_arn)} chars)"

    def share(owner: list, lanes: list):
        return ram.create_resource_share(
            name=share_name, allowExternalPrincipals=False, permissionArns=[perm_arn], tags=tag,
            permissionTemplateParameters=[{"permissionArn": perm_arn, "permissionTemplateParameters": [
                {"name": "owner", "values": owner}, {"name": "lanes", "values": lanes}]}],
        )["resourceShare"]["resourceShareArn"]

    got = _refused(lambda: share(["ops", "dev"], ["fast"]))
    want = ("InvalidParameterException",
            "Parameter 'owner' is declared as STRING and must contain exactly one value, "
            "but 2 values were provided.")
    assert got == want, f"two values for a STRING parameter got {got!r}, expected {want!r}"
    stray = _not_deleted(ram, share_name)
    assert stray == [], f"the refused request still left {len(stray)} live share(s) under its name"

    share_arn = share(["ops"], ["fast", "slow"])
    ctx.on_cleanup(_teardown(lambda: _delete_share(ram, share_arn), "UnknownResourceException"))
    assert re.fullmatch(
        rf"arn:[^:]+:ram:{re.escape(ctx.region)}:{ctx.account}:resource-share/[0-9a-f-]{{36}}", share_arn
    ), f"CreateResourceShare returned an ARN of unexpected shape ({len(share_arn)} chars)"
    rows = [p for p in ram.list_resource_share_permissions(resourceShareArn=share_arn)["permissions"]
            if p["arn"] == perm_arn]
    assert len(rows) == 1, f"the accepted share lists the permission {len(rows)} time(s), expected once"
    values = {v["name"]: sorted(v.get("values") or []) for v in rows[0].get("permissionTemplateParameters", [])}
    assert values == {"owner": ["ops"], "lanes": ["fast", "slow"]}, (
        f"the accepted share lists values {values!r}, expected owner=ops and lanes fast, slow"
    )
    live = _not_deleted(ram, share_name)
    assert live == [share_arn], f"{len(live)} live share(s) carry the name, expected only the accepted one"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
