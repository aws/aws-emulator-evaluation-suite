"""replaced-template-values-show-in-share-permission-listings."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "replaced-template-values-show-in-share-permission-listings"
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


def _share_values(ram, share_arn: str, perm_arn: str) -> dict:
    """Template values ListResourceSharePermissions reports for the permission on the share."""
    rows = [p for p in ram.list_resource_share_permissions(resourceShareArn=share_arn)["permissions"]
            if p["arn"] == perm_arn]
    assert len(rows) == 1, f"the share lists the check's permission {len(rows)} time(s), expected once"
    return {v["name"]: sorted(v.get("values") or []) for v in rows[0].get("permissionTemplateParameters", [])}


def _association_values(ram, share_arn: str, perm_arn: str) -> dict:
    """Template values ListPermissionAssociations reports for this share, all pages."""
    rows, token = [], None
    while True:
        kwargs = {"permissionArn": perm_arn, "resourceOwner": "SELF"}
        if token:
            kwargs["nextToken"] = token
        page = ram.list_permission_associations(**kwargs)
        rows += [p for p in page["permissions"] if p["resourceShareArn"] == share_arn]
        token = page.get("nextToken")
        if not token:
            break
    assert len(rows) == 1, f"the permission lists {len(rows)} association(s) with the share, expected one"
    return {v["name"]: sorted(v.get("values") or []) for v in rows[0].get("permissionTemplateParameters", [])}


def _until(read, want, what: str):
    """Poll ``read()`` until it equals ``want``; raise quoting the last answer at the deadline."""
    deadline = time.monotonic() + 60
    while True:
        got = read()
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} stayed {got!r}, expected {want!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:representation", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """Replacing a share's permission with new template values changes the values both listings
    report; a replace naming an undeclared parameter is refused and leaves both unchanged, while the
    same replace without it is accepted.

    Reference: https://docs.aws.amazon.com/ram/latest/userguide/parameterized-managed-permissions.html
    """
    ram = ctx.client("ram")
    perm_name = ctx.unique_name("sim2real-ram-rv-")
    share_name = ctx.unique_name("sim2real-ram-rv-s-")
    tag = [{"key": "sim2real", "value": CHECK}]

    perm_arn = ram.create_permission(
        name=perm_name, resourceType="ssm:Parameter", tags=tag,
        policyTemplate=json.dumps({
            "Effect": "Allow", "Action": ["ssm:GetParameter", "ssm:GetParameters"],
            "Condition": {"StringEquals": {"aws:PrincipalTag/squad": "@{squads}"}}}),
        permissionTemplateParameters=[
            {"name": "squads", "type": "STRING_LIST", "description": "squad tags that may read"}],
    )["permission"]["arn"]
    ctx.on_cleanup(_teardown(lambda: ram.delete_permission(permissionArn=perm_arn),
                             "UnknownResourceException"))
    assert re.fullmatch(
        rf"arn:[^:]+:ram:{re.escape(ctx.region)}:{ctx.account}:permission/{re.escape(perm_name)}", perm_arn
    ), f"CreatePermission returned an ARN of unexpected shape ({len(perm_arn)} chars)"

    share_arn = ram.create_resource_share(
        name=share_name, allowExternalPrincipals=False, permissionArns=[perm_arn], tags=tag,
        permissionTemplateParameters=[{"permissionArn": perm_arn, "permissionTemplateParameters": [
            {"name": "squads", "values": ["amber", "jade"]}]}],
    )["resourceShare"]["resourceShareArn"]
    ctx.on_cleanup(_teardown(lambda: _delete_share(ram, share_arn), "UnknownResourceException"))
    assert re.fullmatch(
        rf"arn:[^:]+:ram:{re.escape(ctx.region)}:{ctx.account}:resource-share/[0-9a-f-]{{36}}", share_arn
    ), f"CreateResourceShare returned an ARN of unexpected shape ({len(share_arn)} chars)"

    original = {"squads": ["amber", "jade"]}
    _until(lambda: _share_values(ram, share_arn, perm_arn), original, "the share's listed values")

    replaced = ram.associate_resource_share_permission(
        resourceShareArn=share_arn, permissionArn=perm_arn, replace=True,
        permissionTemplateParameters=[{"name": "squads", "values": ["coral"]}],
    )
    assert replaced.get("returnValue") is True, f"the replace answered {replaced.get('returnValue')!r}"

    updated = {"squads": ["coral"]}
    _until(lambda: _share_values(ram, share_arn, perm_arn), updated,
           "ListResourceSharePermissions values after the replace")
    _until(lambda: _association_values(ram, share_arn, perm_arn), updated,
           "ListPermissionAssociations values after the replace")

    got = _refused(lambda: ram.associate_resource_share_permission(
        resourceShareArn=share_arn, permissionArn=perm_arn, replace=True,
        permissionTemplateParameters=[{"name": "squads", "values": ["slate"]},
                                      {"name": "region", "values": ["inner"]}],
    ))
    want = ("InvalidParameterException",
            f"The specified managed permission template parameter names do not match for {perm_arn}")
    assert got == want, (
        f"a replace naming an undeclared parameter got {got[0]!r}, message match {got[1] == want[1]}"
    )
    kept = _share_values(ram, share_arn, perm_arn)
    assert kept == updated, f"the refused replace changed the share's listed values to {kept!r}"
    kept = _association_values(ram, share_arn, perm_arn)
    assert kept == updated, f"the refused replace changed the association's values to {kept!r}"

    neighbour = ram.associate_resource_share_permission(
        resourceShareArn=share_arn, permissionArn=perm_arn, replace=True,
        permissionTemplateParameters=[{"name": "squads", "values": ["slate"]}],
    )
    assert neighbour.get("returnValue") is True, (
        f"the replace without the undeclared parameter answered {neighbour.get('returnValue')!r}"
    )
    final = {"squads": ["slate"]}
    _until(lambda: _share_values(ram, share_arn, perm_arn), final,
           "ListResourceSharePermissions values after the declared-only replace")
    _until(lambda: _association_values(ram, share_arn, perm_arn), final,
           "ListPermissionAssociations values after the declared-only replace")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
