"""share-after-new-permission-version-binds-the-new-default."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "share-after-new-permission-version-binds-the-new-default"
GROUP = "parameterized-permissions"
SERVICES = ["ram"]

_TAG = [{"key": "sim2real", "value": CHECK}]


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


def _bound(ram, share_arn: str, perm_arn: str) -> tuple:
    """``(version, defaultVersion, {name: values})`` of the permission the share lists."""
    rows = [p for p in ram.list_resource_share_permissions(resourceShareArn=share_arn)["permissions"]
            if p["arn"] == perm_arn]
    assert len(rows) == 1, f"the share lists the check's permission {len(rows)} time(s), expected once"
    row = rows[0]
    values = {v["name"]: v.get("values") for v in row.get("permissionTemplateParameters", [])}
    return row["version"], row["defaultVersion"], values


def _live(ram, name: str) -> list:
    """Shares this account owns under ``name`` that are not deleted, all pages."""
    out, token = [], None
    while True:
        kwargs = {"resourceOwner": "SELF", "name": name}
        if token:
            kwargs["nextToken"] = token
        page = ram.get_resource_shares(**kwargs)
        out += [s for s in page["resourceShares"] if s["status"] not in ("DELETING", "DELETED")]
        token = page.get("nextToken")
        if not token:
            return out


@tags("axis:happy-path", "cap:c3", "concern:representation", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """A new permission version is the default at once: a new share must supply the parameters it
    declares and binds version 2, while a share made earlier keeps version 1 and its own values.

    Reference: https://docs.aws.amazon.com/ram/latest/userguide/parameterized-managed-permissions.html
    """
    ram = ctx.client("ram")
    perm_name = ctx.unique_name("sim2real-ram-pv-")
    first_name = ctx.unique_name("sim2real-ram-pv-a-")
    second_name = ctx.unique_name("sim2real-ram-pv-b-")

    perm_arn = ram.create_permission(
        name=perm_name, resourceType="ssm:Parameter", tags=_TAG,
        policyTemplate=json.dumps({
            "Effect": "Allow", "Action": ["ssm:GetParameter"],
            "Condition": {"StringEquals": {"aws:PrincipalTag/division": "@{division}"}}}),
        permissionTemplateParameters=[
            {"name": "division", "type": "STRING", "description": "division tag that may read"}],
    )["permission"]["arn"]
    ctx.on_cleanup(_teardown(lambda: ram.delete_permission(permissionArn=perm_arn),
                             "UnknownResourceException"))
    assert re.fullmatch(
        rf"arn:[^:]+:ram:{re.escape(ctx.region)}:{ctx.account}:permission/{re.escape(perm_name)}", perm_arn
    ), f"CreatePermission returned an ARN of unexpected shape ({len(perm_arn)} chars)"

    def share(name: str, values: list) -> str:
        arn = ram.create_resource_share(
            name=name, allowExternalPrincipals=False, permissionArns=[perm_arn], tags=_TAG,
            permissionTemplateParameters=[{"permissionArn": perm_arn,
                                           "permissionTemplateParameters": values}],
        )["resourceShare"]["resourceShareArn"]
        assert re.fullmatch(
            rf"arn:[^:]+:ram:{re.escape(ctx.region)}:{ctx.account}:resource-share/[0-9a-f-]{{36}}", arn
        ), f"CreateResourceShare returned an ARN of unexpected shape ({len(arn)} chars)"
        return arn

    first = share(first_name, [{"name": "division", "values": ["north"]}])
    ctx.on_cleanup(_teardown(lambda: _delete_share(ram, first), "UnknownResourceException"))
    before = _bound(ram, first, perm_arn)
    assert before == ("1", True, {"division": ["north"]}), (
        f"the first share binds {before!r}, expected version 1 as default with division=north"
    )

    v2 = ram.create_permission_version(
        permissionArn=perm_arn,
        policyTemplate=json.dumps({
            "Effect": "Allow", "Action": ["ssm:GetParameter"],
            "Condition": {"StringEquals": {"aws:PrincipalTag/campus": "@{campuses}"}}}),
        permissionTemplateParameters=[
            {"name": "campuses", "type": "STRING_LIST", "description": "campus tags that may read"}],
    )["permission"]
    assert (v2["version"], v2["defaultVersion"]) == ("2", True), (
        f"CreatePermissionVersion answered version/default {(v2['version'], v2['defaultVersion'])!r}"
    )

    got = _refused(lambda: share(second_name, [{"name": "division", "values": ["north"]}]))
    want = ("InvalidParameterException",
            f"The specified managed permission template parameter names do not match for {perm_arn}")
    assert got == want, (
        f"a new share with the version 1 parameters got {got[0]!r}, message match {got[1] == want[1]}"
    )
    stray = _live(ram, second_name)
    assert stray == [], f"the refused share still left {len(stray)} live share(s) under its name"

    second = share(second_name, [{"name": "campuses", "values": ["east", "west"]}])
    ctx.on_cleanup(_teardown(lambda: _delete_share(ram, second), "UnknownResourceException"))
    version, default, values = _bound(ram, second, perm_arn)
    assert (version, default) == ("2", True), (
        f"the share made after the new version binds version/default {(version, default)!r}"
    )
    assert sorted(values.get("campuses") or []) == ["east", "west"] and list(values) == ["campuses"], (
        f"the share made after the new version lists values {values!r}, expected campuses east, west"
    )

    after = _bound(ram, first, perm_arn)
    assert after == ("1", False, {"division": ["north"]}), (
        f"the earlier share now binds {after!r}, expected version 1, no longer default, division=north"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
