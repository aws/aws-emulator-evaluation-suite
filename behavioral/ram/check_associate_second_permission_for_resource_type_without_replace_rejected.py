"""associate-second-permission-for-resource-type-without-replace-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "associate-second-permission-for-resource-type-without-replace-rejected"
GROUP = "permission-association"
SERVICES = ["ram"]

_RTYPE = "ssm:Parameter"
_ACTIONS = {
    "reader": ["ssm:GetParameter"],
    "lister": ["ssm:GetParameter", "ssm:GetParameters"],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _make_permission(ctx, ram, role: str) -> str:
    name = ctx.unique_name(f"sim2real-rp{role[0]}-")
    arn = ram.create_permission(
        name=name, resourceType=_RTYPE,
        policyTemplate=json.dumps({"Effect": "Allow", "Action": _ACTIONS[role]}),
        tags=[{"key": "sim2real", "value": CHECK}],
    )["permission"]["arn"]
    ctx.on_cleanup(_teardown(lambda a=arn: ram.delete_permission(permissionArn=a),
                             "UnknownResourceException"))
    return arn


def _remove_share(ram, arn: str) -> None:
    """Delete the share, then wait for DELETED so its permissions can be deleted after it."""
    ram.delete_resource_share(resourceShareArn=arn)
    deadline = time.monotonic() + 45
    while True:
        found = ram.get_resource_shares(resourceOwner="SELF", resourceShareArns=[arn])[
            "resourceShares"]
        if not found or found[0]["status"] == "DELETED":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"share still {found[0]['status']!r} after its delete")
        time.sleep(2)


def _attached(ram, share_arn: str) -> dict:
    """Permission ARN -> association status for every permission on the share."""
    out, token = {}, None
    while True:
        kw = {"resourceShareArn": share_arn}
        if token:
            kw["nextToken"] = token
        page = ram.list_resource_share_permissions(**kw)
        for p in page["permissions"]:
            out[p["arn"]] = p.get("status")
        token = page.get("nextToken")
        if not token:
            return out


def _settle(ram, share_arn: str, want: dict) -> dict:
    """Poll the share's permissions until they equal ``want``; raise with the last read."""
    deadline = time.monotonic() + 90
    while True:
        seen = _attached(ram, share_arn)
        if seen == want:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"share permissions settled at {seen!r}, expected {want!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A share holds one managed permission per resource type: adding a second for the same type
    without replace is refused and leaves the first attached, and the same call with replace swaps it.

    Reference: https://docs.aws.amazon.com/ram/latest/userguide/working-with-sharing-update.html
    """
    ram = ctx.client("ram")
    first = _make_permission(ctx, ram, "reader")
    second = _make_permission(ctx, ram, "lister")

    share_arn = ram.create_resource_share(
        name=ctx.unique_name("sim2real-rps-"), allowExternalPrincipals=False,
        permissionArns=[first], tags=[{"key": "sim2real", "value": CHECK}],
    )["resourceShare"]["resourceShareArn"]
    ctx.on_cleanup(_teardown(lambda: _remove_share(ram, share_arn), "UnknownResourceException"))
    _settle(ram, share_arn, {first: "ASSOCIATED"})

    code, message = _refusal(lambda: ram.associate_resource_share_permission(
        resourceShareArn=share_arn, permissionArn=second))
    expected = (f"The permission {first} is associated. "
                "Multiple permissions per resource type is not supported yet.")
    assert (code, message) == ("InvalidParameterException", expected), (
        f"associating a second {_RTYPE} permission without replace gave {code!r}: {message!r}"
    )
    kept = _attached(ram, share_arn)
    assert kept == {first: "ASSOCIATED"}, (
        f"after the refused association the share holds {kept!r}, expected only the first"
    )

    swapped = ram.associate_resource_share_permission(
        resourceShareArn=share_arn, permissionArn=second, replace=True)
    assert swapped["returnValue"] is True, f"replace=True returned {swapped['returnValue']!r}"
    final = _settle(ram, share_arn, {second: "ASSOCIATED"})
    assert first not in final, f"the replaced permission is still on the share: {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
