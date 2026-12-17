"""delete-default-or-only-permission-version-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-default-or-only-permission-version-rejected"
GROUP = "permission-versions"
SERVICES = ["ram"]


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


def _versions(ram, arn: str) -> dict:
    """Version number -> (status, defaultVersion) from every ListPermissionVersions page."""
    out, token = {}, None
    while True:
        kw = {"permissionArn": arn}
        if token:
            kw["nextToken"] = token
        page = ram.list_permission_versions(**kw)
        for v in page["permissions"]:
            out[v["version"]] = (v["status"], v["defaultVersion"])
        token = page.get("nextToken")
        if not token:
            return out


_IS_DEFAULT = (
    "The specified permission version is currently the default version. Set another version of "
    "this permission as default version and try again. If deleting all versions of a permission, "
    "use DeletePermission."
)


def _policy(actions: list) -> str:
    return json.dumps({"Effect": "Allow", "Action": actions})


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Neither the only version nor the default version of a customer managed permission can be
    deleted; a non-default version can, and the version list then reports it DELETED.

    Reference: https://docs.aws.amazon.com/ram/latest/userguide/create-customer-managed-permissions.html
    """
    ram = ctx.client("ram")
    arn = ram.create_permission(
        name=ctx.unique_name("sim2real-rpe-"), resourceType="ssm:Parameter",
        policyTemplate=_policy(["ssm:GetParameter"]), tags=[{"key": "sim2real", "value": CHECK}],
    )["permission"]["arn"]
    ctx.on_cleanup(_teardown(lambda: ram.delete_permission(permissionArn=arn),
                             "UnknownResourceException"))

    only = _refusal(lambda: ram.delete_permission_version(permissionArn=arn, permissionVersion=1))
    assert only == ("OperationNotPermittedException", _IS_DEFAULT), (
        f"deleting the only version gave {only!r}"
    )

    ram.create_permission_version(permissionArn=arn,
                                  policyTemplate=_policy(["ssm:GetParameters"]))
    default = _refusal(
        lambda: ram.delete_permission_version(permissionArn=arn, permissionVersion=2))
    assert default == ("OperationNotPermittedException", _IS_DEFAULT), (
        f"deleting the default version 2 gave {default!r}"
    )
    both = _versions(ram, arn)
    assert both == {"1": ("UNATTACHABLE", False), "2": ("ATTACHABLE", True)}, (
        f"after the refused deletes the versions read {both!r}"
    )

    gone = ram.delete_permission_version(permissionArn=arn, permissionVersion=1)
    assert gone["returnValue"] is True, (
        f"deleting non-default version 1 returned {gone!r}"
    )
    deadline = time.monotonic() + 120
    while True:
        after = _versions(ram, arn)
        if after.get("1", ("DELETED",))[0] == "DELETED":
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"version 1 never reached DELETED: {after!r}")
        time.sleep(2)
    assert after == {"1": ("DELETED", False), "2": ("ATTACHABLE", True)}, (
        f"after deleting version 1 the list reads {after!r}"
    )
    kept = ram.get_permission(permissionArn=arn)["permission"]
    assert (kept["version"], kept["defaultVersion"]) == ("2", True), (
        f"the default read after the delete is version {kept['version']!r} "
        f"default={kept['defaultVersion']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
