"""create-permission-set-name-pattern-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-permission-set-name-pattern-rejected"
GROUP = "validation"
SERVICES = ["sso-admin"]

_PATTERN_REFUSAL = (
    "Value of input 'name' failed to satisfy constraint: "
    "Member must satisfy regular expression pattern: [\\w+=,.@-]+"
)
_ACCOUNT_INSTANCE_REFUSAL = "This operation is not supported for account instances of IAM Identity Center."


def _teardown(undo, *not_found):
    """A cleanup that runs ``undo`` and raises on anything but the named not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _deadline(ctx, wanted_s):
    left = ctx.time_left()
    left = 600.0 if left is None else left
    return time.monotonic() + max(20.0, min(wanted_s, left - 90.0))


def _drop_instance(ctx, sso, arn):
    """Delete the instance this check created and wait until ListInstances no longer shows it."""
    _teardown(lambda: sso.delete_instance(InstanceArn=arn), "ResourceNotFoundException")()
    until = _deadline(ctx, 180.0)
    while True:
        if not any(i["InstanceArn"] == arn for i in sso.list_instances()["Instances"]):
            return
        if time.monotonic() > until:
            raise AssertionError("the Identity Center instance was still listed after its deletion")
        time.sleep(2)


def _own_account_instance(ctx, sso):
    """Create this check's own account instance of Identity Center and wait until it is ACTIVE."""
    arn = sso.create_instance(
        Name=ctx.unique_name("sim2real-idc-"), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["InstanceArn"]
    ctx.on_cleanup(lambda: _drop_instance(ctx, sso, arn))
    until = _deadline(ctx, 240.0)
    while True:
        status = sso.describe_instance(InstanceArn=arn)["Status"]
        if status == "ACTIVE":
            return arn
        if status == "CREATE_FAILED":
            raise AssertionError(f"the check's own Identity Center instance reached {status!r}")
        if time.monotonic() > until:
            raise AssertionError(f"the check's own Identity Center instance was still {status!r}")
        time.sleep(2)


def _refused(fn, undo):
    """``(code, message)`` of the refusal; an unexpected success is undone and then raises."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    undo(out)
    raise AssertionError(f"expected a refusal, but the call succeeded: {out!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control", "resource:account-singleton:identity-center-instance")
def run(ctx) -> None:
    """CreatePermissionSet refuses a Name holding a space or a '#' on its pattern, while a Name of
    32 word and + = , . @ - characters passes validation and meets the account-instance refusal.
    The check creates and owns its account instance, which supports no permission sets.
    """
    sso = ctx.client("sso-admin")
    instance_arn = _own_account_instance(ctx, sso)

    def undo(out):
        ps = out["PermissionSet"]["PermissionSetArn"]
        sso.delete_permission_set(InstanceArn=instance_arn, PermissionSetArn=ps)

    stem = ctx.unique_name("sim2real-ps-")
    for bad in (stem + " x", stem + "#x"):
        got = _refused(lambda n=bad: sso.create_permission_set(InstanceArn=instance_arn, Name=n), undo)
        assert got == ("ValidationException", _PATTERN_REFUSAL), (
            f"Name {bad!r} outside the pattern drew {got!r}"
        )

    neighbour = stem + "+=,.@_-x"
    assert len(neighbour) == 32, f"the legal neighbour is {len(neighbour)} characters, not the 32 maximum"
    got = _refused(lambda: sso.create_permission_set(InstanceArn=instance_arn, Name=neighbour), undo)
    assert got == ("ValidationException", _ACCOUNT_INSTANCE_REFUSAL), (
        f"Name {neighbour!r} inside the pattern drew {got!r}, not the account-instance refusal"
    )

    status = sso.describe_instance(InstanceArn=instance_arn)["Status"]
    assert status == "ACTIVE", f"the instance read {status!r} after the refused creates"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
