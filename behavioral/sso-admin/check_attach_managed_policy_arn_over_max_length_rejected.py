"""attach-managed-policy-arn-over-max-length-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "attach-managed-policy-arn-over-max-length-rejected"
GROUP = "input-validation"
SERVICES = ["sso-admin"]

_POLICY_PREFIX = "arn:aws:iam::aws:policy/"
_ACCOUNT_INSTANCE = "This operation is not supported for account instances of IAM Identity Center."


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused but succeeded: {out!r}")


def _instance_status(sso, arn):
    """The listed status of instance ``arn``, or None once it is no longer listed."""
    for page in sso.get_paginator("list_instances").paginate():
        for inst in page.get("Instances", []):
            if inst["InstanceArn"] == arn:
                return inst.get("Status")
    return None


def _drop_instance(sso, arn):
    """Delete the check's instance and wait until it is no longer listed, so another can be made."""
    try:
        sso.delete_instance(InstanceArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 45
    while (status := _instance_status(sso, arn)) is not None:
        if time.monotonic() > deadline:
            raise AssertionError(f"instance still present after its delete, status {status!r}")
        time.sleep(2)


def _new_instance(ctx, sso):
    """An Identity Center account instance of this check's own, ACTIVE, deleted at cleanup."""
    name = ctx.unique_name("sim2real-idc-")
    for attempt in range(7):
        try:
            arn = sso.create_instance(Name=name, Tags=[{"Key": "sim2real", "Value": CHECK}])["InstanceArn"]
            break
        except ClientError as exc:
            # A prior instance's service-linked role may still be deleting; AWS asks to retry.
            err = exc.response["Error"]
            left = ctx.time_left()
            if err["Code"] != "ConflictException" or "Service-linked role" not in err.get("Message", "") \
                    or attempt == 6 or (left is not None and left < 120):
                raise
        time.sleep(5 + 5 * attempt)
    ctx.on_cleanup(lambda a=arn: _drop_instance(sso, a))
    assert re.fullmatch(r"arn:aws:sso:::instance/(sso)?ins-[a-zA-Z0-9-.]{16}", arn), (
        f"CreateInstance returned an InstanceArn not of the documented form ({len(arn)} characters)"
    )
    left = ctx.time_left()
    cap = 150.0 if left is None else max(5.0, min(150.0, left - 60))
    deadline = time.monotonic() + cap
    while (status := _instance_status(sso, arn)) != "ACTIVE":
        assert status in ("CREATE_IN_PROGRESS", None), f"new instance reached status {status!r}"
        if time.monotonic() > deadline:
            raise AssertionError(f"new instance not ACTIVE within {cap}s, status {status!r}")
        time.sleep(2)
    return arn


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control", "resource:account-singleton:identity-center-instance")
def run(ctx) -> None:
    """AttachManagedPolicyToPermissionSet refuses a 2049-character ManagedPolicyArn with a length
    ValidationException; a 2048-character one passes validation and meets the documented refusal
    of permission sets on an account instance, which no success can replace."""
    sso = ctx.client("sso-admin")
    instance_arn = _new_instance(ctx, sso)
    instance_id = instance_arn.rsplit("/", 1)[-1]
    ps_arn = f"arn:aws:sso:::permissionSet/{instance_id}/ps-{'0' * 16}"

    at_max = _POLICY_PREFIX + "P" * (2048 - len(_POLICY_PREFIX))
    over_max = at_max + "Q"
    assert (len(at_max), len(over_max)) == (2048, 2049), (len(at_max), len(over_max))

    code, msg = _refusal(
        lambda: sso.attach_managed_policy_to_permission_set(
            InstanceArn=instance_arn, PermissionSetArn=ps_arn, ManagedPolicyArn=over_max
        )
    )
    assert code == "ValidationException", f"a 2049-character policy ARN gave {code!r}: {msg!r}"
    expected = (
        "Value of input 'managedPolicyArn' failed to satisfy constraint: "
        "Member must have length less than or equal to 2048"
    )
    assert msg == expected, f"refusal message was {msg!r}, expected {expected!r}"

    code, msg = _refusal(
        lambda: sso.attach_managed_policy_to_permission_set(
            InstanceArn=instance_arn, PermissionSetArn=ps_arn, ManagedPolicyArn=at_max
        )
    )
    assert (code, msg) == ("ValidationException", _ACCOUNT_INSTANCE), (
        f"a 2048-character policy ARN gave {code!r}: {msg!r}, expected the account-instance refusal"
    )

    status = _instance_status(sso, instance_arn)
    assert status == "ACTIVE", f"instance status after the refused writes was {status!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
