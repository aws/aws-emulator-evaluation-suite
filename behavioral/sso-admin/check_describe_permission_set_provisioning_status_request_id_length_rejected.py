"""describe-permission-set-provisioning-status-request-id-length-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-permission-set-provisioning-status-request-id-length-rejected"
GROUP = "validation"
SERVICES = ["sso-admin"]

_TOO_SHORT = (
    "Value of input 'provisionPermissionSetRequestId' failed to satisfy constraint: "
    "Member must satisfy regular expression pattern: "
    "\\b[0-9a-f]{8}\\b-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-\\b[0-9a-f]{12}\\b; "
    "Value of input 'provisionPermissionSetRequestId' failed to satisfy constraint: "
    "Member must have length greater than or equal to 36"
)
_TOO_LONG = (
    "Value of input 'provisionPermissionSetRequestId' failed to satisfy constraint: "
    "Member must have length less than or equal to 36"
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


def _refused(fn):
    """``(code, message)`` of the refusal; an unexpected answer raises, quoting it."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {out!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control", "resource:account-singleton:identity-center-instance")
def run(ctx) -> None:
    """DescribePermissionSetProvisioningStatus refuses a request id of 35 or 37 characters on its
    fixed 36-character length, while a 36-character id passes validation to the instance's refusal.
    The check creates and owns its account instance, which supports no permission sets.
    """
    sso = ctx.client("sso-admin")
    instance_arn = _own_account_instance(ctx, sso)
    # The SDK refuses a too-short id before sending it; this client sends it as written.
    raw = ctx.client("sso-admin", config=Config(parameter_validation=False))
    exact = "6f1c2a9e-4b3d-4e8f-9a7b-0c5d1e2f3a4b"
    assert len(exact) == 36, f"the at-limit id is {len(exact)} characters"

    def describe(request_id):
        return lambda: raw.describe_permission_set_provisioning_status(
            InstanceArn=instance_arn, ProvisionPermissionSetRequestId=request_id
        )

    short = _refused(describe(exact[:-1]))
    assert short == ("ValidationException", _TOO_SHORT), f"a 35-character request id drew {short!r}"

    long_ = _refused(describe(exact + "0"))
    assert long_ == ("ValidationException", _TOO_LONG), f"a 37-character request id drew {long_!r}"

    at_limit = _refused(describe(exact))
    assert at_limit == ("ValidationException", _ACCOUNT_INSTANCE_REFUSAL), (
        f"a 36-character request id drew {at_limit!r}, not the account-instance refusal"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
