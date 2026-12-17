"""vpc-encryption-control-efs-exclusion-off-enum-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vpc-encryption-control-efs-exclusion-off-enum-rejected"
GROUP = "error-semantics"
SERVICES = ["ec2"]

_GONE = "InvalidVpcEncryptionControlId.NotFound"


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises, quoting what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _wait_seconds(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 120.0))


def _control(ec2, control_id: str) -> dict:
    found = ec2.describe_vpc_encryption_controls(VpcEncryptionControlIds=[control_id])
    controls = found["VpcEncryptionControls"]
    assert len(controls) == 1, f"describing {control_id!r} returned {len(controls)} controls"
    return controls[0]


def _poll_control(ec2, control_id: str, settled, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        current = _control(ec2, control_id)
        if settled(current):
            return current
        if time.monotonic() > deadline:
            raise AssertionError(f"control {control_id!r} did not settle in {budget_s:.0f}s: {current!r}")
        time.sleep(2)


def _delete_control(ctx, ec2, control_id: str) -> None:
    """Delete the control and wait until it reads deleted or stops resolving."""
    try:
        ec2.delete_vpc_encryption_control(VpcEncryptionControlId=control_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != _GONE:
            raise
        return
    deadline = time.monotonic() + _wait_seconds(ctx, 600.0)
    while True:
        try:
            state = _control(ec2, control_id)["State"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == _GONE:
                return
            raise
        if state == "deleted":
            return
        if state == "delete-failed" or time.monotonic() > deadline:
            raise AssertionError(f"encryption control {control_id!r} left in state {state!r}")
        time.sleep(2)


def _tags(resource_type: str, name: str) -> list[dict]:
    return [{"ResourceType": resource_type,
             "Tags": [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": CHECK}]}]


def _efs_state(control: dict):
    return control.get("ResourceExclusions", {}).get("ElasticFileSystem", {}).get("State")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ModifyVpcEncryptionControl refuses an ElasticFileSystemExclusion outside {enable, disable} with
    InvalidParameterValue and refuses 'enable' in monitor mode, while 'disable' is accepted there and
    'enable' is accepted with the switch to enforce mode.
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-behav-vec-efs-")

    vpc_id = ec2.create_vpc(CidrBlock="10.173.0.0/16", TagSpecifications=_tags("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: ec2.delete_vpc(VpcId=vpc_id))

    control_id = ec2.create_vpc_encryption_control(
        VpcId=vpc_id, TagSpecifications=_tags("vpc-encryption-control", name)
    )["VpcEncryptionControl"]["VpcEncryptionControlId"]
    ctx.on_cleanup(lambda: _delete_control(ctx, ec2, control_id))

    ready = _poll_control(ec2, control_id, lambda c: c["State"] == "available", _wait_seconds(ctx, 600.0))
    assert (ready["Mode"], _efs_state(ready)) == ("monitor", None), (
        f"a new control reports Mode {ready['Mode']!r} and EFS exclusion {_efs_state(ready)!r}"
    )

    code, message = _refusal(
        lambda: ec2.modify_vpc_encryption_control(
            VpcEncryptionControlId=control_id, ElasticFileSystemExclusion="enabled"
        )
    )
    assert (code, message) == ("InvalidParameterValue", "Exclusions must be one of: [enable, disable]"), (
        f"an off-enum ElasticFileSystemExclusion gave {code!r}: {message!r}"
    )

    code, message = _refusal(
        lambda: ec2.modify_vpc_encryption_control(
            VpcEncryptionControlId=control_id, ElasticFileSystemExclusion="enable"
        )
    )
    assert (code, message) == ("InvalidParameterValue", "Exclusions cannot be enabled in monitor mode."), (
        f"enabling the EFS exclusion in monitor mode gave {code!r}: {message!r}"
    )

    unchanged = _control(ec2, control_id)
    assert _efs_state(unchanged) is None, (
        f"the refused calls left an EFS exclusion of {_efs_state(unchanged)!r}"
    )
    assert (unchanged["State"], unchanged["Mode"]) == ("available", "monitor"), (
        f"the refused calls left State {unchanged['State']!r} and Mode {unchanged['Mode']!r}"
    )

    accepted = ec2.modify_vpc_encryption_control(
        VpcEncryptionControlId=control_id, ElasticFileSystemExclusion="disable"
    )["VpcEncryptionControl"]
    assert accepted["VpcEncryptionControlId"] == control_id, (
        f"'disable' answered for another control: {accepted.get('VpcEncryptionControlId')!r}"
    )
    applied = _poll_control(ec2, control_id, lambda c: c["State"] == "available", _wait_seconds(ctx, 600.0))
    # A monitor-mode control reports no resource exclusions, before or after 'disable'.
    assert (applied["Mode"], "ResourceExclusions" in applied) == ("monitor", False), (
        f"'disable' left Mode {applied['Mode']!r} and exclusions {applied.get('ResourceExclusions')!r}"
    )

    switched = ec2.modify_vpc_encryption_control(
        VpcEncryptionControlId=control_id, Mode="enforce", ElasticFileSystemExclusion="enable"
    )["VpcEncryptionControl"]
    assert switched["VpcEncryptionControlId"] == control_id, (
        f"the switch to enforce answered for another control: {switched.get('VpcEncryptionControlId')!r}"
    )
    enforced = _poll_control(
        ec2, control_id, lambda c: c["State"] not in ("enforce-in-progress", "monitor-in-progress"),
        _wait_seconds(ctx, 1200.0),
    )
    assert (enforced["State"], enforced["Mode"], _efs_state(enforced)) == ("available", "enforce", "enabled"), (
        f"the switch to enforce with the EFS exclusion left State {enforced['State']!r}, "
        f"Mode {enforced['Mode']!r} and EFS exclusion {_efs_state(enforced)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
