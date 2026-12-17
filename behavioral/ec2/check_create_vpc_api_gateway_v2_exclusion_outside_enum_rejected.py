"""create-vpc-api-gateway-v2-exclusion-outside-enum-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-vpc-api-gateway-v2-exclusion-outside-enum-rejected"
GROUP = "validation"
SERVICES = ["ec2"]

_CIDR = "10.42.0.0/16"
_BAD = "on"


def _tagged(name: str) -> list:
    return [{
        "ResourceType": "vpc",
        "Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}],
    }]


def _delete_vpc(ec2, vpc_id: str) -> None:
    """Delete a VPC, removing any encryption control on it first and waiting for that to go."""
    try:
        controls = ec2.describe_vpc_encryption_controls(VpcIds=[vpc_id])["VpcEncryptionControls"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidVpcID.NotFound":
            return
        raise
    for control in controls:
        if control.get("State") not in ("deleting", "deleted"):
            ec2.delete_vpc_encryption_control(VpcEncryptionControlId=control["VpcEncryptionControlId"])
    deadline = time.monotonic() + 120
    while controls:
        live = ec2.describe_vpc_encryption_controls(VpcIds=[vpc_id])["VpcEncryptionControls"]
        if all(c.get("State") == "deleted" for c in live):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"encryption control on the VPC never reached deleted: {live!r}")
        time.sleep(2)
    try:
        ec2.delete_vpc(VpcId=vpc_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidVpcID.NotFound":
            raise


def _named_vpcs(ec2, name: str) -> list:
    pages = ec2.get_paginator("describe_vpcs").paginate(
        Filters=[{"Name": "tag:Name", "Values": [name]}]
    )
    return [v["VpcId"] for page in pages for v in page["Vpcs"]]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateVpc refuses an encryption control whose ApiGatewayV2Exclusion is not enable or disable,
    and creates no VPC; the same request with the exclusion set to disable creates the VPC and a
    monitor-mode encryption control that reports no resource exclusions.
    """
    ec2 = ctx.client("ec2")
    refused_name = ctx.unique_name("sim2real-behav-vec-bad-")
    control_name = ctx.unique_name("sim2real-behav-vec-ok-")

    try:
        made = ec2.create_vpc(
            CidrBlock=_CIDR,
            VpcEncryptionControl={"Mode": "monitor", "ApiGatewayV2Exclusion": _BAD},
            TagSpecifications=_tagged(refused_name),
        )
    except ClientError as exc:
        code, message = exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    else:
        wrong_id = made["Vpc"]["VpcId"]
        ctx.on_cleanup(lambda vid=wrong_id: _delete_vpc(ec2, vid))
        raise AssertionError(f"a VPC was created with ApiGatewayV2Exclusion={_BAD!r}")
    assert code == "InvalidParameterValue", f"refusal code was {code!r}, message {message!r}"
    expected = "Exclusions must be one of: [enable, disable]"
    assert message == expected, f"refusal message was {message!r}, expected {expected!r}"

    leaked = _named_vpcs(ec2, refused_name)
    assert leaked == [], f"the refused request left {len(leaked)} VPC(s) tagged with its name"

    vpc = ec2.create_vpc(
        CidrBlock=_CIDR,
        VpcEncryptionControl={"Mode": "monitor", "ApiGatewayV2Exclusion": "disable"},
        TagSpecifications=_tagged(control_name),
    )["Vpc"]
    vpc_id = vpc["VpcId"]
    ctx.on_cleanup(lambda vid=vpc_id: _delete_vpc(ec2, vid))
    assert vpc_id.startswith("vpc-"), f"control VPC id has an unexpected form: {vpc_id!r}"

    controls = ec2.describe_vpc_encryption_controls(VpcIds=[vpc_id])["VpcEncryptionControls"]
    assert len(controls) == 1, f"the control VPC has {len(controls)} encryption controls, not 1"
    control = controls[0]
    assert control.get("Mode") == "monitor", f"encryption control mode: {control.get('Mode')!r}"
    assert control.get("State") in ("creating", "available"), f"encryption control state: {control.get('State')!r}"
    assert "ResourceExclusions" not in control, (
        f"a monitor-mode control reported exclusions: {control['ResourceExclusions']!r}"
    )

    deadline = time.monotonic() + 60
    while True:
        found = _named_vpcs(ec2, control_name)
        if found:
            break
        if time.monotonic() > deadline:
            raise AssertionError("the control VPC never listed under its Name tag")
        time.sleep(2)
    assert found == [vpc_id], f"Name-tag lookup returned {len(found)} VPC(s), not the control VPC"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
