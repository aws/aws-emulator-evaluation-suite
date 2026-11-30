"""asgeni-get-unknown-instance-profile-rejected."""

from __future__ import annotations

import json
import sys
import time

from behavioral_harness import tags

CHECK = "asgeni-get-unknown-instance-profile-rejected"
GROUP = "validation"
SERVICES = ["iam"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetInstanceProfile on a name that is a ROLE but not a profile is refused NoSuchEntity.

    A stack names its role and profile differently; the role answers GetRole, and neither its name
    nor an unminted name answers GetInstanceProfile.
    """
    iam = ctx.client("iam")
    role = _role(ctx, inline=False)
    prof = _profile(ctx, role)
    assert iam.get_role(RoleName=role)["Role"]["RoleName"] == role, "control GetRole failed"
    assert iam.get_instance_profile(InstanceProfileName=prof["name"])["InstanceProfile"][
        "InstanceProfileName"] == prof["name"], "control GetInstanceProfile failed"

    code, message = _error(lambda: iam.get_instance_profile(InstanceProfileName=role))
    assert code == "NoSuchEntity", (
        f"GetInstanceProfile on the ROLE name {role!r} answered {code!r}, expected NoSuchEntity"
    )
    expected = f"Instance Profile {role} cannot be found."
    assert message == expected, f"expected message {expected!r}, got {message!r}"
    absent = ctx.unique_name("sim2real-asgeni-none-")
    code, message = _error(lambda: iam.get_instance_profile(InstanceProfileName=absent))
    assert code == "NoSuchEntity", f"GetInstanceProfile({absent!r}) answered {code!r}"
    expected = f"Instance Profile {absent} cannot be found."
    assert message == expected, f"expected message {expected!r}, got {message!r}"


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=2.0, description="condition"):
    """Poll probe() until predicate(result) is truthy; return the final result (raises on timeout)."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _error_code(fn) -> str:
    """The AWS error code fn() raises. Raises when the call SUCCEEDS: real AWS rejects it."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _error(fn) -> tuple[str, str]:
    """The AWS (code, message) fn() raises. Raises when the call SUCCEEDS: real AWS rejects it."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _code_or_ok(fn) -> str:
    """The AWS error code fn() raises, or "OK" when it succeeds -- for polling to a refusal."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "OK"


def _tags(ctx, extra=None) -> list[dict]:
    """The tags every EC2 resource here carries at create time."""
    return [{"Key": "sim2real", "Value": CHECK},
            {"Key": "Name", "Value": ctx.unique_name("sim2real-asgeni-")}] + list(extra or [])


def _spec(ctx, rtype: str, extra=None) -> list[dict]:
    return [{"ResourceType": rtype, "Tags": _tags(ctx, extra)}]


_ALREADY_GONE = {"NoSuchEntity", "InvalidGroup.NotFound", "InvalidSubnetID.NotFound",
                 "InvalidVpcID.NotFound", "InvalidNetworkInterfaceID.NotFound",
                 "InvalidLaunchTemplateName.NotFoundException", "InvalidLaunchTemplateId.NotFound"}


def _quiet(fn) -> None:
    """Run one teardown step, treating not-found as already deleted and raising otherwise."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in _ALREADY_GONE:
            raise RuntimeError(f"teardown step failed: {exc}") from exc
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        raise RuntimeError(f"teardown step failed: {type(exc).__name__}: {exc}") from exc


def _vpc(ctx, cidr: str = "10.77.0.0/16") -> dict:
    """A tagged VPC whose delete is registered before anything placed in it."""
    ec2 = ctx.client("ec2")
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=_spec(ctx, "vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _quiet(lambda: ec2.delete_vpc(VpcId=vpc)))
    az = ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}],
    )["AvailabilityZones"][0]["ZoneName"]
    return {"vpc": vpc, "az": az, "cidr": cidr}


def _subnet(ctx, net: dict, index: int, extra_tags=None) -> str:
    ec2 = ctx.client("ec2")
    base = net["cidr"].split(".")
    cidr = f"{base[0]}.{base[1]}.{index}.0/24"
    sub = ec2.create_subnet(VpcId=net["vpc"], CidrBlock=cidr, AvailabilityZone=net["az"],
                            TagSpecifications=_spec(ctx, "subnet", extra_tags))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _quiet(lambda: ec2.delete_subnet(SubnetId=sub)))
    return sub


def _sg(ctx, net: dict, extra_tags=None) -> str:
    ec2 = ctx.client("ec2")
    sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-asgeni-"), Description="sim2real asgeni probe",
        VpcId=net["vpc"], TagSpecifications=_spec(ctx, "security-group", extra_tags))["GroupId"]
    ctx.on_cleanup(lambda: _quiet(lambda: ec2.delete_security_group(GroupId=sg)))
    return sg


def _deleted_sg(ctx, net: dict) -> str:
    """A well-formed security-group id that EXISTED in this region and no longer does.

    Minted rather than typed: EC2 ids carry internal structure, so a hand-typed hex string can be
    refused as Malformed instead of NotFound -- a different claim.
    """
    ec2 = ctx.client("ec2")
    sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-asgeni-gone-"), Description="sim2real asgeni gone",
        VpcId=net["vpc"], TagSpecifications=_spec(ctx, "security-group"))["GroupId"]
    ec2.delete_security_group(GroupId=sg)
    _poll(lambda: _code_or_ok(lambda: ec2.describe_security_groups(GroupIds=[sg])),
          lambda c: c != "OK", timeout_s=60.0, description=f"deleted group {sg} stops describing")
    return sg


def _deleted_subnet(ctx, net: dict, index: int) -> str:
    """A well-formed subnet id that EXISTED in this VPC and no longer does."""
    ec2 = ctx.client("ec2")
    base = net["cidr"].split(".")
    sub = ec2.create_subnet(VpcId=net["vpc"], CidrBlock=f"{base[0]}.{base[1]}.{index}.0/24",
                            TagSpecifications=_spec(ctx, "subnet"))["Subnet"]["SubnetId"]
    ec2.delete_subnet(SubnetId=sub)
    _poll(lambda: _code_or_ok(lambda: ec2.describe_subnets(SubnetIds=[sub])),
          lambda c: c != "OK", timeout_s=60.0, description=f"deleted subnet {sub} stops describing")
    return sub


def _vpc_enis(ctx, vpc: str) -> list[str]:
    resp = ctx.client("ec2").describe_network_interfaces(
        Filters=[{"Name": "vpc-id", "Values": [vpc]}])
    return sorted(e["NetworkInterfaceId"] for e in resp["NetworkInterfaces"])


_SECRETS_ONLY = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow",
                   "Action": ["secretsmanager:DescribeSecret", "secretsmanager:GetSecretValue"],
                   "Resource": "*"}],
}


def _trust(principal: dict) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"}]})


def _role(ctx, *, principal=None, inline=None, policy_name="secrets-read") -> str:
    """A role (EC2 trust by default) with one inline policy; teardown registered in order."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-asgeni-role-")
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=_trust(
        principal or {"Service": "ec2.amazonaws.com"}),
        Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: _quiet(lambda: iam.delete_role(RoleName=name)))
    if inline is not False:
        iam.put_role_policy(RoleName=name, PolicyName=policy_name,
                            PolicyDocument=json.dumps(inline or _SECRETS_ONLY))
        ctx.on_cleanup(lambda: _quiet(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName=policy_name)))
    return name


def _profile(ctx, role: str | None) -> dict:
    """An instance profile holding `role` (or none); teardown registered in order."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-asgeni-prof-")
    prof = iam.create_instance_profile(InstanceProfileName=name)["InstanceProfile"]
    ctx.on_cleanup(lambda: _quiet(lambda: iam.delete_instance_profile(InstanceProfileName=name)))
    if role:
        iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=role)
        ctx.on_cleanup(lambda: _quiet(lambda: iam.remove_role_from_instance_profile(
            InstanceProfileName=name, RoleName=role)))
    return {"name": name, "arn": prof["Arn"]}


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
