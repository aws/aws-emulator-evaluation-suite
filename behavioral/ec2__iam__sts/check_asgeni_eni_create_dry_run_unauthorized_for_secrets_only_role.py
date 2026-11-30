"""asgeni-eni-create-dry-run-unauthorized-for-secrets-only-role."""

from __future__ import annotations

import json
import sys
import time

from behavioral_harness import tags

CHECK = "asgeni-eni-create-dry-run-unauthorized-for-secrets-only-role"
GROUP = "authorization"
SERVICES = ["ec2", "iam", "sts"]

#: How long a fresh role may take to become assumable and to have its policy enforced, in seconds.
_IAM_DEADLINE_S = 180
_ENCODED_MARKER = " Encoded authorization failure message: "

_ENI_GRANT = {"Version": "2012-10-17", "Statement": [
    {"Effect": "Allow",
     "Action": ["secretsmanager:DescribeSecret", "secretsmanager:GetSecretValue",
                "ec2:CreateNetworkInterface"],
     "Resource": "*"}]}


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """As a secrets-only role, CreateNetworkInterface is UnauthorizedOperation with and without
    DryRun and creates nothing; a role also holding ec2:CreateNetworkInterface gets DryRunOperation.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/CommonErrors.html
    """
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    net = _vpc(ctx, "10.95.0.0/16")
    sub = _subnet(ctx, net, 1)
    sg = _sg(ctx, net)
    me = {"AWS": f"arn:aws:iam::{ctx.account}:root"}
    weak = _role(ctx, principal=me)
    strong = _role(ctx, principal=me, inline=_ENI_GRANT, policy_name="secrets-and-eni")

    def session(role):
        arn = iam.get_role(RoleName=role)["Role"]["Arn"]
        _poll(lambda: _code_or_ok(lambda: ctx.client("sts").assume_role(
            RoleArn=arn, RoleSessionName="sim2real-asgeni")), lambda c: c == "OK",
            timeout_s=float(_IAM_DEADLINE_S), interval_s=3.0, description=f"{role} assumable")
        cr = ctx.client("sts").assume_role(RoleArn=arn, RoleSessionName="sim2real-asgeni")["Credentials"]
        return ctx.client("ec2", creds={"aws_access_key_id": cr["AccessKeyId"],
                                        "aws_secret_access_key": cr["SecretAccessKey"],
                                        "aws_session_token": cr["SessionToken"]})

    def dry(client):
        return _code_or_ok(lambda: client.create_network_interface(
            SubnetId=sub, Groups=[sg], DryRun=True))

    as_strong = session(strong)
    # The granted role's DryRunOperation is the barrier that IAM enforcement has converged.
    ctl = _poll(lambda: dry(as_strong), lambda c: c == "DryRunOperation",
                timeout_s=float(_IAM_DEADLINE_S), interval_s=3.0,
                description="the granted role's DryRun reports DryRunOperation")
    assert ctl == "DryRunOperation", f"control DryRun answered {ctl!r}"

    as_weak = session(weak)
    expected = (
        "UnauthorizedOperation",
        f"You are not authorized to perform this operation. User: "
        f"arn:aws:sts::{ctx.account}:assumed-role/{weak}/sim2real-asgeni is not authorized to "
        f"perform: ec2:CreateNetworkInterface on resource: "
        f"arn:aws:ec2:{ctx.region}:{ctx.account}:subnet/{sub} because no identity-based policy "
        f"allows the ec2:CreateNetworkInterface action.",
    )
    err = _refusal(lambda: as_weak.create_network_interface(SubnetId=sub, Groups=[sg], DryRun=True))
    assert err == expected, (
        f"DryRun CreateNetworkInterface as the secrets-only role: expected {expected!r}, got {err!r}"
    )
    err = _refusal(lambda: as_weak.create_network_interface(SubnetId=sub, Groups=[sg]))
    assert err == expected, (
        f"a real CreateNetworkInterface as the secrets-only role: expected {expected!r}, got {err!r}"
    )
    assert _vpc_enis(ctx, net["vpc"]) == [], "the refused create left an interface in the VPC"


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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) fn() raises. Raises when the call SUCCEEDS: real AWS refuses it."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        msg = exc.response["Error"].get("Message", "")
        # The decodable blob after this marker is minted per request; everything before it is not.
        return exc.response["Error"]["Code"], msg.split(_ENCODED_MARKER)[0]
    raise AssertionError("the call succeeded; real AWS refuses it, so there is no error")


def _code_or_ok(fn) -> str:
    """The AWS error code fn() raises, or "OK" when it succeeds -- for polling to a refusal."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "OK"


def _tags(ctx, extra=None) -> list[dict]:
    """The tags every EC2 resource here carries at create time, so a leftover can be found by tag."""
    return [{"Key": "sim2real", "Value": CHECK},
            {"Key": "Name", "Value": ctx.unique_name("sim2real-asgeni-")}] + list(extra or [])


def _spec(ctx, rtype: str, extra=None) -> list[dict]:
    return [{"ResourceType": rtype, "Tags": _tags(ctx, extra)}]


_ALREADY_GONE = {"NoSuchEntity", "InvalidGroup.NotFound", "InvalidSubnetID.NotFound",
                 "InvalidVpcID.NotFound", "InvalidNetworkInterfaceID.NotFound",
                 "InvalidLaunchTemplateName.NotFoundException", "InvalidLaunchTemplateId.NotFound"}


def _quiet(fn) -> None:
    """Run one teardown step; report, never raise, so the next step still runs.

    A resource the check already deleted on its happy path answers not-found here; that is not a
    leak and is not reported as one.
    """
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
