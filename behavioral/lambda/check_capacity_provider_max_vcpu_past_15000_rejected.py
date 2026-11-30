"""capacity-provider-max-vcpu-past-15000-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "capacity-provider-max-vcpu-past-15000-rejected"
GROUP = "capacity-provider-limits"
SERVICES = ["lambda"]


def _operator_grants(partition: str) -> str:
    """Inline grants the capacity provider's operator role needs to launch and observe instances."""
    ec2 = f"arn:{partition}:ec2:*:*"
    return json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["ec2:RunInstances", "ec2:CreateTags", "ec2:AttachNetworkInterface"],
         "Resource": [f"{ec2}:instance/*", f"{ec2}:network-interface/*", f"{ec2}:volume/*"],
         "Condition": {"StringEquals": {"ec2:ManagedResourceOperator": "scaler.lambda.amazonaws.com"}}},
        {"Effect": "Allow", "Action": ["ec2:RunInstances", "ec2:CreateNetworkInterface"],
         "Resource": [f"{ec2}:subnet/*", f"{ec2}:security-group/*"]},
        {"Effect": "Allow", "Action": "ec2:RunInstances", "Resource": f"{ec2}:image/*",
         "Condition": {"StringEquals": {"ec2:Owner": "amazon"}}},
        {"Effect": "Allow", "Resource": "*", "Action": [
            "ec2:DescribeAvailabilityZones", "ec2:DescribeCapacityReservations", "ec2:DescribeInstances",
            "ec2:DescribeInstanceStatus", "ec2:DescribeInstanceTypeOfferings", "ec2:DescribeInstanceTypes",
            "ec2:DescribeSecurityGroups", "ec2:DescribeSubnets", "ec2:DescribeVpcEncryptionControls"]},
        {"Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
         "Resource": f"arn:{partition}:logs:*:*:log-group:*"},
    ]})


def _remaining(ctx, cap: float) -> float:
    """A wait's length: what the check has left minus a teardown reserve, with a 15 s floor."""
    left = ctx.time_left()
    return cap if left is None else max(15.0, min(cap, left - 120.0))


def _teardown(undo, *not_found: str):
    """Wrap ``undo()`` so that only the resource's own not-found codes are swallowed."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _rejection(call) -> tuple[str, str]:
    """``(code, message)`` of the refused call; an accepted one raises with its answer."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call should have been refused, it returned {answer!r}")


def _settle(ctx, read, done, label: str):
    """Poll ``read()`` until ``done(value)``; raise with the last value when the wait runs out."""
    deadline = time.monotonic() + _remaining(ctx, 300.0)
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{label} never settled; last read {value!r}")
        time.sleep(2)


def _drop_provider(lam, name: str) -> None:
    """Delete the provider and wait until it no longer reads, so its network outlives it."""
    lam.delete_capacity_provider(CapacityProviderName=name)
    for _ in range(90):
        try:
            lam.get_capacity_provider(CapacityProviderName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"capacity provider {name} still readable after its delete")


def _create_once_role_works(ctx, lam, **request):
    """CreateCapacityProvider, repeated while the new operator role's grants still propagate."""
    deadline = time.monotonic() + _remaining(ctx, 150.0)
    for attempt in range(10):
        try:
            return lam.create_capacity_provider(**request)
        except ClientError as exc:
            err = exc.response["Error"]
            # Until the role's grants propagate, Lambda cannot read the role, subnet or group.
            message = err.get("Message", "")
            if err["Code"] != "InvalidParameterValueException" or not any(
                    hint in message for hint in ("operator role", "security group IDs", "subnet IDs")):
                raise
            if attempt == 9 or time.monotonic() > deadline:
                raise
            time.sleep(min(2 ** attempt, 20))
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateCapacityProvider accepts a MaxVCpuCount of 15000 and stores it, and refuses 15001
    without creating the provider.

    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_CapacityProviderScalingConfig.html
    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_CreateCapacityProvider.html
    """
    lam = ctx.client("lambda")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    label = [{"Key": "sim2real", "Value": CHECK}]

    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert zones, "the region lists no available Availability Zone"

    vpc_id = ec2.create_vpc(CidrBlock="10.41.0.0/16", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": label}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.41.1.0/24", AvailabilityZone=zones[0],
                                  TagSpecifications=[{"ResourceType": "subnet", "Tags": label}])["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda s=subnet_id: ec2.delete_subnet(SubnetId=s), "InvalidSubnetID.NotFound"))
    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-behav-cpv-sg-"), Description="sim2real capacity provider",
        VpcId=vpc_id, TagSpecifications=[{"ResourceType": "security-group", "Tags": label}])["GroupId"]
    ctx.on_cleanup(_teardown(lambda g=sg_id: ec2.delete_security_group(GroupId=g), "InvalidGroup.NotFound"))

    role = ctx.unique_name("sim2real-behav-cpv-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust), Tags=label)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    partition = role_arn.split(":")[1]
    iam.put_role_policy(RoleName=role, PolicyName="operator", PolicyDocument=_operator_grants(partition))
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role_policy(RoleName=r, PolicyName="operator"),
                             "NoSuchEntity"))

    network = {"SubnetIds": [subnet_id], "SecurityGroupIds": [sg_id]}
    perms = {"CapacityProviderOperatorRoleArn": role_arn}

    at_limit = ctx.unique_name("sim2real-behav-cpv-")
    _create_once_role_works(
        ctx, lam, CapacityProviderName=at_limit, VpcConfig=network, PermissionsConfig=perms,
        CapacityProviderScalingConfig={"MaxVCpuCount": 15000}, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda n=at_limit: _drop_provider(lam, n), "ResourceNotFoundException"))
    stored = _settle(ctx, lambda: lam.get_capacity_provider(CapacityProviderName=at_limit)["CapacityProvider"],
                     lambda cp: cp["State"] in ("Active", "Failed"), f"capacity provider {at_limit}")
    assert stored["State"] == "Active", f"the provider at the limit ended {stored['State']!r}, expected 'Active'"
    assert stored["CapacityProviderScalingConfig"]["MaxVCpuCount"] == 15000, (
        f"the provider reads MaxVCpuCount "
        f"{stored['CapacityProviderScalingConfig'].get('MaxVCpuCount')!r}, expected 15000")

    over = ctx.unique_name("sim2real-behav-cpv-")
    # Registered first: a target that wrongly accepts the request still has its provider removed.
    ctx.on_cleanup(_teardown(lambda n=over: _drop_provider(lam, n), "ResourceNotFoundException"))
    got = _rejection(lambda: lam.create_capacity_provider(
        CapacityProviderName=over, VpcConfig=network, PermissionsConfig=perms,
        CapacityProviderScalingConfig={"MaxVCpuCount": 15001}, Tags={"sim2real": CHECK}))
    want = ("ValidationException",
            "1 validation error detected: Value '15001' at 'capacityProviderScalingConfig.maxVCpuCount' "
            "failed to satisfy constraint: Member must have value less than or equal to 15000")
    assert got == want, f"MaxVCpuCount 15001 was answered {got!r}, expected {want!r}"

    names = {cp["CapacityProviderArn"].rsplit(":", 1)[-1]
             for page in lam.get_paginator("list_capacity_providers").paginate()
             for cp in page["CapacityProviders"]}
    assert at_limit in names, f"the accepted provider is missing from ListCapacityProviders ({len(names)} listed)"
    assert over not in names, "ListCapacityProviders lists the provider whose create was refused"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
