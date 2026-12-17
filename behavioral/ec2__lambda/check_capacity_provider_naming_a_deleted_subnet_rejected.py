"""capacity-provider-naming-a-deleted-subnet-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "capacity-provider-naming-a-deleted-subnet-rejected"
GROUP = "validation"
SERVICES = ["ec2", "lambda"]

_VPC_CIDR = "10.73.0.0/16"
_LIVE_CIDR = "10.73.1.0/24"
_DOOMED_CIDR = "10.73.2.0/24"
_BAD_SUBNETS_MSG = (
    "One or more subnet IDs are invalid. Check that the IDs are correct and try again."
)
_LAMBDA_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
# The EC2 permissions a capacity provider operator role carries.
_OPERATOR_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow",
         "Action": ["ec2:RunInstances", "ec2:CreateTags", "ec2:AttachNetworkInterface"],
         "Resource": ["arn:aws:ec2:*:*:instance/*", "arn:aws:ec2:*:*:network-interface/*",
                      "arn:aws:ec2:*:*:volume/*"],
         "Condition": {"StringEquals": {
             "ec2:ManagedResourceOperator": "scaler.lambda.amazonaws.com"}}},
        {"Effect": "Allow",
         "Action": ["ec2:DescribeAvailabilityZones", "ec2:DescribeCapacityReservations",
                    "ec2:DescribeInstances", "ec2:DescribeInstanceStatus",
                    "ec2:DescribeInstanceTypeOfferings", "ec2:DescribeInstanceTypes",
                    "ec2:DescribeSecurityGroups", "ec2:DescribeSubnets",
                    "ec2:DescribeVpcEncryptionControls"],
         "Resource": "*"},
        {"Effect": "Allow", "Action": ["ec2:RunInstances", "ec2:CreateNetworkInterface"],
         "Resource": ["arn:aws:ec2:*:*:subnet/*", "arn:aws:ec2:*:*:security-group/*"]},
        {"Effect": "Allow", "Action": ["ec2:RunInstances"],
         "Resource": ["arn:aws:ec2:*:*:image/*"],
         "Condition": {"StringEquals": {"ec2:Owner": "amazon"}}},
    ],
}


def _budget(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 30.0))


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _gone(fn, *not_found: str):
    """Run a delete; only the resource's own not-found codes count as already gone."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in not_found:
            raise


def _poll(read, done, timeout_s: float, what: str):
    deadline = time.monotonic() + timeout_s
    delay = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {timeout_s:.0f}s; last read {value!r}")
        time.sleep(delay)
        delay = min(delay * 2, 10.0)


def _provider_state(lam, name: str) -> str:
    """The provider's State, or ``absent`` when Lambda answers ResourceNotFoundException."""
    try:
        return lam.get_capacity_provider(CapacityProviderName=name)["CapacityProvider"]["State"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "absent"
        raise


def _delete_provider(lam, name: str) -> None:
    _gone(lambda: lam.delete_capacity_provider(CapacityProviderName=name),
          "ResourceNotFoundException")
    _poll(lambda: _provider_state(lam, name), lambda s: s == "absent", 300.0,
          f"capacity provider {name} deleted")


def _delete_role(iam, name: str) -> None:
    _gone(lambda: iam.delete_role_policy(RoleName=name, PolicyName="operator"), "NoSuchEntity")
    _gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity")


def _create_after_setup_settles(lam, kwargs: dict, timeout_s: float):
    """CreateCapacityProvider, retried only while the new role, group or subnet is not yet visible."""
    deadline = time.monotonic() + timeout_s
    for attempt in range(10):
        try:
            return lam.create_capacity_provider(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            settling = ("role" in err["Message"]
                        or err["Message"].startswith("One or more security group IDs")
                        or err["Message"] == _BAD_SUBNETS_MSG)
            if err["Code"] != "InvalidParameterValueException" or not settling:
                raise
            if attempt == 9 or time.monotonic() > deadline:
                raise
            time.sleep(min(2 ** attempt, 20))
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateCapacityProvider refuses a VpcConfig naming an EC2 subnet that was deleted and creates
    nothing; the identical request naming a live subnet of the same VPC becomes Active.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/lambda-managed-instances-capacity-providers.html
    """
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    label = ctx.unique_name("sim2real-xsvc-lmisub-")

    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert zones, "no available Availability Zone in this region"

    def ec2_tags(kind):
        return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": label}]}]

    vpc_id = ec2.create_vpc(CidrBlock=_VPC_CIDR, TagSpecifications=ec2_tags("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _gone(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    live_subnet = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock=_LIVE_CIDR, AvailabilityZone=zones[0],
        TagSpecifications=ec2_tags("subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _gone(lambda: ec2.delete_subnet(SubnetId=live_subnet),
                                 "InvalidSubnetID.NotFound"))
    doomed_subnet = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock=_DOOMED_CIDR, AvailabilityZone=zones[0],
        TagSpecifications=ec2_tags("subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _gone(lambda: ec2.delete_subnet(SubnetId=doomed_subnet),
                                 "InvalidSubnetID.NotFound"))
    sg_id = ec2.create_security_group(
        GroupName=label, Description="sim2real capacity provider", VpcId=vpc_id,
        TagSpecifications=ec2_tags("security-group"))["GroupId"]
    ctx.on_cleanup(lambda: _gone(lambda: ec2.delete_security_group(GroupId=sg_id),
                                 "InvalidGroup.NotFound"))

    role = ctx.unique_name("sim2real-xsvc-lmisub-op-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(_LAMBDA_TRUST),
                               Tags=[{"Key": "sim2real", "Value": label}])["Role"]["Arn"]
    ctx.on_cleanup(lambda: _delete_role(iam, role))
    iam.put_role_policy(RoleName=role, PolicyName="operator",
                        PolicyDocument=json.dumps(_OPERATOR_POLICY))

    def request(name, subnet):
        return {"CapacityProviderName": name,
                "VpcConfig": {"SubnetIds": [subnet], "SecurityGroupIds": [sg_id]},
                "PermissionsConfig": {"CapacityProviderOperatorRoleArn": role_arn},
                "Tags": {"sim2real": label}}

    # Positive control first: the wiring (role, group, subnet) is accepted as built.
    control = ctx.unique_name("sim2real-xsvc-lmisub-ok-")
    ctx.on_cleanup(lambda: _delete_provider(lam, control))
    _create_after_setup_settles(lam, request(control, live_subnet), _budget(ctx, 120.0))
    state = _poll(lambda: _provider_state(lam, control), lambda s: s in ("Active", "Failed"),
                  _budget(ctx, 300.0), "control provider Active")
    assert state == "Active", f"control provider settled {state!r}"

    ec2.delete_subnet(SubnetId=doomed_subnet)
    gone_code, _ = _refusal(lambda: ec2.describe_subnets(SubnetIds=[doomed_subnet]))
    assert gone_code == "InvalidSubnetID.NotFound", f"deleted subnet still reads: {gone_code!r}"

    broken = ctx.unique_name("sim2real-xsvc-lmisub-bad-")
    ctx.on_cleanup(lambda: _delete_provider(lam, broken))
    code, msg = _refusal(lambda: lam.create_capacity_provider(**request(broken, doomed_subnet)))
    assert (code, msg) == ("InvalidParameterValueException", _BAD_SUBNETS_MSG), (
        f"CreateCapacityProvider with a deleted subnet answered {code!r}: {msg!r}"
    )
    state = _provider_state(lam, broken)
    assert state == "absent", f"refused provider exists anyway in state {state!r}"
    listed = [p["CapacityProviderArn"] for page in lam.get_paginator(
        "list_capacity_providers").paginate() for p in page["CapacityProviders"]
        if p["CapacityProviderArn"].rsplit(":", 1)[-1] == broken]
    assert listed == [], f"ListCapacityProviders shows the refused provider: {listed!r}"

    # Restore: the identical request naming the live subnet is accepted.
    created = lam.create_capacity_provider(**request(broken, live_subnet))["CapacityProvider"]
    assert created["VpcConfig"]["SubnetIds"] == [live_subnet], (
        f"created provider subnets {created['VpcConfig']['SubnetIds']!r}"
    )
    state = _poll(lambda: _provider_state(lam, broken), lambda s: s in ("Active", "Failed"),
                  _budget(ctx, 300.0), "restored provider Active")
    assert state == "Active", f"restored provider settled {state!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
