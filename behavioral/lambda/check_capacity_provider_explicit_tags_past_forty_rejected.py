"""capacity-provider-explicit-tags-past-forty-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "capacity-provider-explicit-tags-past-forty-rejected"
GROUP = "tag-propagation"
SERVICES = ["lambda"]

_LIMIT = 40

# The EC2 permissions Lambda Managed Instances documents for a capacity provider operator role.
_OPERATOR_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": ["ec2:RunInstances", "ec2:CreateTags", "ec2:AttachNetworkInterface"],
            "Resource": [
                "arn:aws:ec2:*:*:instance/*",
                "arn:aws:ec2:*:*:network-interface/*",
                "arn:aws:ec2:*:*:volume/*",
            ],
            "Condition": {"StringEquals": {"ec2:ManagedResourceOperator": "scaler.lambda.amazonaws.com"}},
        },
        {
            "Effect": "Allow",
            "Action": [
                "ec2:DescribeAvailabilityZones",
                "ec2:DescribeCapacityReservations",
                "ec2:DescribeInstances",
                "ec2:DescribeInstanceStatus",
                "ec2:DescribeInstanceTypeOfferings",
                "ec2:DescribeInstanceTypes",
                "ec2:DescribeSecurityGroups",
                "ec2:DescribeSubnets",
                "ec2:DescribeVpcEncryptionControls",
            ],
            "Resource": "*",
        },
        {
            "Effect": "Allow",
            "Action": ["ec2:RunInstances", "ec2:CreateNetworkInterface"],
            "Resource": ["arn:aws:ec2:*:*:subnet/*", "arn:aws:ec2:*:*:security-group/*"],
        },
        {
            "Effect": "Allow",
            "Action": ["ec2:RunInstances"],
            "Resource": ["arn:aws:ec2:*:*:image/*"],
            "Condition": {"StringEquals": {"ec2:Owner": "amazon"}},
        },
    ],
}


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an acceptance raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call was accepted: {result!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _retry_dependency(undo, *, attempts: int = 8) -> None:
    """Run a network delete, waiting out DependencyViolation with backoff; the last one raises."""
    for attempt in range(attempts):
        try:
            undo()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code.endswith(".NotFound"):
                return
            if code != "DependencyViolation" or attempt == attempts - 1:
                raise
            time.sleep(min(2 ** attempt, 20))


def _assert_limit_refusal(code: str, message: str, call: str) -> None:
    """Assert the ExplicitTags length refusal; the echoed map between its ends is not graded."""
    tail = ("}' at 'propagateTags.explicitTags' failed to satisfy constraint: Member must have "
            f"length less than or equal to {_LIMIT}")
    assert (code == "ValidationException"
            and message.startswith("1 validation error detected: Value '{")
            and message.endswith(tail)), (
        f"{call} with {_LIMIT + 1} ExplicitTags answered {code!r}: {message!r}"
    )


def _tag_map(prefix: str, count: int) -> dict:
    return {f"{prefix}-{i:02d}": f"value-{i:02d}" for i in range(count)}


def _network(ctx) -> tuple[str, str]:
    """A VPC with one subnet and a security group of this check's own, each delete registered."""
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-cptags-net-")

    def tagged(kind: str) -> list:
        return [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": label},
                                                {"Key": "sim2real", "Value": CHECK}]}]

    vpc = ec2.create_vpc(CidrBlock="10.71.0.0/16", TagSpecifications=tagged("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _retry_dependency(lambda: ec2.delete_vpc(VpcId=vpc)))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc), (
        f"EC2 returned a vpc id of {len(vpc)} characters not shaped vpc-<hex>"
    )
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert zones, "the region reports no available availability zone"
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.71.4.0/24", AvailabilityZone=zones[0],
                               TagSpecifications=tagged("subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _retry_dependency(lambda: ec2.delete_subnet(SubnetId=subnet)))
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet), (
        f"EC2 returned a subnet id of {len(subnet)} characters not shaped subnet-<hex>"
    )
    group = ec2.create_security_group(VpcId=vpc, GroupName=label,
                                      Description="capacity provider tag propagation",
                                      TagSpecifications=tagged("security-group"))["GroupId"]
    ctx.on_cleanup(lambda: _retry_dependency(lambda: ec2.delete_security_group(GroupId=group)))
    assert re.fullmatch(r"sg-[0-9a-f]{8,17}", group), (
        f"EC2 returned a group id of {len(group)} characters not shaped sg-<hex>"
    )
    return subnet, group


def _operator_role(ctx) -> str:
    """An operator role Lambda assumes, carrying the documented EC2 permissions inline."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-cptags-op-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{re.escape(ctx.account)}:role/{re.escape(name)}",
                        arn), "CreateRole returned an ARN that is not this account's role"
    iam.put_role_policy(RoleName=name, PolicyName="operator",
                        PolicyDocument=json.dumps(_OPERATOR_POLICY))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="operator"),
                             "NoSuchEntity"))
    return arn


def _create_when_role_usable(lam, **kwargs) -> dict:
    """CreateCapacityProvider, retrying only the refusal Lambda gives while a new role or group
    is still propagating; IAM exposes no read that says when it has."""
    transient = ("operator role", "security group IDs are invalid")
    for attempt in range(10):
        try:
            return lam.create_capacity_provider(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"] != "InvalidParameterValueException"
                    or not any(t in err.get("Message", "") for t in transient) or attempt == 9):
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _settled(ctx, lam, name: str) -> dict:
    """Poll GetCapacityProvider until the provider is Active; a Failed state raises."""
    deadline = time.monotonic() + min(600.0, max(30.0, ctx.time_left() - 240.0))
    while True:
        cp = lam.get_capacity_provider(CapacityProviderName=name)["CapacityProvider"]
        assert cp["State"] != "Failed", f"capacity provider {name} reached Failed: {cp!r}"
        if cp["State"] == "Active":
            return cp
        if time.monotonic() > deadline:
            raise AssertionError(f"capacity provider {name} still {cp['State']!r} at the deadline")
        time.sleep(2)


def _delete_provider(lam, name: str) -> None:
    """Delete the provider and wait until it reads as not found, so the role outlives it."""
    try:
        lam.delete_capacity_provider(CapacityProviderName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 600.0
    while True:
        try:
            lam.get_capacity_provider(CapacityProviderName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"capacity provider {name} still present 600s after its delete")
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A capacity provider takes at most 40 ExplicitTags: 41 is refused on create, leaving no
    provider, and on update, leaving the stored 40 in place, while 40 is accepted both ways.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/lambda-managed-instances-tag-propagation.html
    """
    lam = ctx.client("lambda")
    subnet, group = _network(ctx)
    role_arn = _operator_role(ctx)
    common = {
        "VpcConfig": {"SubnetIds": [subnet], "SecurityGroupIds": [group]},
        "PermissionsConfig": {"CapacityProviderOperatorRoleArn": role_arn},
        "InstanceRequirements": {"Architectures": ["x86_64"]},
        "CapacityProviderScalingConfig": {"MaxVCpuCount": 12},
        "Tags": {"sim2real": CHECK},
    }

    at_limit = _tag_map("cost", _LIMIT)
    kept = ctx.unique_name("sim2real-cptags-a-")
    _create_when_role_usable(lam, CapacityProviderName=kept,
                             PropagateTags={"Mode": "Explicit", "ExplicitTags": at_limit}, **common)
    ctx.on_cleanup(lambda: _delete_provider(lam, kept))
    stored = _settled(ctx, lam, kept)["PropagateTags"]
    assert stored == {"Mode": "Explicit", "ExplicitTags": at_limit}, (
        f"a provider created with exactly {_LIMIT} ExplicitTags reports {stored!r}"
    )

    refused = ctx.unique_name("sim2real-cptags-b-")
    past_limit = _tag_map("cost", _LIMIT + 1)

    def create_past_limit():
        made = lam.create_capacity_provider(
            CapacityProviderName=refused,
            PropagateTags={"Mode": "Explicit", "ExplicitTags": past_limit}, **common)
        ctx.on_cleanup(lambda: _delete_provider(lam, refused))
        return made

    code, message = _refusal(create_past_limit)
    _assert_limit_refusal(code, message, "CreateCapacityProvider")
    code, message = _refusal(lambda: lam.get_capacity_provider(CapacityProviderName=refused))
    assert (code == "ResourceNotFoundException"
            and message.startswith("Capacity provider not found: arn:")
            and message.endswith(f":capacity-provider:{refused}. Check that the ARN is correct and "
                                 "the capacity provider exists in this Region.")), (
        f"the refused create left a readable provider: GetCapacityProvider answered {code!r}: "
        f"{message!r}"
    )

    grown = dict(at_limit, **{"extra": "one-too-many"})
    code, message = _refusal(lambda: lam.update_capacity_provider(
        CapacityProviderName=kept, PropagateTags={"Mode": "Explicit", "ExplicitTags": grown}))
    _assert_limit_refusal(code, message, "UpdateCapacityProvider")
    after_refusal = _settled(ctx, lam, kept)["PropagateTags"]
    assert after_refusal == {"Mode": "Explicit", "ExplicitTags": at_limit}, (
        f"the refused update changed the stored propagation to {after_refusal!r}"
    )

    swapped = _tag_map("team", _LIMIT)
    lam.update_capacity_provider(CapacityProviderName=kept,
                                 PropagateTags={"Mode": "Explicit", "ExplicitTags": swapped})
    deadline = time.monotonic() + 300.0
    while True:
        now = _settled(ctx, lam, kept)["PropagateTags"]
        if now == {"Mode": "Explicit", "ExplicitTags": swapped}:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"an update to {_LIMIT} new ExplicitTags still reads {now!r}")
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
