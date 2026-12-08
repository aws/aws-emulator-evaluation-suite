"""capacity-provider-explicit-tags-over-forty-rejected."""
from __future__ import annotations

import json
import string
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "capacity-provider-explicit-tags-over-forty-rejected"
GROUP = "capacity-provider"
SERVICES = ["lambda"]

_NOT_FOUND = "ResourceNotFoundException"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` of a refused call; a success raises naming what came back."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _delete_net(ec2, op: str, budget_s: float = 40.0, **kwargs) -> None:
    """Delete one network resource, waiting out a dependency that is still detaching."""
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        try:
            getattr(ec2, op)(**kwargs)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code.endswith(".NotFound"):
                return
            if code != "DependencyViolation" or time.monotonic() > deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 10.0)


def _network(ctx, ec2) -> tuple[str, str]:
    """A VPC of the check's own with one subnet and one security group."""
    name = ctx.unique_name("sim2real-cptag-net-")

    def spec(kind: str) -> list:
        return [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": name},
                                                {"Key": "sim2real", "Value": CHECK}]}]

    vpc = ec2.create_vpc(CidrBlock="10.214.0.0/24", TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _delete_net(ec2, "delete_vpc", VpcId=vpc))
    zone = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])[0]
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.214.0.0/26", AvailabilityZone=zone,
                               TagSpecifications=spec("subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _delete_net(ec2, "delete_subnet", SubnetId=subnet))
    group = ec2.create_security_group(GroupName=name, Description="capacity provider tag limit",
                                      VpcId=vpc, TagSpecifications=spec("security-group"))["GroupId"]
    ctx.on_cleanup(lambda: _delete_net(ec2, "delete_security_group", GroupId=group))
    return subnet, group


def _operator_role(ctx, iam) -> str:
    """A role Lambda assumes to run and describe managed instances in this account and Region."""
    name = ctx.unique_name("sim2real-cptag-op-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    part = role_arn.split(":")[1]
    scope = f"arn:{part}:ec2:{ctx.region}:{ctx.account}"
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "ReadPlacement", "Effect": "Allow", "Resource": "*", "Action": [
                "ec2:DescribeAvailabilityZones", "ec2:DescribeCapacityReservations",
                "ec2:DescribeInstances", "ec2:DescribeInstanceStatus",
                "ec2:DescribeInstanceTypeOfferings", "ec2:DescribeInstanceTypes",
                "ec2:DescribeSecurityGroups", "ec2:DescribeSubnets",
                "ec2:DescribeVpcEncryptionControls"]},
            {"Sid": "LaunchManaged", "Effect": "Allow",
             "Action": ["ec2:RunInstances", "ec2:CreateTags", "ec2:AttachNetworkInterface"],
             "Resource": [f"{scope}:instance/*", f"{scope}:network-interface/*",
                          f"{scope}:volume/*"],
             "Condition": {"StringEquals": {"ec2:ManagedResourceOperator":
                                            "scaler.lambda.amazonaws.com"}}},
            {"Sid": "UseNetwork", "Effect": "Allow",
             "Action": ["ec2:RunInstances", "ec2:CreateNetworkInterface"],
             "Resource": [f"{scope}:subnet/*", f"{scope}:security-group/*"]},
            {"Sid": "AmazonImages", "Effect": "Allow", "Action": "ec2:RunInstances",
             "Resource": f"arn:{part}:ec2:{ctx.region}::image/*",
             "Condition": {"StringEquals": {"ec2:Owner": "amazon"}}},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="managed-instances-operator",
                        PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="managed-instances-operator"),
        "NoSuchEntity"))
    return role_arn


def _delete_provider(lam, name: str, budget_s: float) -> None:
    """Delete the provider and wait until a read no longer finds it."""
    try:
        lam.delete_capacity_provider(CapacityProviderName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != _NOT_FOUND:
            raise
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        try:
            lam.get_capacity_provider(CapacityProviderName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == _NOT_FOUND:
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"capacity provider still present {budget_s:.0f}s after delete")
        time.sleep(delay)
        delay = min(delay * 1.5, 15.0)


def _wait_active(lam, name: str, budget_s: float = 300.0) -> dict:
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        cp = lam.get_capacity_provider(CapacityProviderName=name)["CapacityProvider"]
        if cp["State"] in ("Active", "Failed"):
            return cp
        if time.monotonic() > deadline:
            raise AssertionError(f"capacity provider stayed {cp['State']!r} for {budget_s:.0f}s")
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PropagateTags.ExplicitTags takes at most 40 tags: 40 are stored, while 41 are refused by
    CreateCapacityProvider (nothing created) and UpdateCapacityProvider (the 40 kept).

    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_PropagateTags.html
    """
    lam = ctx.client("lambda")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")

    subnet, group = _network(ctx, ec2)
    role_arn = _operator_role(ctx, iam)
    # Single-letter keys: the refusal renders the map, and these render in plain key order.
    letters = string.ascii_uppercase + string.ascii_lowercase
    forty_one = {key: f"value-{key}" for key in letters[:41]}
    forty = {key: forty_one[key] for key in letters[:40]}
    rendered = ", ".join(f"{key}={forty_one[key]}" for key in sorted(forty_one))
    common = {
        "VpcConfig": {"SubnetIds": [subnet], "SecurityGroupIds": [group]},
        "PermissionsConfig": {"CapacityProviderOperatorRoleArn": role_arn},
        "Tags": {"sim2real": CHECK},
    }

    name = ctx.unique_name("sim2real-cptag-")
    ctx.on_cleanup(lambda: _delete_provider(lam, name, max(10.0, (ctx.time_left() or 60) - 5)))
    for attempt in range(10):
        try:
            lam.create_capacity_provider(
                CapacityProviderName=name,
                PropagateTags={"Mode": "Explicit", "ExplicitTags": forty}, **common)
            break
        except ClientError as exc:
            # The operator role's trust and policy reach Lambda's checks a little after IAM stores them.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    active = _wait_active(lam, name)
    assert active["State"] == "Active", f"the 40-tag provider ended {active['State']!r}"
    stored = active.get("PropagateTags", {})
    assert stored == {"Mode": "Explicit", "ExplicitTags": forty}, (
        f"GetCapacityProvider shows PropagateTags {stored!r}, expected the 40 explicit tags"
    )

    refused_name = ctx.unique_name("sim2real-cptag-over-")
    ctx.on_cleanup(lambda: _delete_provider(lam, refused_name, 30.0))
    got = _refusal(lambda: lam.create_capacity_provider(
        CapacityProviderName=refused_name,
        PropagateTags={"Mode": "Explicit", "ExplicitTags": forty_one}, **common))
    expected = (
        "ValidationException",
        f"1 validation error detected: Value '{{{rendered}}}' at 'propagateTags.explicitTags' "
        f"failed to satisfy constraint: Member must have length less than or equal to 40",
    )
    assert got == expected, f"41 explicit tags on create answered {got!r}, expected {expected!r}"
    absent = _refusal(lambda: lam.get_capacity_provider(CapacityProviderName=refused_name))
    assert absent[0] == _NOT_FOUND, f"the refused create left a provider behind: {absent!r}"

    got = _refusal(lambda: lam.update_capacity_provider(
        CapacityProviderName=name, PropagateTags={"Mode": "Explicit", "ExplicitTags": forty_one}))
    assert got == expected, f"41 explicit tags on update answered {got!r}, expected {expected!r}"
    kept = _wait_active(lam, name).get("PropagateTags", {})
    assert kept == {"Mode": "Explicit", "ExplicitTags": forty}, (
        f"the refused update changed PropagateTags to {kept!r}"
    )

    _delete_provider(lam, name, max(30.0, (ctx.time_left() or 300) - 90))
    gone = _refusal(lambda: lam.get_capacity_provider(CapacityProviderName=name))
    assert gone[0] == _NOT_FOUND, f"a read after the delete answered {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
