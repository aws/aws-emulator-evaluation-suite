"""capacity-provider-operator-role-trusting-only-ec2-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "capacity-provider-operator-role-trusting-only-ec2-rejected"
GROUP = "capacity-provider-permissions"
SERVICES = ["iam", "lambda"]

_INVALID_OPERATOR = (
    "The operator role is invalid or doesn't have sufficient permissions. "
    "Verify the role and permissions and try again."
)
_PERMISSIONS_NAME = "operate-managed-instances"


def _trust(service: str) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]})


def _operator_permissions() -> str:
    """The EC2 and Logs grants an operator role needs, written inline."""
    managed_only = {"StringEquals": {"ec2:ManagedResourceOperator": "scaler.lambda.amazonaws.com"}}
    return json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["ec2:RunInstances", "ec2:CreateTags",
                                       "ec2:AttachNetworkInterface"],
         "Resource": ["arn:aws:ec2:*:*:instance/*", "arn:aws:ec2:*:*:network-interface/*",
                      "arn:aws:ec2:*:*:volume/*"],
         "Condition": managed_only},
        {"Effect": "Allow", "Resource": "*", "Action": [
            "ec2:DescribeAvailabilityZones", "ec2:DescribeCapacityReservations",
            "ec2:DescribeInstances", "ec2:DescribeInstanceStatus",
            "ec2:DescribeInstanceTypeOfferings", "ec2:DescribeInstanceTypes",
            "ec2:DescribeSecurityGroups", "ec2:DescribeSubnets",
            "ec2:DescribeVpcEncryptionControls"]},
        {"Effect": "Allow", "Action": ["ec2:RunInstances", "ec2:CreateNetworkInterface"],
         "Resource": ["arn:aws:ec2:*:*:subnet/*", "arn:aws:ec2:*:*:security-group/*"]},
        {"Effect": "Allow", "Action": "ec2:RunInstances", "Resource": "arn:aws:ec2:*:*:image/*",
         "Condition": {"StringEquals": {"ec2:Owner": "amazon"}}},
        {"Effect": "Allow", "Action": "logs:CreateLogGroup",
         "Resource": "arn:aws:logs:*:*:log-group:*"},
        {"Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
         "Resource": "arn:aws:logs:*:*:log-group:*:log-stream:*"},
    ]})


def _refused(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; a success raises instead."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _assert_not_found(got: tuple[str, str], name: str, what: str) -> None:
    """A read of an absent provider is ResourceNotFoundException naming that provider's ARN."""
    code, msg = got
    assert code == "ResourceNotFoundException", f"{what} answered code {code!r}"
    assert msg.startswith("Capacity provider not found: arn:aws:lambda:") and msg.endswith(
        f":capacity-provider:{name}. Check that the ARN is correct and the capacity provider "
        "exists in this Region."), f"{what} answered message {msg!r}"


def _teardown(undo, *gone_codes: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return run_undo


def _drop_network(ec2, op: str, **kw) -> None:
    """Delete one network piece, waiting out a dependency that is still releasing."""
    for attempt in range(8):
        try:
            getattr(ec2, op)(**kw)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code.endswith(".NotFound") or code.endswith("NotFound"):
                return
            if code != "DependencyViolation" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))


def _remove_provider(lam, name: str, budget_s: float) -> None:
    """Delete the provider and read until it is gone, so its role is never removed under it."""
    for attempt in range(8):
        try:
            lam.delete_capacity_provider(CapacityProviderName=name)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceConflictException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    stop = time.monotonic() + budget_s
    while True:
        try:
            lam.get_capacity_provider(CapacityProviderName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError(f"capacity provider {name} still readable {budget_s}s after delete")
        time.sleep(2)


def _settle(lam, name: str, budget_s: float) -> dict:
    """Read the provider until it leaves Pending; returns the last read."""
    stop = time.monotonic() + budget_s
    while True:
        cp = lam.get_capacity_provider(CapacityProviderName=name)["CapacityProvider"]
        if cp["State"] in ("Active", "Failed"):
            return cp
        assert time.monotonic() < stop, f"provider {name} still {cp['State']!r} after {budget_s}s"
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Lambda assumes a capacity provider's operator role, so a role whose trust policy names only
    EC2 is refused even with the operator permissions, and is accepted once it trusts Lambda.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/lambda-managed-instances-operator-role.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    ec2 = ctx.client("ec2")
    label = [{"Key": "sim2real", "Value": CHECK}]

    def spec(kind: str) -> list:
        return [{"ResourceType": kind, "Tags": label}]

    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert zones, "no Availability Zone in the region is available"
    vpc = ec2.create_vpc(CidrBlock="10.61.0.0/16", TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _drop_network(ec2, "delete_vpc", VpcId=vpc))
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.61.12.0/24", AvailabilityZone=zones[0],
                               TagSpecifications=spec("subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _drop_network(ec2, "delete_subnet", SubnetId=subnet))
    sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-xsvc-opsg-"), Description="sim2real operator trust",
        VpcId=vpc, TagSpecifications=spec("security-group"))["GroupId"]
    ctx.on_cleanup(lambda: _drop_network(ec2, "delete_security_group", GroupId=sg))

    def make_role(prefix: str, service: str) -> tuple[str, str]:
        role = ctx.unique_name(prefix)
        arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=_trust(service),
                              Tags=label)["Role"]["Arn"]
        ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
        iam.put_role_policy(RoleName=role, PolicyName=_PERMISSIONS_NAME,
                            PolicyDocument=_operator_permissions())
        ctx.on_cleanup(_teardown(
            lambda: iam.delete_role_policy(RoleName=role, PolicyName=_PERMISSIONS_NAME),
            "NoSuchEntity"))
        return role, arn

    ec2_role, ec2_role_arn = make_role("sim2real-xsvc-opec2-", "ec2.amazonaws.com")
    _, lambda_role_arn = make_role("sim2real-xsvc-oplam-", "lambda.amazonaws.com")

    def create(name: str, role_arn: str) -> dict:
        resp = lam.create_capacity_provider(
            CapacityProviderName=name,
            VpcConfig={"SubnetIds": [subnet], "SecurityGroupIds": [sg]},
            PermissionsConfig={"CapacityProviderOperatorRoleArn": role_arn},
            InstanceRequirements={"Architectures": ["x86_64"]},
            CapacityProviderScalingConfig={"MaxVCpuCount": 16},
            Tags={"sim2real": CHECK},
        )
        ctx.on_cleanup(lambda: _remove_provider(lam, name, 45.0))
        return resp["CapacityProvider"]

    def create_once_usable(name: str, role_arn: str) -> dict:
        # A role's trust and permissions reach Lambda eventually; only the operator refusal waits.
        for attempt in range(10):
            try:
                return create(name, role_arn)
            except ClientError as exc:
                err = exc.response["Error"]
                if err["Code"] != "InvalidParameterValueException" or attempt == 9:
                    raise
                if err.get("Message") != _INVALID_OPERATOR and "ec2:" not in err.get("Message", ""):
                    raise
                time.sleep(min(2 ** attempt, 20))
        raise AssertionError("unreachable")

    # Control: the role that trusts Lambda, with the same permissions, is accepted.
    control = ctx.unique_name("sim2real-xsvc-cpok-")
    create_once_usable(control, lambda_role_arn)
    settled = _settle(lam, control, 240.0)
    assert settled["State"] == "Active", f"the control provider ended {settled['State']!r}"
    assert settled["PermissionsConfig"]["CapacityProviderOperatorRoleArn"] == lambda_role_arn, (
        "the control provider holds a different operator role than it was created with")

    broken = ctx.unique_name("sim2real-xsvc-cpec2-")
    got = _refused(lambda: create(broken, ec2_role_arn))
    assert got == ("InvalidParameterValueException", _INVALID_OPERATOR), (
        f"an operator role that trusts only EC2 answered {got!r}")
    after = _refused(lambda: lam.get_capacity_provider(CapacityProviderName=broken))
    _assert_not_found(after, broken, "reading the refused provider")

    iam.update_assume_role_policy(RoleName=ec2_role, PolicyDocument=_trust("lambda.amazonaws.com"))
    create_once_usable(broken, ec2_role_arn)
    repaired = _settle(lam, broken, 240.0)
    assert repaired["State"] == "Active", f"the provider on the repaired role ended {repaired['State']!r}"
    assert repaired["PermissionsConfig"]["CapacityProviderOperatorRoleArn"] == ec2_role_arn, (
        "the provider on the repaired role holds a different operator role")

    # Both providers go inside the check's own budget, before their roles are removed.
    for name in (broken, control):
        left = ctx.time_left()
        _remove_provider(lam, name, 240.0 if left is None else max(30.0, min(240.0, left - 90)))
    gone = _refused(lambda: lam.get_capacity_provider(CapacityProviderName=broken))
    _assert_not_found(gone, broken, "reading the deleted provider")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
