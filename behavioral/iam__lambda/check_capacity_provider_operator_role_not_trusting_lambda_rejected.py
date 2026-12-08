"""capacity-provider-operator-role-not-trusting-lambda-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "capacity-provider-operator-role-not-trusting-lambda-rejected"
GROUP = "capacity-provider-trust"
SERVICES = ["iam", "lambda"]

_INLINE = "operator-ec2"
_UNTRUSTED = (
    "The operator role is invalid or doesn't have sufficient permissions. "
    "Verify the role and permissions and try again."
)
_GROUPS_UNREADABLE = (
    "One or more security group IDs are invalid. Check that the IDs are correct and try again."
)


def _trust(service: str) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]})


def _operator_permissions() -> str:
    """The EC2 and Logs permissions Lambda needs to run instances for a capacity provider."""
    return json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow",
         "Action": ["ec2:RunInstances", "ec2:CreateTags", "ec2:AttachNetworkInterface"],
         "Resource": ["arn:aws:ec2:*:*:instance/*", "arn:aws:ec2:*:*:network-interface/*",
                      "arn:aws:ec2:*:*:volume/*"],
         "Condition": {"StringEquals": {"ec2:ManagedResourceOperator": "scaler.lambda.amazonaws.com"}}},
        {"Effect": "Allow",
         "Action": ["ec2:DescribeAvailabilityZones", "ec2:DescribeCapacityReservations",
                    "ec2:DescribeInstances", "ec2:DescribeInstanceStatus",
                    "ec2:DescribeInstanceTypeOfferings", "ec2:DescribeInstanceTypes",
                    "ec2:DescribeSecurityGroups", "ec2:DescribeSubnets",
                    "ec2:DescribeVpcEncryptionControls"],
         "Resource": "*"},
        {"Effect": "Allow", "Action": ["ec2:RunInstances", "ec2:CreateNetworkInterface"],
         "Resource": ["arn:aws:ec2:*:*:subnet/*", "arn:aws:ec2:*:*:security-group/*"]},
        {"Effect": "Allow", "Action": ["ec2:RunInstances"], "Resource": ["arn:aws:ec2:*:*:image/*"],
         "Condition": {"StringEquals": {"ec2:Owner": "amazon"}}},
        {"Effect": "Allow", "Action": ["logs:CreateLogGroup"], "Resource": "arn:aws:logs:*:*:log-group:*"},
        {"Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
         "Resource": "arn:aws:logs:*:*:log-group:*:log-stream:*"},
    ]})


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


def _refused(fn) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises naming its result."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _ec2_delete(ec2, op: str, **ident) -> None:
    """Delete one network resource, backing off while a released interface still holds it."""
    for attempt in range(8):
        try:
            getattr(ec2, op)(**ident)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code.endswith(".NotFound"):
                return
            if code != "DependencyViolation" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 30))


def _drop_provider(lam, name: str, budget_s: float) -> None:
    """Delete the provider and poll until it is not found, so its role is never removed under it."""
    try:
        lam.delete_capacity_provider(CapacityProviderName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            state = lam.get_capacity_provider(CapacityProviderName=name)["CapacityProvider"]["State"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"capacity provider still {state!r} after {budget_s:.0f}s of deletion")
        time.sleep(2)


def _operator_role(ctx, iam, trusted: str) -> tuple[str, str]:
    """A role trusting ``trusted`` that carries the operator permissions inline."""
    name = ctx.unique_name("sim2real-xsvc-optrust-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=_trust(trusted),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName=_INLINE, PolicyDocument=_operator_permissions())
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName=_INLINE),
                             "NoSuchEntity"))
    return name, arn


def _until_admitted(create, what: str) -> dict:
    """Create, waiting out only the refusals a new role's trust or EC2 reads answer until they propagate."""
    for attempt in range(10):
        try:
            return create()
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or err.get("Message") not in (
                    _UNTRUSTED, _GROUPS_UNREADABLE):
                raise
            if attempt == 9:
                raise AssertionError(f"{what} was still refused as the operator") from exc
            time.sleep(min(2 ** attempt, 20))
    raise AssertionError("unreachable")


def _settled(ctx, lam, name: str) -> dict:
    """Poll the provider to Active or Failed within the time left, and require Active."""
    left = ctx.time_left()
    budget = 300.0 if left is None else max(30.0, min(300.0, (left - 200) / 2))
    deadline = time.monotonic() + budget
    while True:
        read = lam.get_capacity_provider(CapacityProviderName=name)["CapacityProvider"]
        if read["State"] in ("Active", "Failed"):
            break
        assert time.monotonic() < deadline, f"the provider was still {read['State']!r}"
        time.sleep(2)
    assert read["State"] == "Active", f"the provider ended {read['State']!r}, expected 'Active'"
    return read


def _tags(kind: str) -> list:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": CHECK}]}]


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateCapacityProvider refuses an operator role whose trust policy does not let Lambda assume
    it, though a twin trusting Lambda with the same permissions is admitted; trusting Lambda admits it.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/lambda-managed-instances-operator-role.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    ec2 = ctx.client("ec2")

    azs = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert azs, "no Availability Zone in the region is available"
    vpc = ec2.create_vpc(CidrBlock="10.61.0.0/16", TagSpecifications=_tags("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _ec2_delete(ec2, "delete_vpc", VpcId=vpc))
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.61.8.0/24", AvailabilityZone=azs[0],
                               TagSpecifications=_tags("subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _ec2_delete(ec2, "delete_subnet", SubnetId=subnet))
    group = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-xsvc-optrust-"), Description="sim2real operator trust",
        VpcId=vpc, TagSpecifications=_tags("security-group"))["GroupId"]
    ctx.on_cleanup(lambda: _ec2_delete(ec2, "delete_security_group", GroupId=group))

    control_role, control_arn = _operator_role(ctx, iam, "lambda.amazonaws.com")
    role, role_arn = _operator_role(ctx, iam, "ec2.amazonaws.com")

    def create(name, operator_arn):
        return lam.create_capacity_provider(
            CapacityProviderName=name,
            VpcConfig={"SubnetIds": [subnet], "SecurityGroupIds": [group]},
            PermissionsConfig={"CapacityProviderOperatorRoleArn": operator_arn},
            InstanceRequirements={"Architectures": ["x86_64"]},
            CapacityProviderScalingConfig={"MaxVCpuCount": 16},
            Tags={"sim2real": CHECK},
        )["CapacityProvider"]

    control = ctx.unique_name("sim2real-xsvc-optrust-")
    ctx.on_cleanup(lambda: _drop_provider(lam, control, 240.0))
    _until_admitted(lambda: create(control, control_arn), "the role trusting Lambda")
    assert _settled(ctx, lam, control)["PermissionsConfig"]["CapacityProviderOperatorRoleArn"] == (
        control_arn), "the control provider does not hold the operator role it was given"

    # The twin role was given the same permissions at the same moment, so they have propagated too.
    provider = ctx.unique_name("sim2real-xsvc-optrust-")
    ctx.on_cleanup(lambda: _drop_provider(lam, provider, 240.0))
    got = _refused(lambda: create(provider, role_arn))
    assert got == ("InvalidParameterValueException", _UNTRUSTED), (
        f"an operator role trusting only EC2 answered {got!r}")
    def assert_missing(what: str) -> None:
        code, message = _refused(lambda: lam.get_capacity_provider(CapacityProviderName=provider))
        assert code == "ResourceNotFoundException", f"the {what} provider read back as {code!r}"
        assert message.startswith("Capacity provider not found: arn:") and message.endswith(
            f":capacity-provider:{provider}. Check that the ARN is correct and the capacity "
            "provider exists in this Region."), f"the {what} provider's not-found message was {message!r}"

    assert_missing("refused")

    iam.update_assume_role_policy(RoleName=role, PolicyDocument=_trust("lambda.amazonaws.com"))
    created = _until_admitted(lambda: create(provider, role_arn), "the role once it trusts Lambda")
    read = _settled(ctx, lam, provider)
    assert read["CapacityProviderArn"] == created["CapacityProviderArn"], (
        "GetCapacityProvider names another provider than CreateCapacityProvider returned")
    assert read["PermissionsConfig"]["CapacityProviderOperatorRoleArn"] == role_arn, (
        "the provider does not hold the operator role it was given")

    for name in (provider, control):
        left = ctx.time_left()
        _drop_provider(lam, name, 240.0 if left is None else max(30.0, min(240.0, left - 90)))
    assert_missing("deleted")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
