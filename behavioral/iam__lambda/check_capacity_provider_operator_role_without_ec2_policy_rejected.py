"""capacity-provider-operator-role-without-ec2-policy-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "capacity-provider-operator-role-without-ec2-policy-rejected"
GROUP = "capacity-provider-permissions"
SERVICES = ["iam", "lambda"]

_OPERATOR_POLICY = "AWSLambdaManagedEC2ResourceOperator"
_SG_UNREADABLE = "One or more security group IDs are invalid. Check that the IDs are correct and try again."
_ROLE_REFUSAL = (
    "The operator role is invalid or doesn't have sufficient permissions. "
    "Verify the role and permissions and try again."
)


def _operator_policy_document(ctx) -> str:
    """The statements of the AWS-managed AWSLambdaManagedEC2ResourceOperator policy, as an inline policy."""
    partition = "aws-cn" if ctx.region.startswith("cn-") else "aws-us-gov" if ctx.region.startswith("us-gov-") else "aws"
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": [
                    "ec2:RunInstances",
                    "ec2:CreateTags",
                    "ec2:AttachNetworkInterface"
                ],
                "Resource": [
                    "arn:aws:ec2:*:*:instance/*",
                    "arn:aws:ec2:*:*:network-interface/*",
                    "arn:aws:ec2:*:*:volume/*"
                ],
                "Condition": {
                    "StringEquals": {
                        "ec2:ManagedResourceOperator": "scaler.lambda.amazonaws.com"
                    }
                }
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
                    "ec2:DescribeVpcEncryptionControls"
                ],
                "Resource": "*"
            },
            {
                "Effect": "Allow",
                "Action": [
                    "ec2:RunInstances",
                    "ec2:CreateNetworkInterface"
                ],
                "Resource": [
                    "arn:aws:ec2:*:*:subnet/*",
                    "arn:aws:ec2:*:*:security-group/*"
                ]
            },
            {
                "Effect": "Allow",
                "Action": [
                    "ec2:RunInstances"
                ],
                "Resource": [
                    "arn:aws:ec2:*:*:image/*"
                ],
                "Condition": {
                    "StringEquals": {
                        "ec2:Owner": "amazon"
                    }
                }
            },
            {
                "Effect": "Allow",
                "Action": [
                    "logs:CreateLogGroup"
                ],
                "Resource": "arn:aws:logs:*:*:log-group:*"
            },
            {
                "Effect": "Allow",
                "Action": [
                    "logs:CreateLogStream",
                    "logs:PutLogEvents"
                ],
                "Resource": "arn:aws:logs:*:*:log-group:*:log-stream:*"
            }
        ]
    }).replace("arn:aws:", f"arn:{partition}:")


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal; an unexpected success raises with what came back."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the call was accepted: {result!r}")


def _tag_spec(kind: str) -> list[dict]:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": CHECK}]}]


def _delete_network(ec2, op: str, **kw) -> None:
    """Delete one network resource, waiting out a bounded DependencyViolation."""
    for attempt in range(10):
        try:
            getattr(ec2, op)(**kw)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code.endswith(".NotFound"):
                return
            if code != "DependencyViolation" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))


def _delete_provider(lam, name: str, budget_s: float) -> None:
    """Delete the provider and wait until it is gone, so its role outlives it."""
    for attempt in range(10):
        try:
            lam.delete_capacity_provider(CapacityProviderName=name)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceConflictException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    deadline = time.monotonic() + budget_s
    while True:
        try:
            lam.get_capacity_provider(CapacityProviderName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"capacity provider still present {budget_s}s after its delete")
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A capacity provider's operator role must carry the EC2 operator permissions: a bare role is
    refused and no provider exists, and the identical call succeeds once the policy is attached.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/lambda-managed-instances-operator-role.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    ec2 = ctx.client("ec2")

    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert zones, "the region reports no available Availability Zone"
    vpc_id = ec2.create_vpc(CidrBlock="10.83.0.0/16", TagSpecifications=_tag_spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _delete_network(ec2, "delete_vpc", VpcId=vpc_id))
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.83.4.0/24", AvailabilityZone=zones[0],
                                  TagSpecifications=_tag_spec("subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _delete_network(ec2, "delete_subnet", SubnetId=subnet_id))
    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-xsvc-cpsg-"), Description="sim2real capacity provider",
        VpcId=vpc_id, TagSpecifications=_tag_spec("security-group"))["GroupId"]
    ctx.on_cleanup(lambda: _delete_network(ec2, "delete_security_group", GroupId=sg_id))

    role_name = ctx.unique_name("sim2real-xsvc-cpop-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    name = ctx.unique_name("sim2real-xsvc-cp-")

    def create():
        resp = lam.create_capacity_provider(
            CapacityProviderName=name,
            VpcConfig={"SubnetIds": [subnet_id], "SecurityGroupIds": [sg_id]},
            PermissionsConfig={"CapacityProviderOperatorRoleArn": role_arn},
            InstanceRequirements={"Architectures": ["x86_64"]},
            CapacityProviderScalingConfig={"MaxVCpuCount": 16},
            Tags={"sim2real": CHECK},
        )
        ctx.on_cleanup(lambda: _delete_provider(lam, name, 45.0))
        return resp["CapacityProvider"]

    got = _refusal(create)
    assert got == ("InvalidParameterValueException", _ROLE_REFUSAL), (
        f"a role without the operator policy answered {got!r}")
    absent = _refusal(lambda: lam.get_capacity_provider(CapacityProviderName=name))
    expected_absent = (
        "ResourceNotFoundException",
        f"Capacity provider not found: arn:aws:lambda:{ctx.region}:{ctx.account}:capacity-provider:"
        f"{name}. Check that the ARN is correct and the capacity provider exists in this Region.",
    )
    assert absent == expected_absent, f"reading the refused provider answered {absent!r}"

    iam.put_role_policy(RoleName=role_name, PolicyName=_OPERATOR_POLICY,
                        PolicyDocument=_operator_policy_document(ctx))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName=_OPERATOR_POLICY),
        "NoSuchEntity"))

    provider = None
    for attempt in range(10):
        try:
            provider = create()
            break
        except ClientError as exc:
            # The inline policy reaches the role eventually, its EC2 reads possibly after the rest:
            # only those two refusals are waited out.
            err = exc.response["Error"]
            message = err.get("Message") or ""
            if err["Code"] != "InvalidParameterValueException" or not (
                message in (_ROLE_REFUSAL, _SG_UNREADABLE)
                or "doesn't have permission to perform ec2:" in message
            ):
                raise
            if attempt == 9:
                raise AssertionError("the role with the operator policy was still refused") from exc
            time.sleep(min(2 ** attempt, 20))

    left = ctx.time_left()
    wait_s = 300.0 if left is None else min(300.0, max(left - 120, left / 2))
    deadline = time.monotonic() + wait_s
    while True:
        read = lam.get_capacity_provider(CapacityProviderName=name)["CapacityProvider"]
        if read["State"] in ("Active", "Failed"):
            break
        assert time.monotonic() < deadline, f"provider stayed {read['State']!r}"
        time.sleep(2)
    assert read["State"] == "Active", f"the accepted provider ended {read['State']!r}"
    assert read["CapacityProviderArn"] == provider["CapacityProviderArn"], (
        "GetCapacityProvider returned a different provider ARN than the create")
    assert read["PermissionsConfig"]["CapacityProviderOperatorRoleArn"] == role_arn, (
        "the provider does not hold the operator role it was created with")

    # Deleted here, inside the check's own budget, so the role is never removed under it.
    left = ctx.time_left()
    _delete_provider(lam, name, 300.0 if left is None else min(300.0, left - 90))
    gone = _refusal(lambda: lam.get_capacity_provider(CapacityProviderName=name))
    assert gone == expected_absent, f"reading the deleted provider answered {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
