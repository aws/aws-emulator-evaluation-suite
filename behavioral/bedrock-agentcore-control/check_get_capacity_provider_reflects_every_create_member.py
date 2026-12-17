"""get-capacity-provider-reflects-every-create-member."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-capacity-provider-reflects-every-create-member"
GROUP = "relation"
SERVICES = ["bedrock-agentcore-control"]

_INSTANCE_TYPE = "m5.large"
_ROLE_NOT_YET_ASSUMABLE = (
    "Role validation failed for the operator role. Please verify that the role exists and its trust "
    "policy allows assumption by this service"
)
_PROVIDER_ID = re.compile(r"^[a-zA-Z][a-zA-Z0-9_]{0,47}-[a-zA-Z0-9]{10}$")

# What the operator role lets AgentCore do with the instances it manages for this provider.
_OPERATOR_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ReadComputeAndNetwork",
            "Effect": "Allow",
            "Action": [
                "ec2:DescribeAvailabilityZones", "ec2:DescribeCapacityReservations",
                "ec2:DescribeInstances", "ec2:DescribeInstanceStatus",
                "ec2:DescribeInstanceTypeOfferings", "ec2:DescribeInstanceTypes",
                "ec2:DescribeSecurityGroups", "ec2:DescribeSubnets", "ec2:DescribeVolumes",
                "ec2:DescribeLaunchTemplateVersions", "ec2:DescribeNetworkInterfaces",
                "autoscaling:DescribeAutoScalingInstances", "autoscaling:DescribeAutoScalingGroups",
            ],
            "Resource": "*",
        },
        {
            "Sid": "ManageTaggedLaunchResources",
            "Effect": "Allow",
            "Action": [
                "ec2:CreateLaunchTemplate", "ec2:CreateLaunchTemplateVersion", "ec2:ModifyLaunchTemplate",
                "ec2:RunInstances", "ec2:CreateFleet", "ec2:CreateNetworkInterface",
                "ec2:AttachNetworkInterface", "ec2:CreateVolume", "ec2:AttachVolume", "ec2:CreateTags",
            ],
            "Resource": "*",
        },
        {
            "Sid": "ManageItsScalingGroup",
            "Effect": "Allow",
            "Action": [
                "autoscaling:CreateAutoScalingGroup", "autoscaling:UpdateAutoScalingGroup",
                "autoscaling:PutLifecycleHook", "autoscaling:CompleteLifecycleAction",
                "autoscaling:LaunchInstances",
            ],
            "Resource": "arn:*:autoscaling:*:*:autoScalingGroup:*:autoScalingGroupName/agentcore-managed-instances-*",
        },
        {
            "Sid": "ManageItsLifecycleRule",
            "Effect": "Allow",
            "Action": ["events:DescribeRule", "events:PutRule", "events:PutTargets", "events:RemoveTargets"],
            "Resource": "arn:*:events:*:*:rule/agentcore-lifecycle-events-*",
        },
        {
            "Sid": "ScalingServiceLinkedRole",
            "Effect": "Allow",
            "Action": "iam:CreateServiceLinkedRole",
            "Resource": "arn:aws:iam::*:role/aws-service-role/autoscaling.amazonaws.com/AWSServiceRoleForAutoScaling",
        },
    ],
}


def _poll(read, done, *, what, budget_s):
    """Re-read until ``done(value)``; raise with the last value once ``budget_s`` is spent."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: not reached within {budget_s}s, last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 2, 2.0)


def _drop_provider(control, provider_id, budget_s=600.0):
    """Delete the provider once it is out of a transitional state and wait until Get says not found."""
    deadline = time.monotonic() + budget_s
    asked = False
    while True:
        try:
            status = control.get_capacity_provider(capacityProviderId=provider_id)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if not asked and status not in ("CREATING", "UPDATING", "DELETING"):
            try:
                control.delete_capacity_provider(capacityProviderId=provider_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            asked = True
        if time.monotonic() > deadline:
            raise AssertionError(f"teardown: capacity provider still {status!r} after {budget_s}s")
        time.sleep(2.0)


def _drop_role(iam, role_name):
    """Remove the inline policy, then the role; NoSuchEntity means that step is already done."""
    for step in (
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="operator"),
        lambda: iam.delete_role(RoleName=role_name),
    ):
        try:
            step()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise


def _create_with_fresh_role(control, request):
    """Create the provider, retrying only while AgentCore says the new operator role cannot be assumed yet."""
    for attempt in range(8):
        try:
            return control.create_capacity_provider(**request)
        except ClientError as exc:
            error = exc.response["Error"]
            unassumable = error["Code"] == "ValidationException" and error.get("Message") == _ROLE_NOT_YET_ASSUMABLE
            if not unassumable or attempt == 7:
                raise
        time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable: the last attempt either returns or raises")


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """After CreateCapacityProvider reaches READY, GetCapacityProvider returns the name, description,
    operator role, operating system, instance types, subnet and security group exactly as created.
    """
    iam = ctx.client("iam")
    ec2 = ctx.client("ec2")
    control = ctx.client("bedrock-agentcore-control")

    net = ctx.network()
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_INSTANCE_TYPE]}],
        )["InstanceTypeOfferings"]
    }
    zones = [z for z in net.availability_zones if z in offered]
    assert zones, f"no zone of the network offers {_INSTANCE_TYPE}; offered in {sorted(offered)!r}"
    subnet_id = net.subnets[zones[0]]
    group_id = net.security_group_id

    role_name = ctx.unique_name("sim2real-cpop-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _drop_role(iam, role_name))
    iam.put_role_policy(RoleName=role_name, PolicyName="operator", PolicyDocument=json.dumps(_OPERATOR_POLICY))

    name = ctx.unique_name("sim2real_cp_")
    description = "capacity provider whose members are read back"
    request = {
        "name": name,
        "description": description,
        "permissionsConfiguration": {"capacityProviderOperatorRoleArn": role_arn},
        "computeConfiguration": {"ec2Configuration": {
            "launchTemplateSource": {"launchParameters": {
                "operatingSystem": "LINUX_X86_64",
                "instanceRequirements": {"allowedInstanceTypes": [_INSTANCE_TYPE]},
            }},
            "vpcConfiguration": {"subnets": [subnet_id], "securityGroups": [group_id]},
        }},
        "tags": {"sim2real": CHECK},
    }
    created = _create_with_fresh_role(control, request)
    provider_id = created["capacityProviderId"]
    ctx.on_cleanup(lambda: _drop_provider(control, provider_id))
    assert _PROVIDER_ID.match(provider_id), (
        f"CreateCapacityProvider returned a capacityProviderId of {len(provider_id)} chars outside the documented pattern"
    )
    assert created["name"] == name, f"the create answered name {created['name']!r}, expected {name!r}"
    assert created["status"] in ("CREATING", "READY"), f"the create answered status {created['status']!r}"

    got = _poll(
        lambda: control.get_capacity_provider(capacityProviderId=provider_id),
        lambda r: r["status"] not in ("CREATING",),
        what="capacity provider leaves CREATING",
        budget_s=600.0,
    )
    assert got["status"] == "READY", f"the provider settled at {got['status']!r}, expected READY"

    assert got["capacityProviderId"] == provider_id, "GetCapacityProvider names another provider id"
    assert got["capacityProviderArn"] == created["capacityProviderArn"], "Get and Create disagree on the ARN"
    arn_fields = got["capacityProviderArn"].split(":")
    assert arn_fields[3:5] == [ctx.region, ctx.account], "the provider ARN is not in the caller's region and account"
    assert arn_fields[5] == f"capacity-provider/{provider_id}", "the ARN resource is not capacity-provider/<id>"
    assert got["name"] == name, f"name reads {got['name']!r}, expected {name!r}"
    assert got.get("description") == description, f"description reads {got.get('description')!r}"
    assert got["permissionsConfiguration"] == {"capacityProviderOperatorRoleArn": role_arn}, (
        f"permissionsConfiguration reads keys {sorted(got['permissionsConfiguration'])!r}, "
        "expected only the operator role created for it"
    )

    ec2_config = got["computeConfiguration"]["ec2Configuration"]
    launch = ec2_config["launchTemplateSource"]["launchParameters"]
    assert launch["operatingSystem"] == "LINUX_X86_64", f"operatingSystem reads {launch['operatingSystem']!r}"
    allowed = launch["instanceRequirements"]["allowedInstanceTypes"]
    assert allowed == [_INSTANCE_TYPE], f"allowedInstanceTypes reads {allowed!r}, expected [{_INSTANCE_TYPE!r}]"
    vpc = ec2_config["vpcConfiguration"]
    assert vpc["subnets"] == [subnet_id], f"vpcConfiguration lists {len(vpc['subnets'])} subnet(s), not the one given"
    assert vpc["securityGroups"] == [group_id], (
        f"vpcConfiguration lists {len(vpc['securityGroups'])} security group(s), not the one given"
    )

    listed = [
        p["capacityProviderId"]
        for page in control.get_paginator("list_capacity_providers").paginate()
        for p in page["capacityProviders"]
    ]
    assert provider_id in listed, "ListCapacityProviders does not include the READY provider"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
