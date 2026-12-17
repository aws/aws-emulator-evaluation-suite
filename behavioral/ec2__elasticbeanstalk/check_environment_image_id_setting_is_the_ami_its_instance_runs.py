"""environment-image-id-setting-is-the-ami-its-instance-runs."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "environment-image-id-setting-is-the-ami-its-instance-runs"
GROUP = "environment-instances"
SERVICES = ["ec2", "elasticbeanstalk"]

_LC = "aws:autoscaling:launchconfiguration"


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


def _await(probe, done, what, *, budget_s):
    """Poll ``probe()`` until ``done(result)``, backing off from 2 s to 20 s between reads."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        last = probe()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s}s; last read {last!r}")
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _role(ctx, iam, name, principal, statements):
    """A role trusted by ``principal`` with one inline policy of ``statements``."""
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}
        ],
    }
    iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=name,
        PolicyName="inline",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}),
    )
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="inline"), "NoSuchEntity")
    )


def _network(ctx, ec2, name):
    """A VPC with one public subnet in a zone offering t3.micro, and a group with no ingress."""
    tag_list = [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": CHECK}]
    vpc_id = ec2.create_vpc(
        CidrBlock="10.83.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": tag_list}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    ec2.get_waiter("vpc_available").wait(VpcIds=[vpc_id], WaiterConfig={"Delay": 1, "MaxAttempts": 120})
    ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsHostnames={"Value": True})

    igw_id = ec2.create_internet_gateway(
        TagSpecifications=[{"ResourceType": "internet-gateway", "Tags": tag_list}]
    )["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(
        _teardown(
            lambda: ec2.delete_internet_gateway(InternetGatewayId=igw_id),
            "InvalidInternetGatewayID.NotFound",
        )
    )
    ec2.attach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc_id)
    ctx.on_cleanup(
        _teardown(
            lambda: ec2.detach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc_id),
            "Gateway.NotAttached",
            "InvalidInternetGatewayID.NotFound",
        )
    )

    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": ["t3.micro"]}],
        )["InstanceTypeOfferings"]
    }
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert zones, f"no available zone offers t3.micro; offerings were {sorted(offered)!r}"
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id,
        CidrBlock="10.83.1.0/24",
        AvailabilityZone=zones[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": tag_list}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(
        _teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound")
    )
    rt_id = ec2.create_route_table(
        VpcId=vpc_id, TagSpecifications=[{"ResourceType": "route-table", "Tags": tag_list}]
    )["RouteTable"]["RouteTableId"]
    ctx.on_cleanup(
        _teardown(
            lambda: ec2.delete_route_table(RouteTableId=rt_id), "InvalidRouteTableID.NotFound"
        )
    )
    ec2.create_route(RouteTableId=rt_id, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw_id)
    assoc_id = ec2.associate_route_table(RouteTableId=rt_id, SubnetId=subnet_id)["AssociationId"]
    ctx.on_cleanup(
        _teardown(
            lambda: ec2.disassociate_route_table(AssociationId=assoc_id),
            "InvalidAssociationID.NotFound",
        )
    )

    sg_id = ec2.create_security_group(
        GroupName=name,
        Description="sim2real instance group without ingress",
        VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": tag_list}],
    )["GroupId"]
    ctx.on_cleanup(
        _teardown(lambda: ec2.delete_security_group(GroupId=sg_id), "InvalidGroup.NotFound")
    )
    return vpc_id, subnet_id, sg_id


def _environment(eb, name):
    envs = eb.describe_environments(EnvironmentNames=[name], IncludeDeleted=True)["Environments"]
    return envs[0] if envs else None


def _terminate(eb, name):
    """Terminate the environment unless already gone, then wait for Terminated."""
    env = _environment(eb, name)
    if env is None or env["Status"] == "Terminated":
        return
    if env["Status"] != "Terminating":
        eb.terminate_environment(EnvironmentName=name)
    _await(
        lambda: _environment(eb, name),
        lambda e: e is None or e["Status"] == "Terminated",
        f"environment {name} terminating",
        budget_s=900,
    )


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A Ready environment's deployed ImageId setting names the AMI its EC2 instance runs, and the
    instance carries only the custom group once the default group is disabled.

    Reference: https://docs.aws.amazon.com/elasticbeanstalk/latest/dg/command-options-general.html
    """
    eb = ctx.client("elasticbeanstalk")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-ebami-")

    vpc_id, subnet_id, sg_id = _network(ctx, ec2, name)

    instance_role = f"{name}-ec2"
    _role(
        ctx,
        iam,
        instance_role,
        "ec2.amazonaws.com",
        [
            {
                "Effect": "Allow",
                "Action": ["s3:Get*", "s3:List*", "s3:PutObject"],
                "Resource": ["arn:aws:s3:::elasticbeanstalk-*", "arn:aws:s3:::elasticbeanstalk-*/*"],
            },
            {
                "Effect": "Allow",
                "Action": ["elasticbeanstalk:PutInstanceStatistics"],
                "Resource": "*",
            },
        ],
    )
    iam.create_instance_profile(
        InstanceProfileName=instance_role, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_instance_profile(InstanceProfileName=instance_role), "NoSuchEntity"
        )
    )
    iam.add_role_to_instance_profile(InstanceProfileName=instance_role, RoleName=instance_role)
    ctx.on_cleanup(
        _teardown(
            lambda: iam.remove_role_from_instance_profile(
                InstanceProfileName=instance_role, RoleName=instance_role
            ),
            "NoSuchEntity",
        )
    )
    service_role = f"{name}-svc"
    _role(
        ctx,
        iam,
        service_role,
        "elasticbeanstalk.amazonaws.com",
        [
            {
                "Effect": "Allow",
                "Action": [
                    "ec2:DescribeInstances",
                    "ec2:DescribeInstanceStatus",
                    "autoscaling:DescribeAutoScalingGroups",
                    "autoscaling:DescribeAutoScalingInstances",
                    "cloudformation:DescribeStackResource",
                    "cloudformation:DescribeStackResources",
                ],
                "Resource": "*",
            }
        ],
    )

    stacks = eb.list_available_solution_stacks()["SolutionStacks"]
    preferred = [s for s in stacks if "Amazon Linux 2023" in s and "running Python" in s]
    assert preferred, f"no Amazon Linux 2023 Python solution stack among {len(stacks)} stacks"
    stack = preferred[0]

    eb.create_application(ApplicationName=name, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: eb.delete_application(ApplicationName=name, TerminateEnvByForce=True))

    options = [
        {"Namespace": "aws:elasticbeanstalk:environment", "OptionName": "EnvironmentType",
         "Value": "SingleInstance"},
        {"Namespace": "aws:elasticbeanstalk:environment", "OptionName": "ServiceRole",
         "Value": service_role},
        {"Namespace": "aws:elasticbeanstalk:healthreporting:system", "OptionName": "SystemType",
         "Value": "basic"},
        {"Namespace": "aws:elasticbeanstalk:managedactions", "OptionName": "ManagedActionsEnabled",
         "Value": "false"},
        {"Namespace": _LC, "OptionName": "InstanceType", "Value": "t3.micro"},
        {"Namespace": _LC, "OptionName": "IamInstanceProfile", "Value": instance_role},
        {"Namespace": _LC, "OptionName": "DisableDefaultEC2SecurityGroup", "Value": "true"},
        {"Namespace": _LC, "OptionName": "SecurityGroups", "Value": sg_id},
        {"Namespace": "aws:ec2:vpc", "OptionName": "VPCId", "Value": vpc_id},
        {"Namespace": "aws:ec2:vpc", "OptionName": "Subnets", "Value": subnet_id},
        {"Namespace": "aws:ec2:vpc", "OptionName": "AssociatePublicIpAddress", "Value": "true"},
    ]
    # New roles and instance profiles take a while to become visible to the service.
    for attempt in range(8):
        try:
            eb.create_environment(
                ApplicationName=name,
                EnvironmentName=name,
                SolutionStackName=stack,
                OptionSettings=options,
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValue" or attempt == 7:
                raise
            time.sleep(2 * 2 ** min(attempt, 3))
    ctx.on_cleanup(lambda: _terminate(eb, name))

    env = _await(
        lambda: _environment(eb, name),
        lambda e: e is not None and e["Status"] in ("Ready", "Terminated"),
        f"environment {name} launching",
        budget_s=1000,
    )
    assert env["Status"] == "Ready", f"the environment ended {env['Status']!r}, not Ready"

    settings = eb.describe_configuration_settings(ApplicationName=name, EnvironmentName=name)
    deployed = [
        c for c in settings["ConfigurationSettings"] if c.get("DeploymentStatus") == "deployed"
    ]
    assert len(deployed) == 1, (
        f"expected one deployed configuration, got statuses "
        f"{[c.get('DeploymentStatus') for c in settings['ConfigurationSettings']]!r}"
    )
    image_ids = [
        o.get("Value")
        for o in deployed[0]["OptionSettings"]
        if o["Namespace"] == _LC and o["OptionName"] == "ImageId"
    ]
    assert len(image_ids) == 1 and image_ids[0], (
        f"the deployed configuration's ImageId settings were {image_ids!r}"
    )
    ami = image_ids[0]

    instances = eb.describe_environment_resources(EnvironmentName=name)[
        "EnvironmentResources"
    ]["Instances"]
    assert len(instances) == 1, f"a single-instance environment lists {len(instances)} instances"
    reservations = ec2.describe_instances(InstanceIds=[instances[0]["Id"]])["Reservations"]
    instance = reservations[0]["Instances"][0]
    assert instance["ImageId"] == ami, (
        f"the instance runs {instance['ImageId']!r}, but the ImageId setting is {ami!r}"
    )
    assert instance["SubnetId"] == subnet_id, (
        f"the instance launched in {instance['SubnetId']!r}, not the configured subnet"
    )
    assert [g["GroupId"] for g in instance["SecurityGroups"]] == [sg_id], (
        f"the instance carries groups {instance['SecurityGroups']!r}, expected only the custom one"
    )
    images = ec2.describe_images(ImageIds=[ami])["Images"]
    assert [i["State"] for i in images] == ["available"], (
        f"EC2 describes the configured image as {[i['State'] for i in images]!r}"
    )

    # Terminating takes minutes; finish it here so the remaining teardown stays short.
    _terminate(eb, name)
    state = _await(
        lambda: ec2.describe_instances(InstanceIds=[instance["InstanceId"]])["Reservations"][0][
            "Instances"
        ][0]["State"]["Name"],
        lambda s: s == "terminated",
        "the environment's instance terminating",
        budget_s=300,
    )
    assert state == "terminated", f"after the environment terminated its instance is {state!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
