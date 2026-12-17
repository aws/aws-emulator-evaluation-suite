"""load-balanced-environment-runs-its-group-instance-behind-internal-balancer."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "load-balanced-environment-runs-its-group-instance-behind-internal-balancer"
GROUP = "environment-resources"
SERVICES = ["ec2", "elasticbeanstalk"]

_CIDR = "10.84.0.0/16"
_TYPE = "t3.micro"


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


def _until(read, ok, label, budget_s, ctx):
    """Read until ``ok(value)``, pausing from 2 s up to 15 s; raise with the last value."""
    left = ctx.time_left()
    cap = budget_s if left is None else max(5.0, min(budget_s, left - 120.0))
    stop = time.monotonic() + cap
    pause = 2.0
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{label}: not reached in {cap:.0f}s, last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _env(eb, name):
    found = eb.describe_environments(EnvironmentNames=[name], IncludeDeleted=True)["Environments"]
    return found[0] if found else None


def _balancer_interfaces(ec2, vpc_id):
    """Every network interface the load balancing service placed in the VPC."""
    pages = ec2.get_paginator("describe_network_interfaces").paginate(
        Filters=[
            {"Name": "vpc-id", "Values": [vpc_id]},
            {"Name": "requester-id", "Values": ["amazon-elb"]},
        ]
    )
    return [eni for page in pages for eni in page["NetworkInterfaces"]]


def _end_environment(ctx, eb, ec2, name, vpc_id):
    """Terminate the environment, then wait until its balancer interfaces leave the VPC."""
    env = _env(eb, name)
    if env is not None and env["Status"] not in ("Terminating", "Terminated"):
        eb.terminate_environment(EnvironmentName=name)
    if env is not None:
        _until(
            lambda: _env(eb, name),
            lambda e: e is None or e["Status"] == "Terminated",
            "environment termination",
            1200,
            ctx,
        )
    _until(lambda: _balancer_interfaces(ec2, vpc_id), lambda l: not l, "balancer interfaces", 900, ctx)


def _make_role(ctx, iam, role, service, actions):
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}
        ],
    }
    iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="permissions", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": actions}
    ))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="permissions"), "NoSuchEntity"
    ))


@tags(
    "axis:happy-path",
    "cap:c4",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """A load-balanced web server environment provisions one balancer, one Auto Scaling group and
    its instance: EC2 shows the instance tagged with that group and the internal balancer's
    interfaces in each configured subnet, and both leave once the environment terminates.

    Reference: https://docs.aws.amazon.com/elasticbeanstalk/latest/dg/concepts-webserver.html
    Reference: https://docs.aws.amazon.com/elasticbeanstalk/latest/dg/command-options-general.html
    """
    eb = ctx.client("elasticbeanstalk")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-ebalb-")
    labels = [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": CHECK}]

    def spec(kind):
        return [{"ResourceType": kind, "Tags": labels}]

    vpc_id = ec2.create_vpc(CidrBlock=_CIDR, TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    ec2.get_waiter("vpc_available").wait(
        VpcIds=[vpc_id], WaiterConfig={"Delay": 1, "MaxAttempts": 90}
    )
    gateway = ec2.create_internet_gateway(TagSpecifications=spec("internet-gateway"))[
        "InternetGateway"
    ]["InternetGatewayId"]
    ctx.on_cleanup(_teardown(
        lambda: ec2.delete_internet_gateway(InternetGatewayId=gateway),
        "InvalidInternetGatewayID.NotFound",
    ))
    ec2.attach_internet_gateway(InternetGatewayId=gateway, VpcId=vpc_id)
    ctx.on_cleanup(_teardown(
        lambda: ec2.detach_internet_gateway(InternetGatewayId=gateway, VpcId=vpc_id),
        "Gateway.NotAttached",
    ))
    table = ec2.create_route_table(VpcId=vpc_id, TagSpecifications=spec("route-table"))[
        "RouteTable"
    ]["RouteTableId"]
    ctx.on_cleanup(_teardown(
        lambda: ec2.delete_route_table(RouteTableId=table), "InvalidRouteTableID.NotFound"
    ))
    ec2.create_route(RouteTableId=table, DestinationCidrBlock="0.0.0.0/0", GatewayId=gateway)

    offering = ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}],
    )["InstanceTypeOfferings"]
    offered = {o["Location"] for o in offering}
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert len(zones) >= 2, f"two available zones must offer {_TYPE}; found {zones!r}"
    subnets = []
    for index, zone in enumerate(zones[:2]):
        subnet = ec2.create_subnet(
            VpcId=vpc_id,
            CidrBlock=f"10.84.{index + 10}.0/24",
            AvailabilityZone=zone,
            TagSpecifications=spec("subnet"),
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(_teardown(
            lambda s=subnet: ec2.delete_subnet(SubnetId=s), "InvalidSubnetID.NotFound"
        ))
        link = ec2.associate_route_table(RouteTableId=table, SubnetId=subnet)["AssociationId"]
        ctx.on_cleanup(_teardown(
            lambda a=link: ec2.disassociate_route_table(AssociationId=a),
            "InvalidAssociationID.NotFound",
        ))
        subnets.append(subnet)

    balancer_group = ec2.create_security_group(
        GroupName=f"{name}-lb",
        Description="sim2real balancer group reachable only inside its VPC",
        VpcId=vpc_id,
        TagSpecifications=spec("security-group"),
    )["GroupId"]
    ctx.on_cleanup(_teardown(
        lambda: ec2.delete_security_group(GroupId=balancer_group), "InvalidGroup.NotFound"
    ))
    ec2.authorize_security_group_ingress(
        GroupId=balancer_group,
        IpPermissions=[{"IpProtocol": "tcp", "FromPort": 80, "ToPort": 80,
                        "IpRanges": [{"CidrIp": _CIDR}]}],
    )
    instance_group = ec2.create_security_group(
        GroupName=f"{name}-web",
        Description="sim2real instance group open only to its balancer",
        VpcId=vpc_id,
        TagSpecifications=spec("security-group"),
    )["GroupId"]
    ctx.on_cleanup(_teardown(
        lambda: ec2.delete_security_group(GroupId=instance_group), "InvalidGroup.NotFound"
    ))
    ec2.authorize_security_group_ingress(
        GroupId=instance_group,
        IpPermissions=[{"IpProtocol": "tcp", "FromPort": 80, "ToPort": 80,
                        "UserIdGroupPairs": [{"GroupId": balancer_group}]}],
    )
    # Registered after the groups, so it runs before them: the balancer's interfaces hold them.
    ctx.on_cleanup(lambda: _end_environment(ctx, eb, ec2, name, vpc_id))

    profile = f"{name}-host"
    _make_role(ctx, iam, profile, "ec2.amazonaws.com", [
        {"Effect": "Allow", "Action": ["elasticbeanstalk:PutInstanceStatistics"], "Resource": "*"},
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket", "s3:PutObject"],
         "Resource": ["arn:aws:s3:::elasticbeanstalk-*", "arn:aws:s3:::elasticbeanstalk-*/*"]},
    ])
    iam.create_instance_profile(
        InstanceProfileName=profile, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_instance_profile(InstanceProfileName=profile), "NoSuchEntity"
    ))
    iam.add_role_to_instance_profile(InstanceProfileName=profile, RoleName=profile)
    ctx.on_cleanup(_teardown(
        lambda: iam.remove_role_from_instance_profile(
            InstanceProfileName=profile, RoleName=profile
        ),
        "NoSuchEntity",
    ))
    operator = f"{name}-svc"
    _make_role(ctx, iam, operator, "elasticbeanstalk.amazonaws.com", [
        {"Effect": "Allow", "Resource": "*", "Action": [
            "autoscaling:DescribeAutoScalingGroups",
            "autoscaling:DescribeAutoScalingInstances",
            "cloudformation:DescribeStackResource",
            "cloudformation:DescribeStackResources",
            "ec2:DescribeInstanceStatus",
            "ec2:DescribeInstances",
            "elasticloadbalancing:DescribeInstanceHealth",
            "elasticloadbalancing:DescribeLoadBalancers",
            "elasticloadbalancing:DescribeTargetGroups",
            "elasticloadbalancing:DescribeTargetHealth",
        ]},
    ])

    platforms = [
        s for s in eb.list_available_solution_stacks()["SolutionStacks"]
        if s.startswith("64bit Amazon Linux 2023") and "running Python" in s
    ]
    assert platforms, "no Amazon Linux 2023 Python platform is offered"

    eb.create_application(ApplicationName=name, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(
        lambda: eb.delete_application(ApplicationName=name, TerminateEnvByForce=True)
    ))

    joined = ",".join(subnets)
    settings = [
        ("aws:elasticbeanstalk:environment", "EnvironmentType", "LoadBalanced"),
        ("aws:elasticbeanstalk:environment", "LoadBalancerType", "application"),
        ("aws:elasticbeanstalk:environment", "ServiceRole", operator),
        ("aws:elasticbeanstalk:healthreporting:system", "SystemType", "basic"),
        ("aws:elasticbeanstalk:managedactions", "ManagedActionsEnabled", "false"),
        ("aws:autoscaling:asg", "MinSize", "1"),
        ("aws:autoscaling:asg", "MaxSize", "1"),
        ("aws:autoscaling:launchconfiguration", "InstanceType", _TYPE),
        ("aws:autoscaling:launchconfiguration", "IamInstanceProfile", profile),
        ("aws:autoscaling:launchconfiguration", "DisableDefaultEC2SecurityGroup", "true"),
        ("aws:autoscaling:launchconfiguration", "SecurityGroups", instance_group),
        ("aws:elbv2:loadbalancer", "SecurityGroups", balancer_group),
        ("aws:elbv2:loadbalancer", "ManagedSecurityGroup", balancer_group),
        ("aws:ec2:vpc", "VPCId", vpc_id),
        ("aws:ec2:vpc", "Subnets", joined),
        ("aws:ec2:vpc", "ELBSubnets", joined),
        ("aws:ec2:vpc", "ELBScheme", "internal"),
        ("aws:ec2:vpc", "AssociatePublicIpAddress", "true"),
    ]
    options = [{"Namespace": ns, "OptionName": opt, "Value": val} for ns, opt, val in settings]
    # The new roles and instance profile reach the service a little after IAM returns.
    for attempt in range(1, 9):
        try:
            eb.create_environment(
                ApplicationName=name,
                EnvironmentName=name,
                SolutionStackName=platforms[0],
                OptionSettings=options,
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValue" or attempt == 8:
                raise
            time.sleep(min(2 ** attempt, 20))

    env = _until(
        lambda: _env(eb, name),
        lambda e: e is not None and e["Status"] in ("Ready", "Terminated"),
        "environment launch",
        1200,
        ctx,
    )
    assert env["Status"] == "Ready", f"the environment settled as {env['Status']!r}"

    resources = eb.describe_environment_resources(EnvironmentName=name)["EnvironmentResources"]
    balancers = [b["Name"] for b in resources["LoadBalancers"]]
    groups = [g["Name"] for g in resources["AutoScalingGroups"]]
    members = [i["Id"] for i in resources["Instances"]]
    assert len(balancers) == 1, f"the environment lists balancers {balancers!r}, expected one"
    assert len(groups) == 1, f"the environment lists Auto Scaling groups {groups!r}, expected one"
    assert len(members) == 1, f"a group of size 1 lists instances {members!r}"

    described = ec2.describe_instances(InstanceIds=members)["Reservations"]
    instance = described[0]["Instances"][0]
    instance_tags = {t["Key"]: t["Value"] for t in instance.get("Tags", [])}
    assert instance["State"]["Name"] == "running", (
        f"EC2 reports the environment's instance {instance['State']['Name']!r}"
    )
    assert instance["InstanceType"] == _TYPE, f"the instance type is {instance['InstanceType']!r}"
    assert instance["VpcId"] == vpc_id and instance["SubnetId"] in subnets, (
        f"the instance sits in subnet {instance['SubnetId']!r}, not one the environment configured"
    )
    assert instance_tags.get("aws:autoscaling:groupName") == groups[0], (
        f"the instance's group tag is {instance_tags.get('aws:autoscaling:groupName')!r}, "
        f"expected the environment's group {groups[0]!r}"
    )
    assert instance_tags.get("elasticbeanstalk:environment-name") == name, (
        f"the instance's environment tag is {instance_tags.get('elasticbeanstalk:environment-name')!r}"
    )
    assert [g["GroupId"] for g in instance["SecurityGroups"]] == [instance_group], (
        f"the instance carries groups {instance['SecurityGroups']!r}"
    )

    # An application balancer's interfaces are described "ELB app/<name>/<id>".
    balancer = balancers[0].split(":loadbalancer/", 1)[-1]
    interfaces = _until(
        lambda: [
            e for e in _balancer_interfaces(ec2, vpc_id) if e["Description"] == f"ELB {balancer}"
        ],
        lambda l: len(l) >= 2,
        "balancer interfaces in the VPC",
        300,
        ctx,
    )
    assert sorted({e["SubnetId"] for e in interfaces}) == sorted(subnets), (
        f"the balancer's interfaces sit in {sorted({e['SubnetId'] for e in interfaces})!r}"
    )
    public = [e["Association"]["PublicIp"] for e in interfaces if e.get("Association")]
    assert public == [], f"the internal balancer's interfaces carry public addresses {public!r}"
    assert all(
        [g["GroupId"] for g in e["Groups"]] == [balancer_group] for e in interfaces
    ), f"the balancer's interfaces carry groups {[e['Groups'] for e in interfaces]!r}"

    _end_environment(ctx, eb, ec2, name, vpc_id)
    final_state = _until(
        lambda: ec2.describe_instances(InstanceIds=members)["Reservations"][0]["Instances"][0][
            "State"
        ]["Name"],
        lambda s: s == "terminated",
        "instance termination",
        300,
        ctx,
    )
    assert final_state == "terminated", f"after termination the instance is {final_state!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
