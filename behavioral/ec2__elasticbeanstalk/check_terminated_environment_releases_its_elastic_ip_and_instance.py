"""terminated-environment-releases-its-elastic-ip-and-instance."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "terminated-environment-releases-its-elastic-ip-and-instance"
GROUP = "environment-termination"
SERVICES = ["ec2", "elasticbeanstalk"]

_MON = "aws:elasticbeanstalk:monitoring"
_AUTO_TERMINATE = "Automatically Terminate Unhealthy Instances"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises.

    Only the resource's own ``not_found`` codes mean it is gone.
    """

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(call):
    """The (code, message) a call is refused with; raises if the call succeeds."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call answered {result!r}")


def _answer(call):
    """A refused call's (code, message), or the response of one that succeeds."""
    try:
        return call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]


def _wait_for(read, finished, label, budget_s):
    """Read until ``finished(value)``; pauses start at 2 s and double up to 15 s."""
    stop = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if finished(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{label}: not reached in {budget_s:.0f}s, last read {value!r}")
        time.sleep(pause)
        pause = min(15.0, pause * 2)


def _trusted_role(ctx, iam, role_name, service, actions):
    """A role ``service`` may assume, carrying one inline Allow of ``actions`` on any resource."""
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}
        ],
    }
    iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    permissions = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": actions, "Resource": "*"}],
    }
    iam.put_role_policy(
        RoleName=role_name, PolicyName="permissions", PolicyDocument=json.dumps(permissions)
    )
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="permissions"),
            "NoSuchEntity",
        )
    )


def _public_subnet(ctx, ec2, label):
    """A VPC whose single subnet routes to an internet gateway, in a zone offering t3.micro."""
    marks = [{"Key": "Name", "Value": label}, {"Key": "sim2real", "Value": CHECK}]
    vpc = ec2.create_vpc(
        CidrBlock="10.61.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": marks}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    ec2.get_waiter("vpc_available").wait(
        VpcIds=[vpc], WaiterConfig={"Delay": 1, "MaxAttempts": 90}
    )
    ec2.modify_vpc_attribute(VpcId=vpc, EnableDnsHostnames={"Value": True})

    # The environment's own instance group admits ports 22 and 80 from anywhere; this subnet
    # list refuses both inbound, so nothing on the instance is reachable from the internet.
    acl = ec2.create_network_acl(
        VpcId=vpc, TagSpecifications=[{"ResourceType": "network-acl", "Tags": marks}]
    )["NetworkAcl"]["NetworkAclId"]
    ctx.on_cleanup(
        _teardown(lambda: ec2.delete_network_acl(NetworkAclId=acl), "InvalidNetworkAclID.NotFound")
    )
    for number, port in ((100, 22), (110, 80)):
        ec2.create_network_acl_entry(
            NetworkAclId=acl,
            RuleNumber=number,
            Protocol="6",
            RuleAction="deny",
            Egress=False,
            CidrBlock="0.0.0.0/0",
            PortRange={"From": port, "To": port},
        )
    for egress in (False, True):
        ec2.create_network_acl_entry(
            NetworkAclId=acl,
            RuleNumber=200,
            Protocol="-1",
            RuleAction="allow",
            Egress=egress,
            CidrBlock="0.0.0.0/0",
        )

    gateway = ec2.create_internet_gateway(
        TagSpecifications=[{"ResourceType": "internet-gateway", "Tags": marks}]
    )["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(
        _teardown(
            lambda: ec2.delete_internet_gateway(InternetGatewayId=gateway),
            "InvalidInternetGatewayID.NotFound",
        )
    )
    ec2.attach_internet_gateway(InternetGatewayId=gateway, VpcId=vpc)
    ctx.on_cleanup(
        _teardown(
            lambda: ec2.detach_internet_gateway(InternetGatewayId=gateway, VpcId=vpc),
            "Gateway.NotAttached",
            "InvalidInternetGatewayID.NotFound",
        )
    )

    offering_zones = {
        row["Location"]
        for row in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": ["t3.micro"]}],
        )["InstanceTypeOfferings"]
    }
    usable = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offering_zones
    )
    assert usable, f"no available zone offers t3.micro: offerings {sorted(offering_zones)!r}"
    subnet = ec2.create_subnet(
        VpcId=vpc,
        CidrBlock="10.61.4.0/24",
        AvailabilityZone=usable[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": marks}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound"))
    current = ec2.describe_network_acls(
        Filters=[{"Name": "association.subnet-id", "Values": [subnet]}]
    )["NetworkAcls"]
    held = [a for n in current for a in n["Associations"] if a["SubnetId"] == subnet]
    assert len(held) == 1, f"the new subnet holds network ACL associations {held!r}"
    ec2.replace_network_acl_association(
        AssociationId=held[0]["NetworkAclAssociationId"], NetworkAclId=acl
    )

    table = ec2.create_route_table(
        VpcId=vpc, TagSpecifications=[{"ResourceType": "route-table", "Tags": marks}]
    )["RouteTable"]["RouteTableId"]
    ctx.on_cleanup(
        _teardown(lambda: ec2.delete_route_table(RouteTableId=table), "InvalidRouteTableID.NotFound")
    )
    ec2.create_route(RouteTableId=table, DestinationCidrBlock="0.0.0.0/0", GatewayId=gateway)
    link = ec2.associate_route_table(RouteTableId=table, SubnetId=subnet)["AssociationId"]
    ctx.on_cleanup(
        _teardown(
            lambda: ec2.disassociate_route_table(AssociationId=link),
            "InvalidAssociationID.NotFound",
        )
    )
    fence = ec2.create_security_group(
        GroupName=f"{label}-fence",
        Description="sim2real instance group with no ingress",
        VpcId=vpc,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": marks}],
    )["GroupId"]
    ctx.on_cleanup(
        _teardown(lambda: ec2.delete_security_group(GroupId=fence), "InvalidGroup.NotFound")
    )
    return vpc, subnet, fence


def _env_status(eb, env_name):
    rows = eb.describe_environments(EnvironmentNames=[env_name], IncludeDeleted=True)[
        "Environments"
    ]
    return rows[0]["Status"] if rows else None


def _terminate_and_wait(eb, env_name):
    """Terminate the environment if it still runs, then read until it is Terminated."""
    status = _env_status(eb, env_name)
    if status in (None, "Terminated"):
        return
    if status != "Terminating":
        eb.terminate_environment(EnvironmentName=env_name)
    _wait_for(
        lambda: _env_status(eb, env_name),
        lambda s: s in (None, "Terminated"),
        f"environment {env_name} terminating",
        900,
    )


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Terminating a single-instance environment ends its instance, releases its Elastic IP and
    deletes the group it created but not the group it was given; by default it deploys
    Automatically Terminate Unhealthy Instances as true.

    Reference: https://docs.aws.amazon.com/elasticbeanstalk/latest/dg/using-features.terminating.html
    Reference: https://docs.aws.amazon.com/elasticbeanstalk/latest/dg/using-features.managing.ec2.instances.sg.html
    Reference: https://docs.aws.amazon.com/elasticbeanstalk/latest/dg/command-options-general.html
    """
    eb = ctx.client("elasticbeanstalk")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    env_name = ctx.unique_name("sim2real-ebtrm-")

    vpc, subnet, fence = _public_subnet(ctx, ec2, env_name)

    profile = f"{env_name}-node"
    _trusted_role(
        ctx, iam, profile, "ec2.amazonaws.com", ["elasticbeanstalk:PutInstanceStatistics"]
    )
    iam.create_instance_profile(
        InstanceProfileName=profile, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_instance_profile(InstanceProfileName=profile), "NoSuchEntity")
    )
    iam.add_role_to_instance_profile(InstanceProfileName=profile, RoleName=profile)
    ctx.on_cleanup(
        _teardown(
            lambda: iam.remove_role_from_instance_profile(
                InstanceProfileName=profile, RoleName=profile
            ),
            "NoSuchEntity",
        )
    )
    operator = f"{env_name}-ops"
    _trusted_role(
        ctx,
        iam,
        operator,
        "elasticbeanstalk.amazonaws.com",
        [
            "ec2:DescribeInstances",
            "ec2:DescribeInstanceStatus",
            "autoscaling:DescribeAutoScalingGroups",
            "autoscaling:DescribeAutoScalingInstances",
            "cloudformation:DescribeStackResources",
            "cloudformation:DescribeStackResource",
        ],
    )

    python_stacks = [
        s
        for s in eb.list_available_solution_stacks()["SolutionStacks"]
        if s.startswith("64bit Amazon Linux 2023") and " running Python " in s
    ]
    assert python_stacks, "the solution stack list holds no Amazon Linux 2023 Python platform"

    eb.create_application(ApplicationName=env_name, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(
        _teardown(
            lambda: eb.delete_application(ApplicationName=env_name, TerminateEnvByForce=True),
            "InvalidParameterValue",
        )
    )

    settings = [
        ("aws:elasticbeanstalk:environment", "EnvironmentType", "SingleInstance"),
        ("aws:elasticbeanstalk:environment", "ServiceRole", operator),
        ("aws:elasticbeanstalk:healthreporting:system", "SystemType", "basic"),
        ("aws:elasticbeanstalk:managedactions", "ManagedActionsEnabled", "false"),
        ("aws:autoscaling:launchconfiguration", "InstanceType", "t3.micro"),
        ("aws:autoscaling:launchconfiguration", "IamInstanceProfile", profile),
        ("aws:autoscaling:launchconfiguration", "SecurityGroups", fence),
        ("aws:ec2:vpc", "VPCId", vpc),
        ("aws:ec2:vpc", "Subnets", subnet),
    ]
    option_settings = [
        {"Namespace": ns, "OptionName": opt, "Value": val} for ns, opt, val in settings
    ]
    # A just-created instance profile and role become visible to the service after a delay.
    for attempt in range(1, 9):
        try:
            eb.create_environment(
                ApplicationName=env_name,
                EnvironmentName=env_name,
                SolutionStackName=python_stacks[0],
                OptionSettings=option_settings,
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValue" or attempt == 8:
                raise
            time.sleep(min(20, 2 * attempt))
    ctx.on_cleanup(lambda: _terminate_and_wait(eb, env_name))

    status = _wait_for(
        lambda: _env_status(eb, env_name),
        lambda s: s in ("Ready", "Terminated"),
        f"environment {env_name} launching",
        1000,
    )
    assert status == "Ready", f"the environment settled as {status!r}, not Ready"

    deployed = [
        c
        for c in eb.describe_configuration_settings(
            ApplicationName=env_name, EnvironmentName=env_name
        )["ConfigurationSettings"]
        if c.get("DeploymentStatus") == "deployed"
    ]
    assert len(deployed) == 1, f"expected one deployed configuration, found {len(deployed)}"
    auto_terminate = [
        o.get("Value")
        for o in deployed[0]["OptionSettings"]
        if o["Namespace"] == _MON and o["OptionName"] == _AUTO_TERMINATE
    ]
    assert auto_terminate == ["true"], (
        f"{_MON} {_AUTO_TERMINATE} deployed as {auto_terminate!r}, expected ['true']"
    )

    listed = eb.describe_environment_resources(EnvironmentName=env_name)["EnvironmentResources"]
    instance_ids = [i["Id"] for i in listed["Instances"]]
    assert len(instance_ids) == 1, f"a single-instance environment lists {instance_ids!r}"
    instance_id = instance_ids[0]
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", instance_id), f"instance id shape: {instance_id!r}"

    instance = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]
    assert instance["State"]["Name"] == "running", f"instance state {instance['State']!r}"
    assert instance["SubnetId"] == subnet, "the instance is not in the configured subnet"
    public_ip = instance.get("PublicIpAddress")
    assert public_ip, f"the running instance has no public address: {instance.get('NetworkInterfaces')!r}"

    bound = ec2.describe_addresses(Filters=[{"Name": "instance-id", "Values": [instance_id]}])[
        "Addresses"
    ]
    assert [a.get("PublicIp") for a in bound] == [public_ip], (
        f"Elastic IPs bound to the instance: {[a.get('PublicIp') for a in bound]!r}, "
        f"the instance's public address is {public_ip!r}"
    )
    allocation = bound[0]["AllocationId"]
    assert re.fullmatch(r"eipalloc-[0-9a-f]{8,17}", allocation), f"allocation id {allocation!r}"
    assert bound[0].get("Domain") == "vpc", f"the address domain is {bound[0].get('Domain')!r}"

    group_ids = [g["GroupId"] for g in instance["SecurityGroups"]]
    created = [g for g in group_ids if g != fence]
    assert fence in group_ids and len(created) == 1, (
        f"the instance carries groups {instance['SecurityGroups']!r}, expected the given group "
        "and one the environment created"
    )
    env_group = created[0]

    def _drop_env_group() -> None:
        _terminate_and_wait(eb, env_name)
        _teardown(lambda: ec2.delete_security_group(GroupId=env_group), "InvalidGroup.NotFound")()

    ctx.on_cleanup(_drop_env_group)
    described = ec2.describe_security_groups(GroupIds=[env_group])["SecurityGroups"][0]
    assert described["VpcId"] == vpc, f"the environment's group is in {described['VpcId']!r}"
    marks = {t["Key"]: t["Value"] for t in described.get("Tags", [])}
    assert marks.get("elasticbeanstalk:environment-name") == env_name, (
        f"the group the environment added carries tags {marks!r}"
    )

    _terminate_and_wait(eb, env_name)

    final_state = _wait_for(
        lambda: ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][
            0
        ]["State"]["Name"],
        lambda s: s == "terminated",
        "the environment's instance terminating",
        300,
    )
    assert final_state == "terminated", f"the instance ended {final_state!r}"

    _wait_for(
        lambda: _answer(lambda: ec2.describe_addresses(AllocationIds=[allocation])),
        lambda r: isinstance(r, tuple),
        "the Elastic IP being released",
        300,
    )
    released = _refused(lambda: ec2.describe_addresses(AllocationIds=[allocation]))
    expected = ("InvalidAllocationID.NotFound", f"The allocation ID '{allocation}' does not exist")
    assert released == expected, (
        f"reading the environment's Elastic IP after termination answered {released!r}"
    )

    _wait_for(
        lambda: _answer(lambda: ec2.describe_security_groups(GroupIds=[env_group])),
        lambda r: isinstance(r, tuple),
        "the environment's own group being deleted",
        300,
    )
    gone = _refused(lambda: ec2.describe_security_groups(GroupIds=[env_group]))
    want = ("InvalidGroup.NotFound", f"The security group '{env_group}' does not exist")
    assert gone == want, (
        f"reading the group the environment created after termination answered {gone!r}"
    )

    kept = ec2.describe_security_groups(GroupIds=[fence])["SecurityGroups"]
    assert [g["GroupId"] for g in kept] == [fence], (
        f"the group the environment was given but did not create reads as {kept!r} after termination"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
