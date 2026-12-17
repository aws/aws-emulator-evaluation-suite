"""shared-alb-rule-matches-environment-cname."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "shared-alb-rule-matches-environment-cname"
GROUP = "shared-load-balancer"
SERVICES = ["ec2", "elasticbeanstalk", "elbv2"]

_CIDR = "10.117.0.0/16"
_ENV_NS = "aws:elasticbeanstalk:environment"
_LAUNCH_NS = "aws:autoscaling:launchconfiguration"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; ``not_found`` codes mean gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll(read, finished, label, budget_s):
    """Read until ``finished(value)`` holds, backing off up to 20 s; raise when ``budget_s`` ends."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if finished(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{label}: not reached in {budget_s:.0f}s, last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


def _delete_in_vpc(ec2, vpc_id, delete, not_found):
    """Run ``delete`` once no network interface is left in the VPC, retrying a held dependency."""

    def run() -> None:
        _poll(
            lambda: ec2.describe_network_interfaces(
                Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]
            )["NetworkInterfaces"],
            lambda enis: not enis,
            "network interfaces releasing",
            420,
        )
        for attempt in range(8):
            try:
                delete()
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == not_found:
                    return
                if code != "DependencyViolation" or attempt == 7:
                    raise
                time.sleep(min(5 * 2**attempt, 40))

    return run


def _network(ctx, ec2, name):
    """A VPC with an internet route and two public subnets in zones offering t3.micro."""
    tagged = [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": CHECK}]
    vpc_id = ec2.create_vpc(
        CidrBlock=_CIDR, TagSpecifications=[{"ResourceType": "vpc", "Tags": tagged}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(
        _delete_in_vpc(ec2, vpc_id, lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound")
    )
    ec2.get_waiter("vpc_available").wait(
        VpcIds=[vpc_id], WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsHostnames={"Value": True})

    gateway = ec2.create_internet_gateway(
        TagSpecifications=[{"ResourceType": "internet-gateway", "Tags": tagged}]
    )["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(
        _teardown(
            lambda: ec2.delete_internet_gateway(InternetGatewayId=gateway),
            "InvalidInternetGatewayID.NotFound",
        )
    )
    ec2.attach_internet_gateway(InternetGatewayId=gateway, VpcId=vpc_id)
    ctx.on_cleanup(
        _teardown(
            lambda: ec2.detach_internet_gateway(InternetGatewayId=gateway, VpcId=vpc_id),
            "Gateway.NotAttached",
        )
    )

    table = ec2.create_route_table(
        VpcId=vpc_id, TagSpecifications=[{"ResourceType": "route-table", "Tags": tagged}]
    )["RouteTable"]["RouteTableId"]
    ctx.on_cleanup(
        _teardown(lambda: ec2.delete_route_table(RouteTableId=table), "InvalidRouteTableID.NotFound")
    )
    ec2.create_route(RouteTableId=table, DestinationCidrBlock="0.0.0.0/0", GatewayId=gateway)

    offering = ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": ["t3.micro"]}],
    )["InstanceTypeOfferings"]
    zones = sorted({o["Location"] for o in offering})
    assert len(zones) >= 2, f"t3.micro is offered in {len(zones)} zone(s); an ALB needs two"

    subnets = []
    for index, zone in enumerate(zones[:2]):
        subnet = ec2.create_subnet(
            VpcId=vpc_id,
            CidrBlock=f"10.117.{index + 10}.0/24",
            AvailabilityZone=zone,
            TagSpecifications=[{"ResourceType": "subnet", "Tags": tagged}],
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(
            _delete_in_vpc(
                ec2, vpc_id, lambda s=subnet: ec2.delete_subnet(SubnetId=s), "InvalidSubnetID.NotFound"
            )
        )
        link = ec2.associate_route_table(RouteTableId=table, SubnetId=subnet)["AssociationId"]
        ctx.on_cleanup(
            _teardown(
                lambda a=link: ec2.disassociate_route_table(AssociationId=a),
                "InvalidAssociationID.NotFound",
            )
        )
        subnets.append(subnet)
    return vpc_id, subnets


def _group(ctx, ec2, vpc_id, name, description):
    """A security group of the check's own VPC, deleted once the VPC's interfaces are gone."""
    group_id = ec2.create_security_group(
        GroupName=name,
        Description=description,
        VpcId=vpc_id,
        TagSpecifications=[
            {"ResourceType": "security-group", "Tags": [{"Key": "sim2real", "Value": CHECK}]}
        ],
    )["GroupId"]
    ctx.on_cleanup(
        _delete_in_vpc(
            ec2, vpc_id, lambda: ec2.delete_security_group(GroupId=group_id), "InvalidGroup.NotFound"
        )
    )
    return group_id


def _role(ctx, iam, name, service, actions):
    """A role ``service`` may assume, allowed only ``actions`` through one inline policy."""
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}
        ],
    }
    iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    allowed = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": actions, "Resource": "*"}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="allowed", PolicyDocument=json.dumps(allowed))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="allowed"), "NoSuchEntity")
    )


def _env(eb, name):
    found = eb.describe_environments(EnvironmentNames=[name], IncludeDeleted=True)["Environments"]
    return found[0] if found else None


def _terminate_env(eb, name):
    """Terminate the environment if it still runs, then wait for Terminated."""
    env = _env(eb, name)
    if env is None or env["Status"] == "Terminated":
        return
    if env["Status"] != "Terminating":
        eb.terminate_environment(EnvironmentName=name)
    _poll(
        lambda: _env(eb, name),
        lambda e: e is None or e["Status"] == "Terminated",
        "environment terminating",
        900,
    )


def _delete_alb(elbv2, arn):
    """Delete the load balancer and wait until it no longer describes."""
    try:
        elbv2.delete_load_balancer(LoadBalancerArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "LoadBalancerNotFound":
            raise
    elbv2.get_waiter("load_balancers_deleted").wait(
        LoadBalancerArns=[arn], WaiterConfig={"Delay": 2, "MaxAttempts": 200}
    )


def _custom_rules(elbv2, listener_arn):
    """The listener's rules other than its default."""
    rules = elbv2.describe_rules(ListenerArn=listener_arn)["Rules"]
    return [r for r in rules if not r["IsDefault"]]


@tags("axis:happy-path", "cap:c4", "plane:control")
def run(ctx) -> None:
    """An environment on a shared Application Load Balancer gets a listener rule matching its CNAME
    as host header and forwarding to its EC2 instance; terminating it removes that rule and keeps
    the load balancer.

    Reference: https://docs.aws.amazon.com/elasticbeanstalk/latest/dg/environments-cfg-alb-shared.html
    """
    ec2 = ctx.client("ec2")
    elbv2 = ctx.client("elbv2")
    eb = ctx.client("elasticbeanstalk")
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-ebs-")

    vpc_id, subnets = _network(ctx, ec2, name)
    alb_group = _group(ctx, ec2, vpc_id, f"{name}-lb", "sim2real internal load balancer")
    ec2.authorize_security_group_ingress(
        GroupId=alb_group,
        IpPermissions=[
            {"IpProtocol": "tcp", "FromPort": 80, "ToPort": 80, "IpRanges": [{"CidrIp": _CIDR}]}
        ],
    )
    instance_group = _group(ctx, ec2, vpc_id, f"{name}-app", "sim2real instances behind the lb")
    ec2.authorize_security_group_ingress(
        GroupId=instance_group,
        IpPermissions=[
            {
                "IpProtocol": "tcp",
                "FromPort": 80,
                "ToPort": 80,
                "UserIdGroupPairs": [{"GroupId": alb_group}],
            }
        ],
    )

    alb_arn = elbv2.create_load_balancer(
        Name=name,
        Subnets=subnets,
        SecurityGroups=[alb_group],
        Scheme="internal",
        Type="application",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["LoadBalancers"][0]["LoadBalancerArn"]
    ctx.on_cleanup(lambda: _delete_alb(elbv2, alb_arn))
    elb_prefix = f"arn:[^:]+:elasticloadbalancing:{re.escape(ctx.region)}:{ctx.account}:"
    assert re.fullmatch(rf"{elb_prefix}loadbalancer/app/{re.escape(name)}/[0-9a-f]+", alb_arn), (
        f"the load balancer ARN {alb_arn!r} is not an application load balancer ARN for {name!r}"
    )
    listener_arn = elbv2.create_listener(
        LoadBalancerArn=alb_arn,
        Protocol="HTTP",
        Port=80,
        DefaultActions=[
            {
                "Type": "fixed-response",
                "FixedResponseConfig": {"StatusCode": "404", "ContentType": "text/plain"},
            }
        ],
    )["Listeners"][0]["ListenerArn"]
    ctx.on_cleanup(
        _teardown(lambda: elbv2.delete_listener(ListenerArn=listener_arn), "ListenerNotFound")
    )
    assert re.fullmatch(
        rf"{elb_prefix}listener/app/{re.escape(name)}/[0-9a-f]+/[0-9a-f]+", listener_arn
    ), f"the listener ARN {listener_arn!r} is not a listener ARN on the load balancer {name!r}"
    elbv2.get_waiter("load_balancer_available").wait(
        LoadBalancerArns=[alb_arn], WaiterConfig={"Delay": 2, "MaxAttempts": 300}
    )
    assert _custom_rules(elbv2, listener_arn) == [], "a new listener already holds custom rules"

    profile = f"{name}-ec2"
    _role(
        ctx,
        iam,
        profile,
        "ec2.amazonaws.com",
        ["elasticbeanstalk:PutInstanceStatistics", "s3:GetObject", "s3:ListBucket"],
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
    service_role = f"{name}-svc"
    _role(
        ctx,
        iam,
        service_role,
        "elasticbeanstalk.amazonaws.com",
        [
            "autoscaling:DescribeAutoScalingGroups",
            "autoscaling:DescribeAutoScalingInstances",
            "cloudformation:DescribeStackResource",
            "cloudformation:DescribeStackResources",
            "ec2:DescribeInstanceStatus",
            "ec2:DescribeInstances",
            "elasticloadbalancing:DescribeTargetHealth",
        ],
    )

    stacks = [
        s
        for s in eb.list_available_solution_stacks()["SolutionStacks"]
        if "Amazon Linux 2023" in s and "running Python" in s
    ]
    assert stacks, "no Amazon Linux 2023 Python solution stack is offered"

    eb.create_application(ApplicationName=name, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: eb.delete_application(ApplicationName=name, TerminateEnvByForce=True))
    settings = [
        (_ENV_NS, "EnvironmentType", "LoadBalanced"),
        (_ENV_NS, "LoadBalancerType", "application"),
        (_ENV_NS, "LoadBalancerIsShared", "true"),
        (_ENV_NS, "ServiceRole", service_role),
        ("aws:elbv2:loadbalancer", "SharedLoadBalancer", alb_arn),
        ("aws:elasticbeanstalk:healthreporting:system", "SystemType", "basic"),
        ("aws:elasticbeanstalk:managedactions", "ManagedActionsEnabled", "false"),
        ("aws:autoscaling:asg", "MinSize", "1"),
        ("aws:autoscaling:asg", "MaxSize", "1"),
        (_LAUNCH_NS, "InstanceType", "t3.micro"),
        (_LAUNCH_NS, "IamInstanceProfile", profile),
        (_LAUNCH_NS, "DisableDefaultEC2SecurityGroup", "true"),
        (_LAUNCH_NS, "SecurityGroups", instance_group),
        ("aws:ec2:vpc", "VPCId", vpc_id),
        ("aws:ec2:vpc", "Subnets", ",".join(subnets)),
        ("aws:ec2:vpc", "ELBSubnets", ",".join(subnets)),
        ("aws:ec2:vpc", "AssociatePublicIpAddress", "true"),
    ]
    options = [{"Namespace": ns, "OptionName": opt, "Value": val} for ns, opt, val in settings]
    # A role or instance profile created moments ago may not be visible to the service yet.
    for attempt in range(8):
        try:
            eb.create_environment(
                ApplicationName=name,
                EnvironmentName=name,
                SolutionStackName=stacks[0],
                OptionSettings=options,
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValue" or attempt == 7:
                raise
            time.sleep(min(3 * 2**attempt, 30))
    ctx.on_cleanup(lambda: _terminate_env(eb, name))

    env = _poll(
        lambda: _env(eb, name),
        lambda e: e is not None and e["Status"] in ("Ready", "Terminated"),
        "environment launching",
        min(1200, max(60, (ctx.time_left() or 1800.0) - 900)),
    )
    assert env["Status"] == "Ready", f"the environment ended {env['Status']!r}, not Ready"
    cname = env["CNAME"]
    labels = cname.split(".")
    assert all(re.fullmatch(r"[a-z0-9]([a-z0-9-]*[a-z0-9])?", part) for part in labels) and (
        ctx.region in labels
    ), f"the environment's CNAME {cname!r} is not a DNS name carrying the Region label"
    assert cname.startswith(f"{name}.") or cname.startswith(f"{name}-"), (
        f"the environment's CNAME {cname!r} does not start with its name"
    )

    rules = _custom_rules(elbv2, listener_arn)
    assert len(rules) == 1, f"the shared listener holds {len(rules)} custom rules, expected 1"
    hosts = [c for c in rules[0]["Conditions"] if c["Field"] == "host-header"]
    assert len(hosts) == 1, f"the rule carries {len(hosts)} host-header conditions, expected 1"
    assert hosts[0]["HostHeaderConfig"]["Values"] == [cname], (
        f"the rule matches hosts {hosts[0]['HostHeaderConfig']['Values']!r}, "
        "expected only the environment's CNAME"
    )
    forwards = [a for a in rules[0]["Actions"] if a["Type"] == "forward"]
    assert len(forwards) == 1, f"the rule has actions {rules[0]['Actions']!r}, expected one forward"
    target_group = forwards[0]["TargetGroupArn"]
    assert re.fullmatch(rf"{elb_prefix}targetgroup/[A-Za-z0-9-]+/[0-9a-f]+", target_group), (
        f"the rule forwards to {target_group!r}, not a target group ARN in this account"
    )

    instances = eb.describe_environment_resources(EnvironmentName=name)["EnvironmentResources"][
        "Instances"
    ]
    assert len(instances) == 1, f"the environment lists {len(instances)} instances, expected 1"
    instance_id = instances[0]["Id"]
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", instance_id), (
        f"the environment's instance id {instance_id!r} is not an EC2 instance id"
    )
    targets = elbv2.describe_target_health(TargetGroupArn=target_group)[
        "TargetHealthDescriptions"
    ]
    assert [t["Target"]["Id"] for t in targets] == [instance_id], (
        f"the rule's target group holds {len(targets)} target(s), not only the environment's instance"
    )
    described = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]
    assert described["VpcId"] == vpc_id and described["SubnetId"] in subnets, (
        "the environment's instance runs outside the configured subnets"
    )
    assert [g["GroupId"] for g in described["SecurityGroups"]] == [instance_group], (
        f"the instance carries {len(described['SecurityGroups'])} group(s), expected only the configured one"
    )

    _terminate_env(eb, name)
    assert _custom_rules(elbv2, listener_arn) == [], (
        "the environment's listener rule is still on the shared listener after termination"
    )
    kept = elbv2.describe_load_balancers(LoadBalancerArns=[alb_arn])["LoadBalancers"]
    assert [lb["State"]["Code"] for lb in kept] == ["active"], (
        f"after termination the shared load balancer reads {[lb['State'] for lb in kept]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
