"""dedicated-alb-listeners-get-one-default-rule-to-default-process."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dedicated-alb-listeners-get-one-default-rule-to-default-process"
GROUP = "environment-load-balancer"
SERVICES = ["ec2", "elasticbeanstalk", "elbv2"]

_PROCESS = "aws:elasticbeanstalk:environment:process:default"
_EXTRA_LISTENER = 8080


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


def _wait_for(read, ok, what, budget_s):
    """Read until ``ok(value)``, pausing 2 s then up to 15 s; raise naming the last value."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: not reached within {budget_s:.0f}s, last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _vpc_with_two_public_subnets(ctx, ec2, name):
    """A VPC with an internet gateway route and two subnets in zones that offer t3.micro."""
    spec = lambda kind: [  # noqa: E731
        {"ResourceType": kind, "Tags": [{"Key": "Name", "Value": name},
                                        {"Key": "sim2real", "Value": CHECK}]}
    ]
    vpc_id = ec2.create_vpc(CidrBlock="10.64.0.0/16", TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    _wait_for(lambda: ec2.describe_vpcs(VpcIds=[vpc_id])["Vpcs"][0]["State"],
              lambda s: s == "available", "VPC available", 120)
    ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsHostnames={"Value": True})

    gateway = ec2.create_internet_gateway(TagSpecifications=spec("internet-gateway"))[
        "InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_internet_gateway(InternetGatewayId=gateway),
                             "InvalidInternetGatewayID.NotFound"))
    ec2.attach_internet_gateway(InternetGatewayId=gateway, VpcId=vpc_id)
    ctx.on_cleanup(_teardown(
        lambda: ec2.detach_internet_gateway(InternetGatewayId=gateway, VpcId=vpc_id),
        "Gateway.NotAttached", "InvalidInternetGatewayID.NotFound"))
    table = ec2.create_route_table(VpcId=vpc_id, TagSpecifications=spec("route-table"))[
        "RouteTable"]["RouteTableId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_route_table(RouteTableId=table),
                             "InvalidRouteTableID.NotFound"))
    ec2.create_route(RouteTableId=table, DestinationCidrBlock="0.0.0.0/0", GatewayId=gateway)

    offering = {
        o["Location"] for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": ["t3.micro"]}],
        )["InstanceTypeOfferings"]
    }
    usable = sorted(
        z["ZoneName"] for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offering
    )
    assert len(usable) >= 2, f"only {usable!r} are available zones offering t3.micro"
    subnet_ids = []
    for index, zone in enumerate(usable[:2]):
        subnet_id = ec2.create_subnet(
            VpcId=vpc_id, CidrBlock=f"10.64.{index + 1}.0/24", AvailabilityZone=zone,
            TagSpecifications=spec("subnet"),
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(_teardown(lambda s=subnet_id: ec2.delete_subnet(SubnetId=s),
                                 "InvalidSubnetID.NotFound"))
        association = ec2.associate_route_table(RouteTableId=table, SubnetId=subnet_id)[
            "AssociationId"]
        ctx.on_cleanup(_teardown(
            lambda a=association: ec2.disassociate_route_table(AssociationId=a),
            "InvalidAssociationID.NotFound"))
        subnet_ids.append(subnet_id)
    return vpc_id, subnet_ids


def _role(ctx, iam, name, service, actions, resources):
    """A role ``service`` may assume, with one inline statement allowing ``actions``."""
    iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": service},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=name, PolicyName="scoped",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": actions, "Resource": resources}]}),
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="scoped"),
                             "NoSuchEntity"))


def _env(eb, name):
    found = eb.describe_environments(EnvironmentNames=[name], IncludeDeleted=True)["Environments"]
    return found[0] if found else None


def _terminate_and_drain(eb, ec2, name, vpc_id, budget_s):
    """Terminate the environment, wait for Terminated, then for its interfaces to leave the VPC."""
    env = _env(eb, name)
    if env is not None and env["Status"] not in ("Terminating", "Terminated"):
        eb.terminate_environment(EnvironmentName=name)
    _wait_for(lambda: _env(eb, name), lambda e: e is None or e["Status"] == "Terminated",
              f"environment {name} terminated", budget_s)
    _wait_for(
        lambda: ec2.describe_network_interfaces(
            Filters=[{"Name": "vpc-id", "Values": [vpc_id]}])["NetworkInterfaces"],
        lambda enis: not enis, "the environment's interfaces released", budget_s)
    _wait_for(
        lambda: [g["GroupName"] for g in ec2.describe_security_groups(
            Filters=[{"Name": "vpc-id", "Values": [vpc_id]}])["SecurityGroups"]
            if g["GroupName"] != "default"],
        lambda groups: not groups, "the environment's security groups deleted", budget_s)


def _forward_targets(action):
    """The target group ARNs one forward action sends to, in either of its two forms."""
    if action.get("ForwardConfig"):
        return sorted(t["TargetGroupArn"] for t in action["ForwardConfig"]["TargetGroups"])
    return [action["TargetGroupArn"]]


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A load-balanced environment's dedicated Application Load Balancer gives every listener one
    rule, the default, forwarding to the default process's target group, which holds the instance.

    Reference: https://docs.aws.amazon.com/elasticbeanstalk/latest/dg/environments-cfg-alb.html
    """
    eb = ctx.client("elasticbeanstalk")
    ec2 = ctx.client("ec2")
    elbv2 = ctx.client("elbv2")
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-")
    left = ctx.time_left()
    left = 1800.0 if left is None else left

    vpc_id, subnet_ids = _vpc_with_two_public_subnets(ctx, ec2, name)

    profile = f"{name}-ec2"
    _role(ctx, iam, profile, "ec2.amazonaws.com",
          ["s3:Get*", "s3:List*", "s3:PutObject", "elasticbeanstalk:PutInstanceStatistics"],
          ["arn:aws:s3:::elasticbeanstalk-*", "arn:aws:s3:::elasticbeanstalk-*/*",
           f"arn:aws:elasticbeanstalk:{ctx.region}:{ctx.account}:*"])
    iam.create_instance_profile(InstanceProfileName=profile,
                                Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_instance_profile(InstanceProfileName=profile),
                             "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=profile, RoleName=profile)
    ctx.on_cleanup(_teardown(
        lambda: iam.remove_role_from_instance_profile(InstanceProfileName=profile,
                                                      RoleName=profile), "NoSuchEntity"))
    service_role = f"{name}-svc"
    _role(ctx, iam, service_role, "elasticbeanstalk.amazonaws.com",
          ["ec2:DescribeInstances", "ec2:DescribeInstanceStatus",
           "autoscaling:DescribeAutoScalingGroups", "autoscaling:DescribeAutoScalingInstances",
           "elasticloadbalancing:DescribeTargetHealth", "elasticloadbalancing:DescribeTargetGroups",
           "elasticloadbalancing:DescribeLoadBalancers",
           "cloudformation:DescribeStackResource", "cloudformation:DescribeStackResources"],
          "*")

    stacks = [s for s in eb.list_available_solution_stacks()["SolutionStacks"]
              if "Amazon Linux 2023" in s and "running Python" in s]
    assert stacks, "no Amazon Linux 2023 Python solution stack is offered"

    eb.create_application(ApplicationName=name, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(
        lambda: eb.delete_application(ApplicationName=name, TerminateEnvByForce=True),
        "InvalidParameterValue"))

    subnets = ",".join(subnet_ids)
    settings = [
        ("aws:elasticbeanstalk:environment", "EnvironmentType", "LoadBalanced"),
        ("aws:elasticbeanstalk:environment", "LoadBalancerType", "application"),
        ("aws:elasticbeanstalk:environment", "ServiceRole", service_role),
        ("aws:elasticbeanstalk:healthreporting:system", "SystemType", "basic"),
        ("aws:elasticbeanstalk:managedactions", "ManagedActionsEnabled", "false"),
        ("aws:autoscaling:asg", "MinSize", "1"),
        ("aws:autoscaling:asg", "MaxSize", "1"),
        ("aws:ec2:instances", "InstanceTypes", "t3.micro"),
        ("aws:autoscaling:launchconfiguration", "IamInstanceProfile", profile),
        ("aws:ec2:vpc", "VPCId", vpc_id),
        ("aws:ec2:vpc", "Subnets", subnets),
        ("aws:ec2:vpc", "ELBSubnets", subnets),
        ("aws:ec2:vpc", "ELBScheme", "internal"),
        ("aws:ec2:vpc", "AssociatePublicIpAddress", "true"),
        (f"aws:elbv2:listener:{_EXTRA_LISTENER}", "Protocol", "HTTP"),
        (f"aws:elbv2:listener:{_EXTRA_LISTENER}", "DefaultProcess", "default"),
    ]
    options = [{"Namespace": n, "OptionName": o, "Value": v} for n, o, v in settings]
    # New roles and the instance profile can read as unknown until IAM propagates them.
    for attempt in range(8):
        try:
            eb.create_environment(ApplicationName=name, EnvironmentName=name,
                                  SolutionStackName=stacks[0], OptionSettings=options,
                                  Tags=[{"Key": "sim2real", "Value": CHECK}])
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValue" or attempt == 7:
                raise
            time.sleep(min(2 * 2**attempt, 20))
    ctx.on_cleanup(lambda: _terminate_and_drain(eb, ec2, name, vpc_id, 900))

    env = _wait_for(lambda: _env(eb, name),
                    lambda e: e is not None and e["Status"] in ("Ready", "Terminated"),
                    f"environment {name} launched", max(120.0, min(1000.0, left - 700)))
    assert env["Status"] == "Ready", f"the environment ended {env['Status']!r}"

    resources = eb.describe_environment_resources(EnvironmentName=name)["EnvironmentResources"]
    assert len(resources["LoadBalancers"]) == 1 and len(resources["Instances"]) == 1, (
        f"the environment lists {len(resources['LoadBalancers'])} load balancers and "
        f"{len(resources['Instances'])} instances, expected one of each"
    )
    lb_arn = resources["LoadBalancers"][0]["Name"]
    instance_id = resources["Instances"][0]["Id"]
    balancers = elbv2.describe_load_balancers(LoadBalancerArns=[lb_arn])["LoadBalancers"]
    assert [(b["Type"], b["Scheme"], b["VpcId"] == vpc_id) for b in balancers] == [
        ("application", "internal", True)
    ], f"the environment's balancer reads {[(b['Type'], b['Scheme']) for b in balancers]!r}"

    configured = eb.describe_configuration_settings(ApplicationName=name, EnvironmentName=name)[
        "ConfigurationSettings"][0]["OptionSettings"]
    process = {o["OptionName"]: o.get("Value") for o in configured if o["Namespace"] == _PROCESS}
    assert process.get("Port") and process.get("Protocol") == "HTTP", (
        f"the default process settings read {process!r}"
    )

    listeners = elbv2.describe_listeners(LoadBalancerArn=lb_arn)["Listeners"]
    ports = sorted(listener["Port"] for listener in listeners)
    assert ports == [80, _EXTRA_LISTENER], f"the balancer listens on {ports!r}"
    forwarded = set()
    for listener in listeners:
        rules = elbv2.describe_rules(ListenerArn=listener["ListenerArn"])["Rules"]
        shape = [(r["IsDefault"], r["Priority"], [a["Type"] for a in r["Actions"]]) for r in rules]
        assert shape == [(True, "default", ["forward"])], (
            f"listener {listener['Port']} has rules {shape!r}, expected only a default forward"
        )
        targets = _forward_targets(rules[0]["Actions"][0])
        assert len(targets) == 1, f"listener {listener['Port']} forwards to {len(targets)} groups"
        forwarded.add(targets[0])
    assert len(forwarded) == 1, f"the two listeners forward to {len(forwarded)} target groups"
    group_arn = forwarded.pop()

    group = elbv2.describe_target_groups(TargetGroupArns=[group_arn])["TargetGroups"][0]
    assert (group["Port"], group["Protocol"], group["VpcId"] == vpc_id) == (
        int(process["Port"]), "HTTP", True
    ), f"the forwarded group reads port {group['Port']!r} protocol {group['Protocol']!r}"
    registered = _wait_for(
        lambda: sorted(d["Target"]["Id"] for d in elbv2.describe_target_health(
            TargetGroupArn=group_arn)["TargetHealthDescriptions"]),
        lambda ids: ids == [instance_id], "the instance registered in the default group", 300)
    assert registered == [instance_id], f"the default group holds {len(registered)} targets"

    # Terminating takes minutes; finish it here so the remaining teardown stays short.
    _terminate_and_drain(eb, ec2, name, vpc_id, max(120.0, min(900.0, left - 300)))
    try:
        elbv2.describe_load_balancers(LoadBalancerArns=[lb_arn])
        after = None
    except ClientError as exc:
        after = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
    assert after == ("LoadBalancerNotFound", "One or more load balancers not found"), (
        f"the terminated environment's balancer reads {after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
