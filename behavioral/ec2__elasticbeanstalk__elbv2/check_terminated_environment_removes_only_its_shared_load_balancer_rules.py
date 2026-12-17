"""terminated-environment-removes-only-its-shared-load-balancer-rules."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "terminated-environment-removes-only-its-shared-load-balancer-rules"
GROUP = "shared-load-balancer"
SERVICES = ["ec2", "elasticbeanstalk", "elbv2"]

_LAUNCH_NS = "aws:autoscaling:launchconfiguration"
_ENV_NS = "aws:elasticbeanstalk:environment"
_TYPE = "t3.micro"
_STACK_RE = re.compile(r"64bit Amazon Linux 2023 v[\d.]+ running Python 3\.\d+")


def _teardown(undo, *not_found: str):
    """Run ``undo()``; swallow only the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(read, ready, label, limit_s):
    """Re-read until ``ready`` holds, pausing 2 s growing to 15 s; raise naming the last read."""
    stop = time.monotonic() + limit_s
    pause = 2.0
    while True:
        seen = read()
        if ready(seen):
            return seen
        if time.monotonic() >= stop:
            raise AssertionError(f"{label}: not reached in {limit_s:.0f}s, last read {seen!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _vpc(ctx, ec2, label):
    """An IGW-routed VPC with public subnets in two zones offering the instance type."""
    marks = [{"Key": "Name", "Value": label}, {"Key": "sim2real", "Value": CHECK}]

    def spec(kind):
        return [{"ResourceType": kind, "Tags": marks}]

    vpc = ec2.create_vpc(CidrBlock="10.64.0.0/16", TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc), f"the created VPC id has the shape {vpc!r}"
    ec2.get_waiter("vpc_available").wait(VpcIds=[vpc], WaiterConfig={"Delay": 1, "MaxAttempts": 90})
    ec2.modify_vpc_attribute(VpcId=vpc, EnableDnsHostnames={"Value": True})
    gw = ec2.create_internet_gateway(TagSpecifications=spec("internet-gateway"))[
        "InternetGateway"
    ]["InternetGatewayId"]
    ctx.on_cleanup(
        _teardown(lambda: ec2.delete_internet_gateway(InternetGatewayId=gw),
                  "InvalidInternetGatewayID.NotFound")
    )
    ec2.attach_internet_gateway(InternetGatewayId=gw, VpcId=vpc)
    ctx.on_cleanup(
        _teardown(lambda: ec2.detach_internet_gateway(InternetGatewayId=gw, VpcId=vpc),
                  "Gateway.NotAttached", "InvalidInternetGatewayID.NotFound")
    )
    table = ec2.create_route_table(VpcId=vpc, TagSpecifications=spec("route-table"))[
        "RouteTable"
    ]["RouteTableId"]
    ctx.on_cleanup(
        _teardown(lambda: ec2.delete_route_table(RouteTableId=table), "InvalidRouteTableID.NotFound")
    )
    ec2.create_route(RouteTableId=table, DestinationCidrBlock="0.0.0.0/0", GatewayId=gw)

    pages = ec2.get_paginator("describe_instance_type_offerings").paginate(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}],
    )
    offered = {o["Location"] for p in pages for o in p["InstanceTypeOfferings"]}
    up = {
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]},
                     {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    }
    zones = sorted(up & offered)
    assert len(zones) >= 2, f"fewer than two available zones offer {_TYPE!r}: {zones!r}"
    subnets = []
    for index, zone in enumerate(zones[:2]):
        subnet = ec2.create_subnet(
            VpcId=vpc, CidrBlock=f"10.64.{16 + index}.0/24", AvailabilityZone=zone,
            TagSpecifications=spec("subnet"),
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(_teardown(lambda s=subnet: ec2.delete_subnet(SubnetId=s),
                                 "InvalidSubnetID.NotFound"))
        assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet), (
            f"a created subnet id has the shape {subnet!r}"
        )
        link = ec2.associate_route_table(RouteTableId=table, SubnetId=subnet)["AssociationId"]
        ctx.on_cleanup(
            _teardown(lambda a=link: ec2.disassociate_route_table(AssociationId=a),
                      "InvalidAssociationID.NotFound")
        )
        subnets.append(subnet)
    # The load balancer is internal and its group admits nothing; only its own rules are graded.
    lb_group = ec2.create_security_group(
        GroupName=f"{label}-lb", Description="sim2real shared load balancer, no ingress",
        VpcId=vpc, TagSpecifications=spec("security-group"),
    )["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=lb_group),
                             "InvalidGroup.NotFound"))
    assert re.fullmatch(r"sg-[0-9a-f]{8,17}", lb_group), f"the created group id has the shape {lb_group!r}"
    return vpc, subnets, lb_group


def _drop_load_balancer(elbv2, ec2, lb_arn, vpc):
    """Delete the load balancer and wait until its network interfaces have left the VPC."""
    try:
        elbv2.delete_load_balancer(LoadBalancerArn=lb_arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "LoadBalancerNotFound":
            raise
    elbv2.get_waiter("load_balancers_deleted").wait(
        LoadBalancerArns=[lb_arn], WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    _until(lambda: [n["NetworkInterfaceId"] for n in ec2.describe_network_interfaces(
                Filters=[{"Name": "vpc-id", "Values": [vpc]}])["NetworkInterfaces"]],
           lambda left: left == [], "the load balancer's interfaces leaving the VPC", 600)


def _rules(elbv2, listener_arn):
    pages = elbv2.get_paginator("describe_rules").paginate(ListenerArn=listener_arn)
    return [r for p in pages for r in p["Rules"]]


def _lb_target_groups(elbv2, lb_arn):
    pages = elbv2.get_paginator("describe_target_groups").paginate(LoadBalancerArn=lb_arn)
    return sorted(t["TargetGroupArn"] for p in pages for t in p["TargetGroups"])


def _service_roles(ctx, iam, label):
    """The instance profile and the service role the environment runs with, inline policies only."""
    created = {}
    for suffix, principal, actions, resources in (
        ("node", "ec2.amazonaws.com",
         ["s3:GetObject", "s3:ListBucket", "s3:PutObject", "elasticbeanstalk:PutInstanceStatistics"],
         ["arn:aws:s3:::elasticbeanstalk-*", "arn:aws:s3:::elasticbeanstalk-*/*",
          f"arn:aws:elasticbeanstalk:{ctx.region}:{ctx.account}:*"]),
        ("ebsvc", "elasticbeanstalk.amazonaws.com",
         ["ec2:DescribeInstances", "ec2:DescribeInstanceStatus",
          "autoscaling:DescribeAutoScalingGroups", "autoscaling:DescribeAutoScalingInstances",
          "cloudformation:DescribeStackResource", "cloudformation:DescribeStackResources"],
         ["*"]),
    ):
        role = f"{label}-{suffix}"
        iam.create_role(
            RoleName=role,
            AssumeRolePolicyDocument=json.dumps({
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                               "Principal": {"Service": principal}}],
            }),
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )
        ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
        iam.put_role_policy(
            RoleName=role, PolicyName="environment",
            PolicyDocument=json.dumps({
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Action": actions, "Resource": resources}],
            }),
        )
        ctx.on_cleanup(
            _teardown(lambda r=role: iam.delete_role_policy(RoleName=r, PolicyName="environment"),
                      "NoSuchEntity")
        )
        created[suffix] = role
    profile = created["node"]
    iam.create_instance_profile(InstanceProfileName=profile, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_instance_profile(InstanceProfileName=profile), "NoSuchEntity")
    )
    iam.add_role_to_instance_profile(InstanceProfileName=profile, RoleName=profile)
    ctx.on_cleanup(
        _teardown(lambda: iam.remove_role_from_instance_profile(
            InstanceProfileName=profile, RoleName=profile), "NoSuchEntity")
    )
    return profile, created["ebsvc"]


def _describe(eb, env_name):
    found = eb.describe_environments(EnvironmentNames=[env_name], IncludeDeleted=False)["Environments"]
    return found[0] if found else None


def _end(eb, env_name):
    """Terminate the environment if it still exists and wait until it is gone."""
    env = _describe(eb, env_name)
    if env is None or env["Status"] == "Terminated":
        return
    if env["Status"] != "Terminating":
        eb.terminate_environment(EnvironmentName=env_name)
    _until(lambda: _describe(eb, env_name),
           lambda e: e is None or e["Status"] == "Terminated",
           f"environment {env_name} terminating", 900)


def _settled(eb, env_name, limit_s):
    env = _until(lambda: _describe(eb, env_name),
                 lambda e: e is not None and e["Status"] in ("Ready", "Terminated"),
                 f"environment {env_name} settling", limit_s)
    assert env["Status"] == "Ready", f"the environment settled as {env['Status']!r}, not Ready"
    return env


def _instance_ids(eb, env_name):
    return sorted(i["Id"] for i in eb.describe_environment_resources(EnvironmentName=env_name)[
        "EnvironmentResources"]["Instances"])


def _instance(ec2, instance_id):
    return ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]


def _opt(namespace, option, value):
    return {"Namespace": namespace, "OptionName": option, "Value": value}


def _launch_on_shared_lb(ctx, eb, ec2, elbv2, iam, label):
    """An internal ALB with one port 80 listener, and a Ready environment sharing it."""
    vpc, subnets, lb_group = _vpc(ctx, ec2, label)
    profile, service_role = _service_roles(ctx, iam, label)

    lb_arn = elbv2.create_load_balancer(
        Name=label[-32:].strip("-"), Subnets=subnets, SecurityGroups=[lb_group],
        Scheme="internal", Type="application", IpAddressType="ipv4",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["LoadBalancers"][0]["LoadBalancerArn"]
    ctx.on_cleanup(lambda: _drop_load_balancer(elbv2, ec2, lb_arn, vpc))
    assert re.fullmatch(
        rf"arn:[^:]+:elasticloadbalancing:{re.escape(ctx.region)}:{ctx.account}:"
        r"loadbalancer/app/[^/]+/[0-9a-f]+", lb_arn), "the load balancer ARN has an unexpected form"
    fallback = [{"Type": "fixed-response",
                 "FixedResponseConfig": {"StatusCode": "404", "ContentType": "text/plain"}}]
    listener_arn = elbv2.create_listener(
        LoadBalancerArn=lb_arn, Protocol="HTTP", Port=80, DefaultActions=fallback,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Listeners"][0]["ListenerArn"]
    ctx.on_cleanup(_teardown(lambda: elbv2.delete_listener(ListenerArn=listener_arn),
                             "ListenerNotFound"))
    assert re.fullmatch(
        rf"arn:[^:]+:elasticloadbalancing:{re.escape(ctx.region)}:{ctx.account}:"
        r"listener/app/[^/]+/[0-9a-f]+/[0-9a-f]+", listener_arn), "the listener ARN has an unexpected form"
    elbv2.get_waiter("load_balancer_available").wait(
        LoadBalancerArns=[lb_arn], WaiterConfig={"Delay": 2, "MaxAttempts": 300})
    first_rules = _rules(elbv2, listener_arn)
    assert [r["IsDefault"] for r in first_rules] == [True], (
        f"the new listener holds {len(first_rules)} rules, expected only its default rule"
    )

    stacks = [s for s in eb.list_available_solution_stacks()["SolutionStacks"]
              if _STACK_RE.fullmatch(s)]
    assert stacks, "no 64bit Amazon Linux 2023 Python solution stack is offered"
    eb.create_application(ApplicationName=label, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(
        lambda: eb.delete_application(ApplicationName=label, TerminateEnvByForce=True)))

    settings = [
        _opt(_ENV_NS, "EnvironmentType", "LoadBalanced"),
        _opt(_ENV_NS, "LoadBalancerType", "application"),
        _opt(_ENV_NS, "LoadBalancerIsShared", "true"),
        _opt(_ENV_NS, "ServiceRole", service_role),
        _opt("aws:elbv2:loadbalancer", "SharedLoadBalancer", lb_arn),
        _opt("aws:elbv2:loadbalancer", "SecurityGroups", lb_group),
        _opt("aws:autoscaling:asg", "MinSize", "1"),
        _opt("aws:autoscaling:asg", "MaxSize", "1"),
        _opt("aws:elasticbeanstalk:healthreporting:system", "SystemType", "basic"),
        _opt("aws:elasticbeanstalk:managedactions", "ManagedActionsEnabled", "false"),
        _opt(_LAUNCH_NS, "InstanceType", _TYPE),
        _opt(_LAUNCH_NS, "IamInstanceProfile", profile),
        _opt("aws:ec2:vpc", "VPCId", vpc),
        _opt("aws:ec2:vpc", "Subnets", ",".join(subnets)),
        _opt("aws:ec2:vpc", "ELBSubnets", ",".join(subnets)),
        _opt("aws:ec2:vpc", "ELBScheme", "internal"),
        _opt("aws:ec2:vpc", "AssociatePublicIpAddress", "true"),
    ]
    # A fresh instance profile or security group can be unknown to the service for a short while.
    for attempt in range(1, 9):
        try:
            eb.create_environment(
                ApplicationName=label, EnvironmentName=label, SolutionStackName=stacks[0],
                OptionSettings=settings, Tags=[{"Key": "sim2real", "Value": CHECK}],
            )
            break
        except ClientError as exc:
            settling = ("InvalidParameterValue", "ConfigurationValidationException")
            if exc.response["Error"]["Code"] not in settling or attempt == 8:
                raise
            time.sleep(min(2.0 * attempt, 12.0))
    ctx.on_cleanup(lambda: _end(eb, label))
    env = _settled(eb, label, 1300)
    return env, vpc, lb_arn, listener_arn, first_rules[0]["RuleArn"], lb_group


def _own_rule(elbv2, listener_arn, cname):
    """The one rule the environment added, after checking it matches the environment's CNAME."""
    added = [r for r in _rules(elbv2, listener_arn) if not r["IsDefault"]]
    assert len(added) == 1, f"the environment added {len(added)} rules to the shared listener"
    hosts = [v for c in added[0]["Conditions"] if c["Field"] == "host-header"
             for v in c.get("HostHeaderConfig", {}).get("Values", [])]
    assert hosts == [cname], (
        f"the environment's rule matches {len(hosts)} hosts, own CNAME={cname in hosts!r}"
    )
    return added[0]


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An environment on a shared Application Load Balancer gets a default rule matching its CNAME
    and a default process; terminating it removes both, leaving a rule and target group it did not add.

    Reference: https://docs.aws.amazon.com/elasticbeanstalk/latest/dg/environments-cfg-alb-shared.html
    """
    eb = ctx.client("elasticbeanstalk")
    ec2 = ctx.client("ec2")
    elbv2 = ctx.client("elbv2")
    iam = ctx.client("iam")
    label = ctx.unique_name("sim2real-xsvc-ebsh-")

    env, vpc, lb_arn, listener_arn, default_rule, lb_group = _launch_on_shared_lb(
        ctx, eb, ec2, elbv2, iam, label)
    rule = _own_rule(elbv2, listener_arn, env["CNAME"])
    forwards = [a["TargetGroupArn"] for a in rule["Actions"] if a["Type"] == "forward"]
    process = _lb_target_groups(elbv2, lb_arn)
    assert len(forwards) == 1 and process == forwards, (
        f"the rule forwards to {len(forwards)} groups; the load balancer serves {len(process)}"
    )
    group_vpcs = [t["VpcId"] for t in elbv2.describe_target_groups(
        TargetGroupArns=process)["TargetGroups"]]
    assert group_vpcs == [vpc], "the default process is not a target group of the environment's VPC"

    instances = _instance_ids(eb, label)
    assert len(instances) == 1, f"the environment runs {len(instances)} instances, expected 1"
    held = [g["GroupId"] for g in _instance(ec2, instances[0])["SecurityGroups"]]
    admitting = [
        g["GroupId"]
        for g in ec2.describe_security_groups(GroupIds=held)["SecurityGroups"]
        if any(pair.get("GroupId") == lb_group
               for perm in g["IpPermissions"] for pair in perm.get("UserIdGroupPairs", []))
    ]
    assert len(admitting) == 1, (
        f"{len(admitting)} of the instance's {len(held)} groups admit the load balancer's group"
    )

    # A rule and target group the customer adds to the shared listener beside the environment's.
    own_group = elbv2.create_target_group(
        Name=f"{label[-26:].strip('-')}-cust", Protocol="HTTP", Port=80, VpcId=vpc,
        TargetType="instance", Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TargetGroups"][0]["TargetGroupArn"]
    ctx.on_cleanup(_teardown(lambda: elbv2.delete_target_group(TargetGroupArn=own_group),
                             "TargetGroupNotFound"))
    group_form = (rf"arn:[^:]+:elasticloadbalancing:{re.escape(ctx.region)}:{ctx.account}:"
                  r"targetgroup/[^/]+/[0-9a-f]+")
    assert re.fullmatch(group_form, own_group), "the customer target group ARN has an unexpected form"
    assert re.fullmatch(group_form, forwards[0]), "the environment's process ARN has an unexpected form"
    assert own_group not in forwards, "the customer target group has the process's ARN"
    own_host = f"{label}.example.com"
    own_rule = elbv2.create_rule(
        ListenerArn=listener_arn, Priority=50000,
        Conditions=[{"Field": "host-header", "HostHeaderConfig": {"Values": [own_host]}}],
        Actions=[{"Type": "forward", "TargetGroupArn": own_group}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Rules"][0]["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: elbv2.delete_rule(RuleArn=own_rule), "RuleNotFound"))
    beside = sorted(r["RuleArn"] for r in _rules(elbv2, listener_arn) if not r["IsDefault"])
    assert beside == sorted([rule["RuleArn"], own_rule]), (
        f"the shared listener holds {len(beside)} added rules, expected the environment's and the customer's"
    )
    assert sorted(_lb_target_groups(elbv2, lb_arn)) == sorted([forwards[0], own_group]), (
        "the shared load balancer does not serve both the process and the customer target group"
    )

    _end(eb, label)
    leftover = _until(lambda: [r for r in _rules(elbv2, listener_arn) if not r["IsDefault"]],
                      lambda rs: [r["RuleArn"] for r in rs] == [own_rule],
                      "the environment's listener rule being removed", 300)
    assert [r["RuleArn"] for r in leftover] == [own_rule], (
        f"{len(leftover)} added rules remain after the environment terminated, expected the customer's"
    )
    kept = leftover[0]
    assert kept["Priority"] == "50000", f"the customer rule's priority became {kept['Priority']!r}"
    assert [c.get("HostHeaderConfig", {}).get("Values") for c in kept["Conditions"]] == [[own_host]], (
        "the customer rule's host condition changed after the environment terminated"
    )
    assert [a.get("TargetGroupArn") for a in kept["Actions"]] == [own_group], (
        "the customer rule no longer forwards to the customer target group"
    )
    after_default = [r for r in _rules(elbv2, listener_arn) if r["IsDefault"]]
    assert [r["RuleArn"] for r in after_default] == [default_rule], (
        "the listener's own default rule did not survive the environment"
    )
    assert after_default[0]["Actions"][0]["Type"] == "fixed-response", (
        f"the listener's default action became {after_default[0]['Actions'][0]['Type']!r}"
    )
    remaining = _until(lambda: _lb_target_groups(elbv2, lb_arn), lambda t: t == [own_group],
                       "the environment's process leaving the load balancer", 300)
    assert remaining == [own_group], (
        f"{len(remaining)} target groups serve the load balancer, expected the customer's alone"
    )
    in_vpc = _until(
        lambda: [t["TargetGroupArn"] for p in elbv2.get_paginator("describe_target_groups").paginate()
                 for t in p["TargetGroups"] if t["VpcId"] == vpc],
        lambda arns: forwards[0] not in arns, "the environment's process being deleted", 300)
    assert in_vpc == [own_group], (
        f"the VPC holds {len(in_vpc)} target groups after termination, expected the customer's alone"
    )
    still = elbv2.describe_load_balancers(LoadBalancerArns=[lb_arn])["LoadBalancers"]
    assert [b["State"]["Code"] for b in still] == ["active"], (
        f"the shared load balancer is {[b['State']['Code'] for b in still]!r} after the environment"
    )

    # The load balancer goes before the teardown so its interfaces release the subnets in time.
    elbv2.delete_rule(RuleArn=own_rule)
    elbv2.delete_target_group(TargetGroupArn=own_group)
    elbv2.delete_listener(ListenerArn=listener_arn)
    _drop_load_balancer(elbv2, ec2, lb_arn, vpc)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
