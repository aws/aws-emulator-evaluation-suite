"""create-environment-unknown-load-balancer-type-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-environment-unknown-load-balancer-type-rejected"
GROUP = "environment-load-balancer"
SERVICES = ["ec2", "elasticbeanstalk", "elbv2"]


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


def _env(eb, name):
    found = eb.describe_environments(EnvironmentNames=[name], IncludeDeleted=True)["Environments"]
    return found[0] if found else None


def _terminate(eb, name):
    """Terminate an environment that should never have been created, and wait for Terminated."""
    deadline = time.monotonic() + 900
    while True:
        env = _env(eb, name)
        if env is None or env["Status"] == "Terminated":
            return
        if env["Status"] not in ("Terminating", "Launching", "Updating"):
            eb.terminate_environment(EnvironmentName=name)
        if time.monotonic() > deadline:
            raise AssertionError(f"environment {name} still {env['Status']!r} after 900s")
        time.sleep(10)  # poll-interval: an environment's termination runs for minutes


def _subnets(ctx, ec2, name):
    """A VPC routed to an internet gateway, with two subnets in two zones offering t3.micro."""
    tag = lambda kind: [{"ResourceType": kind, "Tags": [  # noqa: E731
        {"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": CHECK}]}]
    vpc_id = ec2.create_vpc(CidrBlock="10.66.0.0/16", TagSpecifications=tag("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    ec2.get_waiter("vpc_available").wait(VpcIds=[vpc_id], WaiterConfig={"Delay": 1, "MaxAttempts": 60})
    igw = ec2.create_internet_gateway(TagSpecifications=tag("internet-gateway"))[
        "InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_internet_gateway(InternetGatewayId=igw),
                             "InvalidInternetGatewayID.NotFound"))
    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc_id)
    ctx.on_cleanup(_teardown(lambda: ec2.detach_internet_gateway(InternetGatewayId=igw,
                                                                 VpcId=vpc_id),
                             "Gateway.NotAttached", "InvalidInternetGatewayID.NotFound"))
    rtb = ec2.create_route_table(VpcId=vpc_id, TagSpecifications=tag("route-table"))[
        "RouteTable"]["RouteTableId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_route_table(RouteTableId=rtb),
                             "InvalidRouteTableID.NotFound"))
    ec2.create_route(RouteTableId=rtb, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw)
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": ["t3.micro"]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert len(zones) >= 2, f"zones offering t3.micro: {zones!r}; two are needed"
    ids = []
    for i, zone in enumerate(zones[:2]):
        sid = ec2.create_subnet(VpcId=vpc_id, CidrBlock=f"10.66.{10 + i}.0/24",
                                AvailabilityZone=zone, TagSpecifications=tag("subnet"))[
            "Subnet"]["SubnetId"]
        ctx.on_cleanup(_teardown(lambda s=sid: ec2.delete_subnet(SubnetId=s),
                                 "InvalidSubnetID.NotFound"))
        assoc = ec2.associate_route_table(RouteTableId=rtb, SubnetId=sid)["AssociationId"]
        ctx.on_cleanup(_teardown(lambda a=assoc: ec2.disassociate_route_table(AssociationId=a),
                                 "InvalidAssociationID.NotFound"))
        ids.append(sid)
    return vpc_id, ids


def _balancers_in(elbv2, vpc_id):
    """ARNs of every load balancer in the VPC, all pages."""
    arns = []
    for page in elbv2.get_paginator("describe_load_balancers").paginate():
        arns.extend(b["LoadBalancerArn"] for b in page["LoadBalancers"] if b["VpcId"] == vpc_id)
    return arns


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateEnvironment refuses a LoadBalancerType outside its allowed values for a load-balanced
    environment, and no environment or load balancer appears in the requested VPC; the same
    settings with LoadBalancerType 'application' validate with no message.

    Reference: https://docs.aws.amazon.com/elasticbeanstalk/latest/dg/command-options-general.html
    """
    eb = ctx.client("elasticbeanstalk")
    ec2 = ctx.client("ec2")
    elbv2 = ctx.client("elbv2")
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-")

    vpc_id, subnet_ids = _subnets(ctx, ec2, name)

    iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.create_instance_profile(InstanceProfileName=name, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_instance_profile(InstanceProfileName=name),
                             "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)
    ctx.on_cleanup(_teardown(lambda: iam.remove_role_from_instance_profile(
        InstanceProfileName=name, RoleName=name), "NoSuchEntity"))

    stacks = [s for s in eb.list_available_solution_stacks()["SolutionStacks"]
              if "Amazon Linux 2023" in s and "running Python" in s]
    assert stacks, "no Amazon Linux 2023 Python solution stack is offered"
    eb.create_application(ApplicationName=name, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(
        lambda: eb.delete_application(ApplicationName=name, TerminateEnvByForce=True),
        "InvalidParameterValue"))

    joined = ",".join(subnet_ids)

    def settings(balancer_type):
        return [{"Namespace": ns, "OptionName": opt, "Value": val} for ns, opt, val in [
            ("aws:elasticbeanstalk:environment", "EnvironmentType", "LoadBalanced"),
            ("aws:elasticbeanstalk:environment", "LoadBalancerType", balancer_type),
            ("aws:autoscaling:asg", "MinSize", "1"),
            ("aws:autoscaling:asg", "MaxSize", "1"),
            ("aws:ec2:instances", "InstanceTypes", "t3.micro"),
            ("aws:autoscaling:launchconfiguration", "IamInstanceProfile", name),
            ("aws:ec2:vpc", "VPCId", vpc_id),
            ("aws:ec2:vpc", "Subnets", joined),
            ("aws:ec2:vpc", "ELBSubnets", joined),
            ("aws:ec2:vpc", "AssociatePublicIpAddress", "true"),
            ("aws:ec2:vpc", "ELBScheme", "internal"),
        ]]

    options = settings("gateway")

    def attempt():
        try:
            made = eb.create_environment(ApplicationName=name, EnvironmentName=name,
                                         SolutionStackName=stacks[0], OptionSettings=options,
                                         Tags=[{"Key": "sim2real", "Value": CHECK}])
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
        ctx.on_cleanup(lambda: _terminate(eb, name))
        raise AssertionError(f"CreateEnvironment accepted LoadBalancerType 'gateway': {made['Status']!r}")

    # The new instance profile can read as unknown until IAM propagates it.
    for wait in (2, 4, 8, 16, 20, 20, 20, 0):
        refused = attempt()
        if "profile" not in refused[1].lower() or not wait:
            break
        time.sleep(wait)
    assert refused == (
        "ConfigurationValidationException",
        "Configuration validation exception: Invalid option value: 'gateway' "
        "(Namespace: 'aws:elasticbeanstalk:environment', OptionName: 'LoadBalancerType'): "
        "Value is not one of the allowed values: [classic, application, network]",
    ), (
        f"CreateEnvironment with LoadBalancerType 'gateway' answered {refused!r}"
    )

    assert _env(eb, name) is None, f"an environment named {name!r} exists after the refusal"
    stray = _balancers_in(elbv2, vpc_id)
    assert stray == [], f"{len(stray)} load balancer(s) appeared in the VPC after the refusal"

    # The legal neighbour: the same settings with LoadBalancerType 'application' validate clean
    # against a configuration template of the same solution stack.
    eb.create_configuration_template(ApplicationName=name, TemplateName=name,
                                     SolutionStackName=stacks[0])
    ctx.on_cleanup(_teardown(lambda: eb.delete_configuration_template(
        ApplicationName=name, TemplateName=name), "InvalidParameterValue"))
    accepted = eb.validate_configuration_settings(
        ApplicationName=name, TemplateName=name, OptionSettings=settings("application"))["Messages"]
    assert accepted == [], (
        f"ValidateConfigurationSettings with LoadBalancerType 'application' answered {accepted!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
