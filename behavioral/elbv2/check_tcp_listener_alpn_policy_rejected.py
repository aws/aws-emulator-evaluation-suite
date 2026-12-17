"""tcp-listener-alpn-policy-rejected."""
from __future__ import annotations

import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "tcp-listener-alpn-policy-rejected"
GROUP = "listener-alpn"
SERVICES = ["elbv2"]


def _retry_while(busy, gone, action, what, *, tries=10):
    """Run ``action`` while it fails with ``busy``, backing off from 2 s; ``gone`` means already deleted."""
    pause = 2.0
    for _ in range(tries):
        try:
            action()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == gone:
                return
            if code != busy:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    raise AssertionError(f"{what} was still refused after {tries} attempts")


def _remove_load_balancer(elb, arn):
    """Delete the load balancer and read until DescribeLoadBalancers no longer finds it."""
    try:
        elb.delete_load_balancer(LoadBalancerArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "LoadBalancerNotFound":
            raise
    deadline = time.monotonic() + 300
    while time.monotonic() < deadline:
        try:
            elb.describe_load_balancers(LoadBalancerArns=[arn])
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "LoadBalancerNotFound":
                return
            raise
        time.sleep(2)
    raise AssertionError("the load balancer was still listed 300 s after its delete")


def _refusal(call):
    """(code, message) of the refused ``call``; an accepted call raises with what it returned."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but succeeded: {answer!r}")


def _ports(elb, lb_arn):
    """Every listener port on the load balancer, read across all pages."""
    ports = []
    for page in elb.get_paginator("describe_listeners").paginate(LoadBalancerArn=lb_arn):
        ports.extend(item["Port"] for item in page["Listeners"])
    return sorted(ports)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateListener refuses an ALPN policy on a TCP listener, which passes TLS through untouched,
    and creates no listener; the same TCP listener without the policy is created.

    Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/network/load-balancer-listeners.html#alpn-policies
    """
    ec2 = ctx.client("ec2")
    elb = ctx.client("elbv2")
    label = ctx.unique_name("sim2real-alpn-")
    marker = [{"Key": "sim2real", "Value": CHECK}]

    vpc_id = ec2.create_vpc(
        CidrBlock="10.71.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": marker + [{"Key": "Name", "Value": label}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda v=vpc_id: _retry_while(
        "DependencyViolation", "InvalidVpcID.NotFound", lambda: ec2.delete_vpc(VpcId=v), "DeleteVpc"))

    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert zones, "the region reported no available Availability Zone"
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.71.1.0/24", AvailabilityZone=zones[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": marker}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda s=subnet_id: _retry_while(
        "DependencyViolation", "InvalidSubnetID.NotFound", lambda: ec2.delete_subnet(SubnetId=s), "DeleteSubnet"))

    tg_arn = elb.create_target_group(
        Name=label[:32], Protocol="TCP", Port=80, VpcId=vpc_id, TargetType="ip", Tags=marker,
    )["TargetGroups"][0]["TargetGroupArn"]
    ctx.on_cleanup(lambda t=tg_arn: _retry_while(
        "ResourceInUse", "TargetGroupNotFound", lambda: elb.delete_target_group(TargetGroupArn=t), "DeleteTargetGroup"))

    lb_arn = elb.create_load_balancer(
        Name=label[:32], Type="network", Scheme="internal", Subnets=[subnet_id], Tags=marker,
    )["LoadBalancers"][0]["LoadBalancerArn"]
    ctx.on_cleanup(lambda a=lb_arn: _remove_load_balancer(elb, a))

    listener = {
        "LoadBalancerArn": lb_arn, "Protocol": "TCP", "Port": 80, "Tags": marker,
        "DefaultActions": [{"Type": "forward", "TargetGroupArn": tg_arn}],
    }

    refused = _refusal(lambda: elb.create_listener(**listener, AlpnPolicy=["HTTP2Preferred"]))
    assert refused == ("ValidationError", "ALPN policy cannot be set for non secure listeners"), (
        f"a TCP CreateListener carrying AlpnPolicy ['HTTP2Preferred'] answered {refused!r}")
    assert _ports(elb, lb_arn) == [], (
        f"the refused CreateListener still left listeners on ports {_ports(elb, lb_arn)!r}")

    accepted = elb.create_listener(**listener)["Listeners"][0]
    ctx.on_cleanup(lambda a=accepted["ListenerArn"]: _retry_while(
        None, "ListenerNotFound", lambda: elb.delete_listener(ListenerArn=a), "DeleteListener"))
    read = elb.describe_listeners(ListenerArns=[accepted["ListenerArn"]])["Listeners"][0]
    got = (read["Port"], read["Protocol"], "AlpnPolicy" in read)
    assert got == (80, "TCP", False), (
        f"the same TCP listener without an ALPN policy read back (port, protocol, has policy) {got!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
