"""deleting-an-application-load-balancer-interface-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleting-an-application-load-balancer-interface-rejected"
GROUP = "load-balancer-addressing"
SERVICES = ["ec2", "elbv2"]


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """``(code, message)`` of the refusal ``fn`` raises; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _until(read, done, what, budget_s):
    """Poll ``read()`` with a backoff from 2 s until ``done(value)``; raise naming the last value."""
    deadline = time.monotonic() + budget_s
    pause, last = 2.0, None
    while True:
        last = read()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {last!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _enis(ec2, filters):
    rows = []
    for page in ec2.get_paginator("describe_network_interfaces").paginate(Filters=filters):
        rows.extend(page["NetworkInterfaces"])
    return rows


def _delete_alb(elbv2, ec2, arn, description):
    _teardown(lambda: elbv2.delete_load_balancer(LoadBalancerArn=arn), "LoadBalancerNotFound")()
    _until(lambda: _enis(ec2, [{"Name": "description", "Values": [description]}]),
           lambda r: r == [], "load balancer interfaces released", 900)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """EC2 refuses DeleteNetworkInterface on the interface an Application Load Balancer holds, which
    stays in use under the active load balancer, while an interface the caller made deletes.
    """
    ec2 = ctx.client("ec2")
    elbv2 = ctx.client("elbv2")
    name = ctx.unique_name("sim2real-xsvc-")
    tag = [{"Key": "sim2real", "Value": CHECK}]
    ec2_tags = tag + [{"Key": "Name", "Value": name}]

    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert len(zones) >= 2, f"the region lists {zones!r}; an ALB needs two available zones"

    vpc_id = ec2.create_vpc(CidrBlock="10.73.0.0/16", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": ec2_tags}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    subnets = []
    for i, zone in enumerate(zones[:2]):
        sid = ec2.create_subnet(VpcId=vpc_id, CidrBlock=f"10.73.{i + 1}.0/24", AvailabilityZone=zone,
                                TagSpecifications=[{"ResourceType": "subnet",
                                                    "Tags": ec2_tags}])["Subnet"]["SubnetId"]
        ctx.on_cleanup(_teardown(lambda s=sid: ec2.delete_subnet(SubnetId=s),
                                 "InvalidSubnetID.NotFound"))
        subnets.append(sid)
    sg_id = ec2.create_security_group(
        GroupName=name, Description="sim2real internal load balancer", VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": ec2_tags}])["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=sg_id),
                             "InvalidGroup.NotFound"))

    lb_arn = elbv2.create_load_balancer(
        Name=name, Type="application", Scheme="internal", IpAddressType="ipv4",
        Subnets=subnets, SecurityGroups=[sg_id], Tags=tag,
    )["LoadBalancers"][0]["LoadBalancerArn"]
    suffix = lb_arn.split(":loadbalancer/", 1)[-1]
    assert suffix.startswith(f"app/{name}/"), f"load balancer ARN has shape {lb_arn!r}"
    by_description = [{"Name": "description", "Values": [f"ELB {suffix}"]}]
    ctx.on_cleanup(lambda: _delete_alb(elbv2, ec2, lb_arn, f"ELB {suffix}"), holds_earlier=True)
    _until(lambda: elbv2.describe_load_balancers(LoadBalancerArns=[lb_arn])["LoadBalancers"][0]
           ["State"]["Code"], lambda s: s == "active", "load balancer active", 600)
    held = _until(lambda: _enis(ec2, by_description),
                  lambda r: bool(r) and all(e["Status"] == "in-use" for e in r),
                  "load balancer interface in use", 600)[0]
    alb_eni = held["NetworkInterfaceId"]
    assert alb_eni.startswith("eni-") and held["RequesterManaged"] is True, (
        f"load balancer interface {alb_eni!r} requester-managed {held['RequesterManaged']!r}")

    own = ec2.create_network_interface(
        SubnetId=held["SubnetId"], Groups=[sg_id], Description=name,
        TagSpecifications=[{"ResourceType": "network-interface", "Tags": ec2_tags}],
    )["NetworkInterface"]["NetworkInterfaceId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_network_interface(NetworkInterfaceId=own),
                             "InvalidNetworkInterfaceID.NotFound"))
    ec2.delete_network_interface(NetworkInterfaceId=own)
    _until(lambda: _enis(ec2, [{"Name": "network-interface-id", "Values": [own]}]),
           lambda r: r == [], "own interface gone from the listing", 120)
    gone = _refusal(lambda: ec2.describe_network_interfaces(NetworkInterfaceIds=[own]))
    want_gone = ("InvalidNetworkInterfaceID.NotFound", f"The networkInterface ID '{own}' does not exist")
    assert gone == want_gone, (
        f"reading the deleted own interface answered {gone!r}")

    got = _refusal(lambda: ec2.delete_network_interface(NetworkInterfaceId=alb_eni))
    want = ("InvalidParameterValue", f"Network interface '{alb_eni}' is currently in use.")
    assert got == want, (
        f"deleting the load balancer's interface answered {got!r}")

    after = {e["NetworkInterfaceId"]: e["Status"] for e in _enis(ec2, by_description)}
    assert after.get(alb_eni) == "in-use", (
        f"after the refused delete the load balancer's interfaces read {after!r}")
    state = elbv2.describe_load_balancers(LoadBalancerArns=[lb_arn])["LoadBalancers"][0]["State"]
    assert state["Code"] == "active", f"the load balancer reads {state!r} after the refused delete"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
