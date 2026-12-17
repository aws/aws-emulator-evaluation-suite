"""deleting-classic-load-balancer-deregisters-its-still-running-instance."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleting-classic-load-balancer-deregisters-its-still-running-instance"
GROUP = "load-balancer-deletion"
SERVICES = ["ec2", "elb"]

_SIZE = "t3.micro"
_VPC_CIDR = "10.87.0.0/16"
_SUBNET_CIDR = "10.87.20.0/24"
_LISTENER = {"Protocol": "TCP", "LoadBalancerPort": 80, "InstanceProtocol": "TCP", "InstancePort": 80}


def _labels(kind: str, label: str) -> dict:
    return {"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": label}]}


def _undo(fn, *gone_codes: str):
    """Cleanup that runs ``fn`` and raises on anything but the resource's own not-found codes."""

    def _go() -> None:
        try:
            fn()
        except ClientError as err:
            if err.response["Error"]["Code"] not in gone_codes:
                raise

    return _go


def _refused(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; an accepted call fails the check."""
    try:
        answer = fn()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted although it should be refused: {answer!r}")


def _wait_for(read, ok, budget_s: float, what: str):
    """Re-read until ``ok`` holds; raise with the last value once ``budget_s`` is spent."""
    stop = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"waited {budget_s:.0f}s for {what}; last read {value!r}")
        time.sleep(2)


def _budget(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 150.0))


def _amazon_linux(ec2) -> str:
    found = ec2.describe_images(
        Owners=["amazon"],
        Filters=[
            {"Name": "name", "Values": ["al2023-ami-minimal-2023.*-x86_64"]},
            {"Name": "state", "Values": ["available"]},
        ],
    )["Images"]
    assert found, "no available Amazon-owned Amazon Linux 2023 minimal x86_64 image"
    return sorted(found, key=lambda i: i["CreationDate"])[-1]["ImageId"]


def _zone(ec2) -> str:
    offering = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone", Filters=[{"Name": "instance-type", "Values": [_SIZE]}]
        )["InstanceTypeOfferings"]
    }
    live = [
        z["ZoneName"]
        for z in ec2.describe_availability_zones(Filters=[{"Name": "state", "Values": ["available"]}])[
            "AvailabilityZones"
        ]
    ]
    both = sorted(set(live) & offering)
    assert both, f"none of the available zones {sorted(live)!r} offers {_SIZE}"
    return both[0]


def _lb_interfaces(ec2, vpc_id: str, name: str) -> list[str]:
    pages = ec2.get_paginator("describe_network_interfaces").paginate(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}, {"Name": "description", "Values": [f"ELB {name}"]}]
    )
    return sorted(e["NetworkInterfaceId"] for p in pages for e in p["NetworkInterfaces"])


def _drop_lb(elb, ec2, name: str, vpc_id: str) -> None:
    """Delete the load balancer and wait until its interfaces have left the VPC."""
    elb.delete_load_balancer(LoadBalancerName=name)
    _wait_for(lambda: _lb_interfaces(ec2, vpc_id, name), lambda e: e == [], 300, "the load balancer interfaces to go")


def _end_instance(ec2, instance_id: str) -> None:
    ec2.terminate_instances(InstanceIds=[instance_id])
    ec2.get_waiter("instance_terminated").wait(InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 150})


def _registered(elb, name: str) -> list[str]:
    lbs = elb.describe_load_balancers(LoadBalancerNames=[name])["LoadBalancerDescriptions"]
    return sorted(i["InstanceId"] for i in lbs[0]["Instances"])


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Deleting a Classic Load Balancer deregisters its instance: the instance keeps running, a new
    load balancer of the same name starts with no instances, and the instance registers again.

    Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/classic/elb-deregister-register-instances.html
    """
    ec2 = ctx.client("ec2")
    elb = ctx.client("elb")
    name = ctx.unique_name("sim2real-xsvc-dereg")[:32]

    image = _amazon_linux(ec2)
    zone = _zone(ec2)

    vpc_id = ec2.create_vpc(CidrBlock=_VPC_CIDR, TagSpecifications=[_labels("vpc", name)])["Vpc"]["VpcId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{17}", vpc_id), f"VPC id of length {len(vpc_id)} has no vpc- form"
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock=_SUBNET_CIDR, AvailabilityZone=zone, TagSpecifications=[_labels("subnet", name)]
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound"))
    assert re.fullmatch(r"subnet-[0-9a-f]{17}", subnet_id), f"subnet id of length {len(subnet_id)} has no subnet- form"
    group_id = ec2.create_security_group(
        GroupName=name, Description="sim2real deregistration group", VpcId=vpc_id,
        TagSpecifications=[_labels("security-group", name)],
    )["GroupId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_security_group(GroupId=group_id), "InvalidGroup.NotFound"))
    assert re.fullmatch(r"sg-[0-9a-f]{17}", group_id), f"group id of length {len(group_id)} has no sg- form"

    instance_id = ec2.run_instances(
        ImageId=image, InstanceType=_SIZE, MinCount=1, MaxCount=1, SubnetId=subnet_id, SecurityGroupIds=[group_id],
        TagSpecifications=[_labels("instance", name), _labels("volume", name)],
    )["Instances"][0]["InstanceId"]
    ctx.on_cleanup(_undo(lambda: _end_instance(ec2, instance_id), "InvalidInstanceID.NotFound"))
    assert re.fullmatch(r"i-[0-9a-f]{17}", instance_id), f"instance id of length {len(instance_id)} has no i- form"

    def _make_lb() -> str:
        dns = elb.create_load_balancer(
            LoadBalancerName=name, Listeners=[_LISTENER], Subnets=[subnet_id], SecurityGroups=[group_id],
            Scheme="internal", Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["DNSName"]
        ctx.on_cleanup(_undo(lambda: _drop_lb(elb, ec2, name, vpc_id), "LoadBalancerNotFound"))
        return dns

    first_dns = _make_lb()
    assert first_dns.startswith(f"internal-{name.lower()}-"), f"the internal load balancer DNS name {first_dns!r} lacks its name"

    ec2.get_waiter("instance_running").wait(InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    joined = elb.register_instances_with_load_balancer(LoadBalancerName=name, Instances=[{"InstanceId": instance_id}])
    assert [i["InstanceId"] for i in joined["Instances"]] == [instance_id], (
        f"registering returned {joined['Instances']!r}, not the one instance"
    )
    _wait_for(lambda: _registered(elb, name), lambda r: r == [instance_id], _budget(ctx, 60),
              "the instance to be listed on the load balancer")

    elb.delete_load_balancer(LoadBalancerName=name)
    gone = _refused(lambda: elb.describe_load_balancers(LoadBalancerNames=[name]))
    assert gone == ("LoadBalancerNotFound", f"There is no ACTIVE Load Balancer named '{name}'"), (
        f"describing the deleted load balancer answered {gone!r}"
    )
    _wait_for(lambda: _lb_interfaces(ec2, vpc_id, name), lambda e: e == [], _budget(ctx, 300),
              "the deleted load balancer's interfaces to leave the VPC")

    state = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]["State"]["Name"]
    assert state == "running", f"the instance is {state!r} after its load balancer was deleted"

    second_dns = _make_lb()
    assert second_dns.startswith(f"internal-{name.lower()}-"), f"the recreated DNS name {second_dns!r} lacks its name"
    # Three consecutive reads of the recreated load balancer: none carries the old registration.
    # fixed-wait: a freeze detector, every read must stay empty, so no read may end the loop early.
    views = []
    for _ in range(3):
        views.append((_registered(elb, name), elb.describe_instance_health(LoadBalancerName=name)["InstanceStates"]))
        time.sleep(2)
    assert views == [([], [])] * 3, f"the recreated load balancer reads instances/health {views!r}"

    again = elb.register_instances_with_load_balancer(LoadBalancerName=name, Instances=[{"InstanceId": instance_id}])
    assert [i["InstanceId"] for i in again["Instances"]] == [instance_id], (
        f"registering the instance again returned {again['Instances']!r}"
    )
    _wait_for(lambda: _registered(elb, name), lambda r: r == [instance_id], _budget(ctx, 60),
              "the instance to be listed on the recreated load balancer")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
