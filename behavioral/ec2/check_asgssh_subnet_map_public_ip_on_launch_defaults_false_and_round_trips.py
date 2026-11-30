"""asgssh-subnet-map-public-ip-on-launch-defaults-false-and-round-trips."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "asgssh-subnet-map-public-ip-on-launch-defaults-false-and-round-trips"
GROUP = "environment-fidelity"
SERVICES = ["ec2"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A non-default subnet starts with MapPublicIpOnLaunch false and the attribute round-trips.

    ModifySubnetAttribute flips MapPublicIpOnLaunch in both directions, and the subnet's other
    declared facts (CIDR, AZ, DefaultForAz, VpcId) never move with it, in either direction.
    """
    ec2 = ctx.client("ec2")
    vpc = _vpc(ctx, ec2, "10.80.0.0/16")
    az = _usable_az(ec2)
    subnet = _subnet(ctx, ec2, vpc, "10.80.1.0/24", az)

    def facts() -> tuple:
        s = ec2.describe_subnets(SubnetIds=[subnet])["Subnets"][0]
        return (s["MapPublicIpOnLaunch"], s["CidrBlock"], s["AvailabilityZone"], s["DefaultForAz"],
                s["VpcId"])

    assert facts() == (False, "10.80.1.0/24", az, False, vpc), (
        f"a new non-default subnet should not map public IPs; describe reads {facts()!r}")
    ec2.modify_subnet_attribute(SubnetId=subnet, MapPublicIpOnLaunch={"Value": True})
    assert facts() == (True, "10.80.1.0/24", az, False, vpc), (
        f"MapPublicIpOnLaunch should now be true and nothing else moved; got {facts()!r}")
    ec2.modify_subnet_attribute(SubnetId=subnet, MapPublicIpOnLaunch={"Value": False})
    assert facts() == (False, "10.80.1.0/24", az, False, vpc), (
        f"MapPublicIpOnLaunch should be back to false; got {facts()!r}")


def _tagspec(resource_type: str, name: str) -> list[dict]:
    """Tag at CREATE, in the same call."""
    return [{"ResourceType": resource_type,
             "Tags": [{"Key": "sim2real", "Value": "asgssh"}, {"Key": "Name", "Value": name}]}]


def _teardown(fn, *not_found: str, timeout_s: float = 180.0) -> None:
    """Run one delete for on_cleanup: retry a dependency that is still draining, else raise."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in not_found:
                return
            if code != "DependencyViolation" or time.monotonic() > deadline:
                raise
        time.sleep(5.0)


def _vpc(ctx, ec2, cidr: str) -> str:
    """A tagged VPC of our own, deleted last (every child registers its cleanup after this one)."""
    name = ctx.unique_name("sim2real-asgssh-vpc-")
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=_tagspec("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    return vpc


def _usable_az(ec2, instance_type: str = "t3.micro") -> str:
    """An available AZ that offers the instance type — never a literal, never left to chance."""
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [instance_type]}])["InstanceTypeOfferings"]}
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert usable, f"no available AZ offers {instance_type!r}; offerings were {sorted(offered)!r}"
    return usable[0]


def _subnet(ctx, ec2, vpc: str, cidr: str, az: str) -> str:
    name = ctx.unique_name("sim2real-asgssh-subnet-")
    sid = ec2.create_subnet(VpcId=vpc, CidrBlock=cidr, AvailabilityZone=az,
                            TagSpecifications=_tagspec("subnet", name))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_subnet(SubnetId=sid), "InvalidSubnetID.NotFound"))
    return sid

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
