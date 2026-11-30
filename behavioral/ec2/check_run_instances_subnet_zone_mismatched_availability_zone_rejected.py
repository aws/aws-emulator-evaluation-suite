"""run-instances-subnet-zone-mismatched-availability-zone-rejected."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "run-instances-subnet-zone-mismatched-availability-zone-rejected"
GROUP = "placement"
SERVICES = ["ec2"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """RunInstances refuses a SubnetId whose zone disagrees with Placement.AvailabilityZone.

    Naming the subnet's own zone, instead of the foreign one, succeeds and lands there.
    """
    ec2 = ctx.client("ec2")
    tag = ctx.unique_name("sim2real-ec2azmis-")
    zones = _usable_zones(ec2)
    assert len(zones) >= 2, f"region {ec2.meta.region_name!r} offers only {len(zones)} usable zone(s)"
    (zone_a, _), (zone_b, _) = zones[0], zones[1]

    vpc = ec2.create_vpc(CidrBlock="10.82.0.0/16", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": [{"Key": "Name", "Value": tag}]}])["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _delete_net(ec2, "vpc", vpc))
    subnet_a = ec2.create_subnet(VpcId=vpc, CidrBlock="10.82.1.0/24", AvailabilityZone=zone_a,
                                 TagSpecifications=[{"ResourceType": "subnet",
                                                     "Tags": [{"Key": "Name", "Value": tag}]}])["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _delete_net(ec2, "subnet", subnet_a))
    ami = _al2023_ami(ec2)

    code, message = _error(lambda: ec2.run_instances(
        ImageId=ami, InstanceType="t3.micro", MinCount=1, MaxCount=1, SubnetId=subnet_a,
        Placement={"AvailabilityZone": zone_b},
        TagSpecifications=[{"ResourceType": "instance", "Tags": [{"Key": "Name", "Value": tag}]}]))
    assert code == "InvalidParameterValue", (
        f"subnet {subnet_a!r} is in {zone_a!r}; naming Placement.AvailabilityZone={zone_b!r} must "
        f"be refused InvalidParameterValue, got {code!r}: {message!r}"
    )
    expected_message = (
        f"Value ({zone_b}) for parameter availabilityZone is invalid. "
        f"Subnet '{subnet_a}' is in the availability zone {zone_a}"
    )
    assert message == expected_message, f"got message {message!r}, expected {expected_message!r}"

    left = _all_in_vpc(ec2, vpc)
    assert left == [], f"the refused launch must leave {vpc} empty; it holds {left!r}"

    # Positive control: naming the subnet's OWN zone succeeds and lands there.
    resp = ec2.run_instances(
        ImageId=ami, InstanceType="t3.micro", MinCount=1, MaxCount=1, SubnetId=subnet_a,
        Placement={"AvailabilityZone": zone_a},
        TagSpecifications=[{"ResourceType": "instance", "Tags": [{"Key": "Name", "Value": tag}]}])
    iid = resp["Instances"][0]["InstanceId"]
    ctx.on_cleanup(lambda: _terminate_and_wait(ec2, [iid]))
    inst = _poll_running(ec2, iid)
    assert inst["Placement"]["AvailabilityZone"] == zone_a, (
        f"the control launch named the subnet's own zone {zone_a!r}; DescribeInstances reports "
        f"{inst['Placement']['AvailabilityZone']!r}"
    )


def _all_in_vpc(ec2, vpc: str) -> list[str]:
    """Every instance id in `vpc`, paginated."""
    out: list[str] = []
    for page in ec2.get_paginator("describe_instances").paginate(
            Filters=[{"Name": "vpc-id", "Values": [vpc]}]):
        for res in page["Reservations"]:
            out.extend(i["InstanceId"] for i in res["Instances"])
    return out


def _poll_running(ec2, iid: str, timeout_s: float = 180.0, interval_s: float = 5.0) -> dict:
    """Poll DescribeInstances to the running state, tolerating the brief post-launch 404."""
    deadline = time.monotonic() + timeout_s
    last_state = None
    while time.monotonic() < deadline:
        try:
            inst = ec2.describe_instances(InstanceIds=[iid])["Reservations"][0]["Instances"][0]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
                raise
            time.sleep(interval_s)
            continue
        last_state = inst["State"]["Name"]
        if last_state == "running":
            return inst
        time.sleep(interval_s)
    raise AssertionError(f"{iid!r} did not reach running within {timeout_s}s; last state {last_state!r}")


def _terminate_and_wait(ec2, ids: list[str], timeout_s: float = 600.0) -> None:
    """Terminate and poll to `terminated`, raising if it never gets there."""
    ec2.terminate_instances(InstanceIds=ids)
    deadline = time.monotonic() + timeout_s
    while True:
        states = [i["State"]["Name"] for r in ec2.describe_instances(
            InstanceIds=ids)["Reservations"] for i in r["Instances"]]
        if all(s == "terminated" for s in states):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{ids!r} did not reach terminated within {timeout_s}s; states {states!r}")
        time.sleep(5)


def _delete_net(ec2, kind: str, ident: str, timeout_s: float = 150.0) -> None:
    """Delete one network resource, retrying while a dependency drains; a real failure raises."""
    call = {"vpc": lambda: ec2.delete_vpc(VpcId=ident),
            "subnet": lambda: ec2.delete_subnet(SubnetId=ident)}[kind]
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            call()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if "NotFound" in code:
                return
            if code != "DependencyViolation" or time.monotonic() > deadline:
                raise
            time.sleep(5)


def _error(fn) -> tuple[str, str]:
    """(Error.Code, Error.Message) of the ClientError fn() raises; an unexpected success fails."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _al2023_ami(ec2) -> str:
    """The newest available Amazon-owned AL2023 x86_64 image in this client's region."""
    imgs = ec2.describe_images(
        Owners=["amazon"],
        Filters=[{"Name": "name", "Values": ["al2023-ami-2*-kernel-6.1-x86_64"]},
                 {"Name": "state", "Values": ["available"]},
                 {"Name": "architecture", "Values": ["x86_64"]}])["Images"]
    assert imgs, f"no available AL2023 x86_64 image in region {ec2.meta.region_name!r}"
    return max(imgs, key=lambda i: i["CreationDate"])["ImageId"]


def _usable_zones(ec2, want: str = "t3.micro") -> list[tuple[str, str]]:
    """(ZoneName, ZoneId) pairs for available zones that actually offer `want`."""
    offered_ids = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone-id",
        Filters=[{"Name": "instance-type", "Values": [want]}])["InstanceTypeOfferings"]}
    zones = ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
    usable = sorted((z["ZoneName"], z["ZoneId"]) for z in zones if z["ZoneId"] in offered_ids)
    assert usable, f"no available AZ in region {ec2.meta.region_name!r} offers {want!r}"
    return usable


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
