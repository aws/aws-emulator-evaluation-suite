"""run-instances-both-availability-zone-and-zone-id-rejected."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "run-instances-both-availability-zone-and-zone-id-rejected"
GROUP = "placement"
SERVICES = ["ec2"]

_BOTH_ZONE_FIELDS = (
    "InvalidParameterCombination",
    "AvailabilityZone and AvailabilityZoneId can't be used together. Specify only one of these parameters.",
)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """RunInstances naming both Placement.AvailabilityZone and AvailabilityZoneId is refused.

    The same subnet and zone, named through only one of the two fields, launches normally.
    """
    ec2 = ctx.client("ec2")
    tag = ctx.unique_name("sim2real-ec2azboth-")
    zone_name, zone_id = _usable_zones(ec2)[0]

    vpc = ec2.create_vpc(CidrBlock="10.81.0.0/16", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": [{"Key": "Name", "Value": tag}]}])["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _delete_net(ec2, "vpc", vpc))
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.81.1.0/24", AvailabilityZone=zone_name,
                               TagSpecifications=[{"ResourceType": "subnet",
                                                   "Tags": [{"Key": "Name", "Value": tag}]}])["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _delete_net(ec2, "subnet", subnet))
    ami = _al2023_ami(ec2)

    code, message = _error(lambda: ec2.run_instances(
        ImageId=ami, InstanceType="t3.micro", MinCount=1, MaxCount=1, SubnetId=subnet,
        Placement={"AvailabilityZone": zone_name, "AvailabilityZoneId": zone_id},
        TagSpecifications=[{"ResourceType": "instance", "Tags": [{"Key": "Name", "Value": tag}]}]))
    assert (code, message) == _BOTH_ZONE_FIELDS, (
        f"naming both AvailabilityZone={zone_name!r} and AvailabilityZoneId={zone_id!r}, which "
        f"agree on the same zone, must still be refused {_BOTH_ZONE_FIELDS!r}; got {code!r}: {message!r}"
    )

    left = _all_in_vpc(ec2, vpc)
    assert left == [], f"the refused launch must leave {vpc} empty; it holds {left!r}"

    # Positive control: naming only the zone id for that same subnet and zone succeeds.
    resp = ec2.run_instances(
        ImageId=ami, InstanceType="t3.micro", MinCount=1, MaxCount=1, SubnetId=subnet,
        Placement={"AvailabilityZoneId": zone_id},
        TagSpecifications=[{"ResourceType": "instance", "Tags": [{"Key": "Name", "Value": tag}]}])
    iid = resp["Instances"][0]["InstanceId"]
    ctx.on_cleanup(lambda: _terminate_and_wait(ec2, [iid]))
    inst = _poll_running(ec2, iid)
    assert inst["Placement"]["AvailabilityZoneId"] == zone_id, (
        f"the control launch named only AvailabilityZoneId={zone_id!r}; DescribeInstances reports "
        f"{inst['Placement']['AvailabilityZoneId']!r}"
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
