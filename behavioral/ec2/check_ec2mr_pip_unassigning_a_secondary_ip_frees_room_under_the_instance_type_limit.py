"""ec2mr-pip-unassigning-a-secondary-ip-frees-room-under-the-instance-type-limit."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ec2mr-pip-unassigning-a-secondary-ip-frees-room-under-the-instance-type-limit"
GROUP = "private-ip-inventory"
SERVICES = ["ec2"]

ITYPE = "t3.micro"
_REFUSED = ("PrivateIpAddressLimitExceeded", "Number of private addresses will exceed limit.")


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """On an interface filled to its instance type's IPv4 limit, unassigning one secondary address frees
    exactly one slot: the next assignment succeeds, and the one after it is refused again, so the
    limit is counted against the addresses the interface holds now.
    """
    ec2 = ctx.client("ec2")
    types = ec2.describe_instance_types(InstanceTypes=[ITYPE])["InstanceTypes"]
    assert len(types) == 1, f"DescribeInstanceTypes({ITYPE!r}) returned {len(types)} entries"
    limit = types[0]["NetworkInfo"]["Ipv4AddressesPerInterface"]
    assert limit >= 2, f"{ITYPE} declares {limit} IPv4 addresses per interface, leaving no secondary to free"

    tag = ctx.unique_name("sim2real-ec2mr-pip-")
    subnet, sg = _estate(ctx, ec2, tag)
    iid = _launch(ctx, ec2, subnet, sg, tag)
    inst = _poll(lambda: _one(ec2, iid), lambda i: i["State"]["Name"] == "running",
                 timeout_s=420.0, what=f"{iid} running")
    nic = inst["NetworkInterfaces"][0]["NetworkInterfaceId"]
    primary = inst["PrivateIpAddress"]
    assert _held(ec2, nic) == {primary}, (
        f"a fresh interface holds only its primary {primary}, got {sorted(_held(ec2, nic))!r}"
    )

    filled = ec2.assign_private_ip_addresses(NetworkInterfaceId=nic, SecondaryPrivateIpAddressCount=limit - 1)
    secondaries = {a["PrivateIpAddress"] for a in filled["AssignedPrivateIpAddresses"]}
    assert len(secondaries) == limit - 1, f"asked for {limit - 1} secondaries, granted {sorted(secondaries)!r}"
    at_limit = _poll(lambda: _held(ec2, nic), lambda h: h == {primary} | secondaries, timeout_s=90.0,
                     what=f"{nic} holding its primary and {sorted(secondaries)!r}")

    got = _error(lambda: ec2.assign_private_ip_addresses(NetworkInterfaceId=nic,
                                                         SecondaryPrivateIpAddressCount=1))
    assert got == _REFUSED, f"one address past the limit of {limit} must be {_REFUSED!r}, got {got!r}"
    assert _held(ec2, nic) == at_limit, f"the refusal changed the interface to {sorted(_held(ec2, nic))!r}"

    freed = sorted(secondaries)[0]
    ec2.unassign_private_ip_addresses(NetworkInterfaceId=nic, PrivateIpAddresses=[freed])
    remaining = at_limit - {freed}
    _poll(lambda: _held(ec2, nic), lambda h: h == remaining, timeout_s=90.0,
          what=f"{nic} dropping {freed}")

    regranted = ec2.assign_private_ip_addresses(NetworkInterfaceId=nic, SecondaryPrivateIpAddressCount=1)
    new = {a["PrivateIpAddress"] for a in regranted["AssignedPrivateIpAddresses"]}
    assert len(new) == 1 and not new & remaining, (
        f"the freed slot must take exactly one new address, granted {sorted(new)!r}"
    )
    refilled = _poll(lambda: _held(ec2, nic), lambda h: h == remaining | new, timeout_s=90.0,
                     what=f"{nic} holding {sorted(remaining | new)!r}")
    assert len(refilled) == limit and primary in refilled, (
        f"the interface must be back at {limit} addresses with its primary, holds {sorted(refilled)!r}"
    )

    got = _error(lambda: ec2.assign_private_ip_addresses(NetworkInterfaceId=nic,
                                                         SecondaryPrivateIpAddressCount=1))
    assert got == _REFUSED, f"back at the limit the next address must be {_REFUSED!r} again, got {got!r}"
    assert _held(ec2, nic) == refilled, f"the second refusal changed the interface to {sorted(_held(ec2, nic))!r}"


def _error(fn) -> tuple:
    """(code, message) of the ClientError fn() raises; raises if the call succeeds."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError("the call succeeded; real AWS refuses it")


def _poll(probe, predicate, *, timeout_s, interval_s=3.0, what="condition"):
    """Poll probe() until predicate(result) holds; raise naming the last result on timeout."""
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not met within {timeout_s}s; last {last!r}")
        time.sleep(interval_s)


def _teardown(undo, *, gone=(), busy=(), budget_s=600.0):
    """A cleanup running undo(): not-found means gone, a draining dependency is retried, the rest raise."""

    def run_undo() -> None:
        deadline = time.monotonic() + budget_s
        while True:
            try:
                undo()
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code in gone:
                    return
                if code in busy and time.monotonic() < deadline:
                    time.sleep(10)
                    continue
                raise

    return run_undo


def _held(ec2, nic: str) -> set:
    nics = ec2.describe_network_interfaces(NetworkInterfaceIds=[nic])["NetworkInterfaces"]
    assert len(nics) == 1, f"DescribeNetworkInterfaces({nic}) returned {len(nics)} interfaces"
    return {a["PrivateIpAddress"] for a in nics[0]["PrivateIpAddresses"]}


def _one(ec2, iid: str) -> dict:
    """The one instance with this id; a just-launched id may not resolve for a few seconds."""
    deadline = time.monotonic() + 60
    while True:
        try:
            res = ec2.describe_instances(InstanceIds=[iid])["Reservations"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound" or time.monotonic() > deadline:
                raise
            time.sleep(2)
    flat = [i for r in res for i in r["Instances"]]
    assert len(flat) == 1, f"DescribeInstances({iid}) described {len(flat)} instances"
    return flat[0]


def _tags(rt: str, tag: str) -> list:
    return [{"ResourceType": rt, "Tags": [{"Key": "Name", "Value": tag}, {"Key": "sim2real", "Value": CHECK}]}]


def _estate(ctx, ec2, tag: str) -> tuple:
    """A VPC, one subnet in an available AZ offering the type, and a security group with no ingress."""
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [ITYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"] if z["ZoneName"] in offered)
    assert zones, f"no available AZ offers {ITYPE}; offerings were {sorted(offered)!r}"
    vpc = ec2.create_vpc(CidrBlock="10.61.0.0/16", TagSpecifications=_tags("vpc", tag))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), gone=("InvalidVpcID.NotFound",),
                             busy=("DependencyViolation",)))
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.61.1.0/28", AvailabilityZone=zones[0],
                               TagSpecifications=_tags("subnet", tag))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet), gone=("InvalidSubnetID.NotFound",),
                             busy=("DependencyViolation",)))
    sg = ec2.create_security_group(GroupName=tag, Description="sim2real private ip limit", VpcId=vpc,
                                   TagSpecifications=_tags("security-group", tag))["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=sg), gone=("InvalidGroup.NotFound",),
                             busy=("DependencyViolation",)))
    return subnet, sg


def _launch(ctx, ec2, subnet: str, sg: str, tag: str) -> str:
    """One instance from the newest Amazon-owned AL2023 x86_64 image; terminate-and-wait registered at once."""
    imgs = ec2.describe_images(Owners=["amazon"], Filters=[
        {"Name": "name", "Values": ["al2023-ami-2*-kernel-6.1-x86_64"]},
        {"Name": "state", "Values": ["available"]}])["Images"]
    assert imgs, "no available AL2023 x86_64 image in this region"
    ami = max(imgs, key=lambda i: i["CreationDate"])["ImageId"]
    iid = ec2.run_instances(ImageId=ami, InstanceType=ITYPE, MinCount=1, MaxCount=1, SubnetId=subnet,
                            SecurityGroupIds=[sg], TagSpecifications=_tags("instance", tag)
                            )["Instances"][0]["InstanceId"]

    def terminate_and_wait() -> None:
        _teardown(lambda: ec2.terminate_instances(InstanceIds=[iid]), gone=("InvalidInstanceID.NotFound",))()
        _poll(lambda: _one(ec2, iid)["State"]["Name"], lambda s: s == "terminated",
              timeout_s=600.0, interval_s=5.0, what=f"{iid} terminated")

    ctx.on_cleanup(terminate_and_wait)
    return iid


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
