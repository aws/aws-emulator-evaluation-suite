"""imdsv2-placement-and-interface-metadata-match-describe-calls."""
from __future__ import annotations

import base64
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "imdsv2-placement-and-interface-metadata-match-describe-calls"
GROUP = "instance-metadata"
SERVICES = ["ec2"]

_INSTANCE_ID = re.compile(r"^i-[0-9a-f]{8,17}$")
_VPC_ID = re.compile(r"^vpc-[0-9a-f]{8,17}$")
_SUBNET_ID = re.compile(r"^subnet-[0-9a-f]{8,17}$")
_SG_ID = re.compile(r"^sg-[0-9a-f]{8,17}$")
_AMI_ID = re.compile(r"^ami-[0-9a-f]{8,17}$")
_LINE = re.compile(r"^MDV ([a-z0-9]+) ([A-Za-z0-9+/]*={0,2})\r?$", re.MULTILINE)
_TYPE = "t3.micro"
_KEYS = {"notoken", "region", "az", "mac", "vpc", "subnet", "ipv4s", "sgs", "done"}

# Reads IMDSv2 with a session token and prints each answer base64-encoded on the serial console.
_USER_DATA = """#!/bin/bash
B=http://169.254.169.254/latest
T=$(curl -s -X PUT "$B/api/token" -H "X-aws-ec2-metadata-token-ttl-seconds: 300")
g() { curl -s -H "X-aws-ec2-metadata-token: $T" "$B/meta-data/$1"; }
MAC=$(g mac)
out() { echo "MDV $1 $(printf '%s' "$2" | base64 -w0)" > /dev/ttyS0; }
out notoken "$(curl -s -o /dev/null -w '%{http_code}' "$B/meta-data/mac")"
out region "$(g placement/region)"
out az "$(g placement/availability-zone)"
out mac "$MAC"
out vpc "$(g network/interfaces/macs/$MAC/vpc-id)"
out subnet "$(g network/interfaces/macs/$MAC/subnet-id)"
out ipv4s "$(g network/interfaces/macs/$MAC/local-ipv4s)"
out sgs "$(g network/interfaces/macs/$MAC/security-group-ids)"
out done "1"
"""


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_s(ctx, cap: float) -> float:
    left = ctx.time_left()
    return max(60.0, min(cap, (left if left is not None else cap) - 300.0))


def _tags(kind: str, name: str) -> list:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": name},
                                            {"Key": "Name", "Value": name}]}]


def _instance(ec2, instance_id: str):
    found = [i for r in ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
             for i in r["Instances"]]
    return found[0] if found else None


def _terminate(ec2, instance_id: str, gone: dict) -> None:
    """Terminate and wait until the instance reads terminated, so its network can go."""
    try:
        ec2.terminate_instances(InstanceIds=[instance_id])
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
            raise
    deadline = time.monotonic() + 420
    while True:
        inst = _instance(ec2, instance_id)
        state = inst["State"]["Name"] if inst else "terminated"
        if state == "terminated":
            gone[instance_id] = True
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"instance {instance_id} still {state!r}; network left in place")
        time.sleep(2)


def _network_teardown(ec2, gone: dict, undo, *not_found: str):
    """A network delete that runs only once the instance placed in it reads terminated."""
    inner = _teardown(undo, *not_found)

    def run_undo() -> None:
        if not all(gone.values()):
            raise AssertionError(f"instance(s) {sorted(gone)} not terminated; network left in place")
        # The terminated instance's interface is released shortly after; wait it out, bounded.
        for attempt in range(8):
            try:
                inner()
                return
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "DependencyViolation" or attempt == 7:
                    raise
            time.sleep(min(2 ** attempt, 20))

    return run_undo


def _zone_for(ec2) -> str:
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert usable, f"no available zone offers {_TYPE}; offerings were {sorted(offered)!r}"
    return usable[0]


def _image(ec2) -> str:
    images = ec2.describe_images(
        Owners=["amazon"],
        Filters=[{"Name": "name", "Values": ["al2023-ami-2023.*-kernel-6.1-x86_64"]},
                 {"Name": "state", "Values": ["available"]}])["Images"]
    assert images, "no Amazon Linux 2023 x86_64 image is published in this Region"
    return max(images, key=lambda i: i["CreationDate"])["ImageId"]


def _metadata(ec2, instance_id: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        # The SDK hands Output back already decoded from its base64 wire form.
        text = ec2.get_console_output(InstanceId=instance_id, Latest=True).get("Output") or ""
        seen = {}
        for m in _LINE.finditer(text):
            # A console line can be interleaved with kernel output; keep only clean ones.
            if len(m.group(2)) % 4 == 0:
                seen[m.group(1)] = base64.b64decode(m.group(2)).decode("utf-8", "replace")
        if _KEYS <= set(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"no metadata report on the console after {budget_s:.0f}s; "
                                 f"keys seen {sorted(seen)!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Inside the instance, IMDSv2 placement and primary-interface metadata (region, zone, MAC, VPC,
    subnet, private IPv4s, groups) equal what DescribeInstances and DescribeNetworkInterfaces report.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-instance-metadata.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-imds-")
    gone: dict = {}

    vpc_id = ec2.create_vpc(CidrBlock="10.43.0.0/16",
                            TagSpecifications=_tags("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(_network_teardown(ec2, gone, lambda v=vpc_id: ec2.delete_vpc(VpcId=v),
                                     "InvalidVpcID.NotFound"))
    assert _VPC_ID.match(vpc_id), f"CreateVpc returned VpcId {vpc_id!r}"

    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.43.1.0/24",
                                  AvailabilityZone=_zone_for(ec2),
                                  TagSpecifications=_tags("subnet", name))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_network_teardown(ec2, gone, lambda s=subnet_id: ec2.delete_subnet(SubnetId=s),
                                     "InvalidSubnetID.NotFound"))
    assert _SUBNET_ID.match(subnet_id), f"CreateSubnet returned SubnetId {subnet_id!r}"

    groups = []
    for label in ("a", "b"):
        sg = ec2.create_security_group(GroupName=f"{name}-{label}", Description=f"{name} {label}",
                                       VpcId=vpc_id,
                                       TagSpecifications=_tags("security-group", name))["GroupId"]
        ctx.on_cleanup(_network_teardown(ec2, gone, lambda g=sg: ec2.delete_security_group(
            GroupId=g), "InvalidGroup.NotFound"))
        assert _SG_ID.match(sg), f"CreateSecurityGroup returned GroupId {sg!r}"
        groups.append(sg)

    image_id = _image(ec2)
    assert _AMI_ID.match(image_id), f"DescribeImages returned ImageId {image_id!r}"

    launched = ec2.run_instances(
        ImageId=image_id, InstanceType=_TYPE, MinCount=1, MaxCount=1,
        NetworkInterfaces=[{"DeviceIndex": 0, "SubnetId": subnet_id, "Groups": groups,
                            "SecondaryPrivateIpAddressCount": 1,
                            "AssociatePublicIpAddress": False, "DeleteOnTermination": True}],
        MetadataOptions={"HttpTokens": "required", "HttpEndpoint": "enabled",
                         "HttpPutResponseHopLimit": 1},
        UserData=_USER_DATA,
        TagSpecifications=_tags("instance", name) + _tags("volume", name)
        + _tags("network-interface", name),
    )["Instances"][0]
    instance_id = launched["InstanceId"]
    gone[instance_id] = False
    ctx.on_cleanup(lambda i=instance_id: _terminate(ec2, i, gone))
    assert _INSTANCE_ID.match(instance_id), f"RunInstances returned InstanceId {instance_id!r}"

    md = _metadata(ec2, instance_id, _wait_s(ctx, 900))

    inst = _instance(ec2, instance_id)
    primary = next(e for e in inst["NetworkInterfaces"] if e["Attachment"]["DeviceIndex"] == 0)
    eni = ec2.describe_network_interfaces(
        NetworkInterfaceIds=[primary["NetworkInterfaceId"]])["NetworkInterfaces"][0]
    ipv4s = sorted(p["PrivateIpAddress"] for p in eni["PrivateIpAddresses"])
    sgs = sorted(g["GroupId"] for g in eni["Groups"])

    assert md["notoken"] == "401", f"a tokenless read with HttpTokens=required answered {md['notoken']!r}"
    assert md["region"] == ctx.region, f"placement/region {md['region']!r}, expected {ctx.region!r}"
    zone = inst["Placement"]["AvailabilityZone"]
    assert md["az"] == zone, f"placement/availability-zone {md['az']!r}, Placement says {zone!r}"
    assert md["mac"] == eni["MacAddress"], f"mac {md['mac']!r}, interface {eni['MacAddress']!r}"
    assert md["vpc"] == eni["VpcId"] == vpc_id, f"vpc-id {md['vpc']!r} is not the own VPC"
    assert md["subnet"] == eni["SubnetId"] == subnet_id, f"subnet-id {md['subnet']!r} differs"
    assert len(ipv4s) == 2, f"the primary interface lists {len(ipv4s)} private IPv4s, expected 2"
    assert sorted(md["ipv4s"].split()) == ipv4s, f"local-ipv4s {md['ipv4s']!r} vs {ipv4s!r}"
    assert sgs == sorted(groups), f"the interface has groups {sgs!r}, launched with {groups!r}"
    assert sorted(md["sgs"].split()) == sgs, f"security-group-ids {md['sgs']!r} vs {sgs!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
