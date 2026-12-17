"""reboot-keeps-addresses-dns-names-interface-and-root-volume."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "reboot-keeps-addresses-dns-names-interface-and-root-volume"
GROUP = "instance-lifecycle"
SERVICES = ["ec2"]

_AL2023 = "resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_SIZE = "t3.micro"
# A boothook runs on every boot and writes that boot's kernel boot id to the serial console.
_PER_BOOT = (
    "#cloud-boothook\n#!/bin/sh\n"
    "echo \"guest-boot-id $(cat /proc/sys/kernel/random/boot_id)\" > /dev/ttyS0\n"
)
_BOOT_LINE = re.compile(r"guest-boot-id ([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})")


def _spec(kind: str, label: str) -> dict:
    return {"ResourceType": kind,
            "Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": label}]}


def _wait_for(ctx, read, what: str, cap_s: float = 420.0):
    """Return the first truthy ``read()``; raise once ``cap_s`` (or the check budget) is spent."""
    left = None if ctx is None else ctx.time_left()
    stop = time.monotonic() + (cap_s if left is None else max(5.0, min(cap_s, left - 120.0)))
    while True:
        value = read()
        if value:
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"gave up waiting for {what}")
        time.sleep(2.0)


def _describe(ec2, instance_id: str):
    try:
        found = [i for r in ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
                 for i in r["Instances"]]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return None
        raise
    return found[0] if found else None


def _boot_ids(ec2, instance_id: str) -> set:
    """The guest boot ids the per-boot script has written to the serial console so far."""
    text = ec2.get_console_output(InstanceId=instance_id, Latest=True).get("Output") or ""
    return set(_BOOT_LINE.findall(text))


def _console_wait(ctx, read, what: str):
    """Poll a console read, backing off from 1 s to 15 s; raise once the check budget is spent."""
    left = ctx.time_left() or 900.0
    stop = time.monotonic() + max(5.0, min(600.0, left - 120.0))
    pause = 1.0
    while True:
        value = read()
        if value:
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"gave up waiting for {what}")
        time.sleep(pause)
        pause = min(pause * 2.0, 15.0)


def _identity(instance: dict) -> dict:
    """The network and storage identity a reboot is documented to keep."""
    eni = instance["NetworkInterfaces"][0]
    root = [m for m in instance["BlockDeviceMappings"]
            if m["DeviceName"] == instance["RootDeviceName"]]
    return {
        "PrivateIpAddress": instance.get("PrivateIpAddress"),
        "PrivateDnsName": instance.get("PrivateDnsName"),
        "PublicIpAddress": instance.get("PublicIpAddress"),
        "PublicDnsName": instance.get("PublicDnsName"),
        "NetworkInterfaceId": eni["NetworkInterfaceId"],
        "MacAddress": eni["MacAddress"],
        "RootVolumeId": root[0]["Ebs"]["VolumeId"] if root else None,
        "AvailabilityZone": instance["Placement"]["AvailabilityZone"],
    }


def _addressed(ec2, instance_id: str):
    inst = _describe(ec2, instance_id)
    if inst and inst["State"]["Name"] == "running" and inst.get("PublicDnsName") \
            and inst.get("PublicIpAddress"):
        return inst
    return None


def _zone(ec2) -> str:
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_SIZE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_SIZE}; offerings were {sorted(offered)!r}"
    return zones[0]


def _remove(fn, missing: str) -> None:
    """Delete one network resource; back off while a terminated interface still holds it."""
    for attempt in range(8):
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == missing:
                return
            if code != "DependencyViolation" or attempt == 7:
                raise
            time.sleep(min(2.0 * 2 ** attempt, 30.0))


def _gone(ec2, instance_id: str):
    inst = _describe(ec2, instance_id)
    return inst is None or inst["State"]["Name"] == "terminated"


def _end_instance(ec2, instance_id: str) -> None:
    try:
        ec2.terminate_instances(InstanceIds=[instance_id])
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
            raise
    # Teardown keeps its own clock rather than the check's remaining budget.
    _wait_for(None, lambda: _gone(ec2, instance_id), f"{instance_id} terminated", cap_s=360.0)


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A rebooted instance restarts its guest, which then reports a new boot id on the console, and
    comes back running with the same private and public IPv4 addresses, DNS names, network
    interface, MAC address and root volume it had before the reboot.
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-reboot-")

    vpc_id = ec2.create_vpc(CidrBlock="10.63.0.0/16",
                            TagSpecifications=[_spec("vpc", label)])["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _remove(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert vpc_id.startswith("vpc-"), f"CreateVpc returned id {vpc_id!r}"
    # Public DNS names are assigned only in a VPC with DNS hostnames turned on.
    ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsHostnames={"Value": True})
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.63.8.0/24", AvailabilityZone=_zone(ec2),
                                  TagSpecifications=[_spec("subnet", label)])["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _remove(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                                   "InvalidSubnetID.NotFound"))
    assert subnet_id.startswith("subnet-"), f"CreateSubnet returned id {subnet_id!r}"

    # The VPC has no internet gateway and the group no inbound rule, so the address is unreachable.
    instance_id = ec2.run_instances(
        ImageId=_AL2023, InstanceType=_SIZE, MinCount=1, MaxCount=1, UserData=_PER_BOOT,
        NetworkInterfaces=[{"DeviceIndex": 0, "SubnetId": subnet_id,
                            "AssociatePublicIpAddress": True}],
        TagSpecifications=[_spec("instance", label), _spec("volume", label),
                           _spec("network-interface", label)],
    )["Instances"][0]["InstanceId"]
    ctx.on_cleanup(lambda: _end_instance(ec2, instance_id))
    assert instance_id.startswith("i-"), f"RunInstances returned id {instance_id!r}"

    before = _identity(_wait_for(ctx, lambda: _addressed(ec2, instance_id),
                                 "the instance running with a public DNS name"))
    assert all(before.values()), f"the running instance lacks part of its identity: {before!r}"
    assert before["PrivateIpAddress"].startswith("10.63.8."), (
        f"private address {before['PrivateIpAddress']!r} is outside the subnet 10.63.8.0/24"
    )

    first_boot = _console_wait(ctx, lambda: _boot_ids(ec2, instance_id),
                               "the first boot's id on the console")
    assert len(first_boot) == 1, f"before any reboot the console shows {len(first_boot)} boot ids"

    ec2.reboot_instances(InstanceIds=[instance_id])

    # The guest restarted only if a boot id it never had before reaches the console.
    later_boots = _console_wait(ctx, lambda: _boot_ids(ec2, instance_id) - first_boot,
                                "a new boot id on the console after the reboot")
    assert len(later_boots) == 1, f"after one reboot the console shows {len(later_boots)} new boot ids"

    after_inst = _wait_for(ctx, lambda: _addressed(ec2, instance_id),
                           "the rebooted instance running")
    after = _identity(after_inst)
    assert after == before, f"identity changed across the reboot: before {before!r}, after {after!r}"

    eni = ec2.describe_network_interfaces(
        NetworkInterfaceIds=[before["NetworkInterfaceId"]])["NetworkInterfaces"][0]
    assert eni["Attachment"]["InstanceId"] == instance_id, (
        "the primary interface is no longer attached to the rebooted instance"
    )
    assert eni["PrivateIpAddress"] == before["PrivateIpAddress"], (
        f"interface private address {eni['PrivateIpAddress']!r}, expected {before['PrivateIpAddress']!r}"
    )
    assert eni.get("Association", {}).get("PublicIp") == before["PublicIpAddress"], (
        f"interface public address {eni.get('Association')!r} differs from the instance's"
    )
    vol = ec2.describe_volumes(VolumeIds=[before["RootVolumeId"]])["Volumes"][0]
    attached = [(a["InstanceId"], a["State"]) for a in vol["Attachments"]]
    assert attached == [(instance_id, "attached")], (
        f"root volume attachments after the reboot were {len(attached)}: states "
        f"{[s for _, s in attached]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
