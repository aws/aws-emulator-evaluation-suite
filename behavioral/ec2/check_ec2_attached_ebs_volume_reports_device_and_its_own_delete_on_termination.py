"""ec2-attached-ebs-volume-reports-device-and-its-own-delete-on-termination."""

from __future__ import annotations

import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "ec2-attached-ebs-volume-reports-device-and-its-own-delete-on-termination"
GROUP = "instance-storage"
SERVICES = ["ec2"]

_TYPE = "t3.micro"
_TAGS = [{"Key": "Name", "Value": "sim2real-scn-ebs"}]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A separately attached volume appears in DescribeInstances' BlockDeviceMappings next to the
    root volume, with its own DeleteOnTermination default of False (the root defaults to True).
    """
    ec2 = ctx.client("ec2")

    # The AZ is derived: an AWS-chosen subnet AZ need not offer t3.micro, and RunInstances would
    # then fail with 'Unsupported'.
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_TYPE]}],
        )["InstanceTypeOfferings"]
    }
    usable = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert len(usable) >= 2, (
        f"this check needs two available AZs offering {_TYPE!r}; {ctx.region} offers "
        f"{sorted(offered)!r} of which {usable!r} are available"
    )
    az = usable[0]

    vpc = ec2.create_vpc(
        CidrBlock="10.42.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": _TAGS}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _delete(ec2.delete_vpc, VpcId=vpc))

    subnet = ec2.create_subnet(
        VpcId=vpc,
        CidrBlock="10.42.1.0/24",
        AvailabilityZone=az,
        TagSpecifications=[{"ResourceType": "subnet", "Tags": _TAGS}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _delete(ec2.delete_subnet, SubnetId=subnet))

    sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-scn-sg-"),
        Description="sim2real scenario check",
        VpcId=vpc,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAGS}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _delete(ec2.delete_security_group, GroupId=sg))

    key_name = ctx.unique_name("sim2real-scn-key-")
    key = ec2.create_key_pair(
        KeyName=key_name, TagSpecifications=[{"ResourceType": "key-pair", "Tags": _TAGS}]
    )
    ctx.on_cleanup(lambda: _delete(ec2.delete_key_pair, KeyName=key_name))
    assert key["KeyMaterial"].startswith("-----BEGIN"), (
        f"CreateKeyPair must return the private key material, got {key['KeyMaterial'][:40]!r}"
    )

    ami = ec2.describe_images(
        Owners=["amazon"],
        Filters=[
            {"Name": "name", "Values": ["al2023-ami-2023.*-kernel-6.1-x86_64"]},
            {"Name": "state", "Values": ["available"]},
        ],
    )["Images"]
    assert ami, f"no Amazon Linux 2023 x86_64 AMI is available in {ctx.region}"
    image_id = sorted(ami, key=lambda i: i["CreationDate"])[-1]["ImageId"]

    instance = ec2.run_instances(
        ImageId=image_id,
        InstanceType=_TYPE,
        MinCount=1,
        MaxCount=1,
        KeyName=key_name,
        SubnetId=subnet,
        SecurityGroupIds=[sg],
        TagSpecifications=[{"ResourceType": "instance", "Tags": _TAGS}],
    )["Instances"][0]["InstanceId"]
    ctx.on_cleanup(lambda: _terminate(ec2, instance))

    running = _poll_until(
        lambda: _describe_instance(ec2, instance),
        lambda i: i is not None and i["State"]["Name"] == "running",
        timeout_s=300.0,
        interval_s=5.0,
        description=f"instance {instance} reaches running",
    )
    assert running["InstanceType"] == _TYPE, (
        f"instance {instance} came up as {running['InstanceType']!r}, expected {_TYPE!r}"
    )
    assert running["KeyName"] == key_name, (
        f"instance {instance} reports KeyName {running.get('KeyName')!r}, expected {key_name!r}"
    )
    assert (running["VpcId"], running["SubnetId"]) == (vpc, subnet), (
        f"instance {instance} landed in {(running['VpcId'], running['SubnetId'])!r}, expected "
        f"{(vpc, subnet)!r}"
    )
    assert [g["GroupId"] for g in running["SecurityGroups"]] == [sg], (
        f"instance {instance} carries security groups {running['SecurityGroups']!r}, expected only "
        f"{sg!r}"
    )
    assert running["Placement"]["AvailabilityZone"] == az, (
        f"instance {instance} is in AZ {running['Placement']['AvailabilityZone']!r}, expected {az!r} "
        f"-- the subnet's zone must decide it"
    )

    # Cardinality FIRST: exactly the root device before the attach, so the delta below is real.
    root_maps = running["BlockDeviceMappings"]
    assert len(root_maps) == 1, (
        f"a freshly launched instance should report exactly its root device, reports "
        f"{[m['DeviceName'] for m in root_maps]!r}"
    )
    assert root_maps[0]["Ebs"]["DeleteOnTermination"] is True, (
        f"the ROOT volume defaults to DeleteOnTermination=True; got "
        f"{root_maps[0]['Ebs'].get('DeleteOnTermination')!r}"
    )

    volume = ec2.create_volume(
        AvailabilityZone=az,
        Size=1,
        VolumeType="gp3",
        TagSpecifications=[{"ResourceType": "volume", "Tags": _TAGS}],
    )["VolumeId"]
    ctx.on_cleanup(lambda: _delete_volume(ec2, volume))
    _poll_until(
        lambda: _describe_volume(ec2, volume)["State"],
        lambda s: s == "available",
        timeout_s=180.0,
        interval_s=3.0,
        description=f"volume {volume} becomes available",
    )

    device = "/dev/sdf"
    attach = ec2.attach_volume(Device=device, InstanceId=instance, VolumeId=volume)
    assert attach["State"] in ("attaching", "attached"), (
        f"AttachVolume reported state {attach['State']!r}"
    )
    attached = _poll_until(
        lambda: _describe_volume(ec2, volume),
        lambda v: v["Attachments"] and v["Attachments"][0]["State"] == "attached",
        timeout_s=180.0,
        interval_s=3.0,
        description=f"volume {volume} attaches to {instance}",
    )
    assert attached["State"] == "in-use", (
        f"an attached volume must report State='in-use', got {attached['State']!r}"
    )
    assert attached["Attachments"][0]["InstanceId"] == instance, (
        f"volume {volume} reports attachment to {attached['Attachments'][0]['InstanceId']!r}"
    )

    # --- the claim: the attachment shows up in the INSTANCE's view, with its own default.
    after = _poll_until(
        lambda: _describe_instance(ec2, instance),
        lambda i: i is not None and len(i["BlockDeviceMappings"]) == 2,
        timeout_s=120.0,
        interval_s=3.0,
        description=f"instance {instance} reports 2 block device mappings",
    )
    by_device = {m["DeviceName"]: m["Ebs"] for m in after["BlockDeviceMappings"]}
    assert device in by_device, (
        f"the attached volume is not in the instance's block device mappings: "
        f"{sorted(by_device)!r}"
    )
    assert by_device[device]["VolumeId"] == volume, (
        f"{device} maps to volume {by_device[device]['VolumeId']!r}, expected {volume!r}"
    )
    assert by_device[device]["DeleteOnTermination"] is False, (
        f"a separately attached volume defaults to DeleteOnTermination=False -- so it OUTLIVES the "
        f"instance -- but the instance reports "
        f"{by_device[device].get('DeleteOnTermination')!r}. The root device on the same instance "
        f"defaults to True, and an emulator applying one default to both changes whether data "
        f"survives a terminate"
    )


def _describe_instance(ec2, instance: str):
    """The instance, or None while EC2 has not yet propagated the id.

    Right after RunInstances, DescribeInstances raises InvalidInstanceID.NotFound for a few seconds.
    """
    from botocore.exceptions import ClientError

    try:
        return ec2.describe_instances(InstanceIds=[instance])["Reservations"][0]["Instances"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return None
        raise


def _describe_volume(ec2, volume: str) -> dict:
    return ec2.describe_volumes(VolumeIds=[volume])["Volumes"][0]


def _poll_until(probe, predicate, *, timeout_s=60.0, interval_s=1.0, description="condition"):
    """Poll probe() until predicate(result) is truthy; return the final result (raises on timeout)."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _delete(fn, **kwargs) -> None:
    """Call a delete_* with a bounded retry, because EC2 dependencies clear asynchronously."""
    deadline = time.monotonic() + 300.0
    while True:
        try:
            fn(**kwargs)
            return
        except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
            if time.monotonic() >= deadline:
                raise RuntimeError(f"{fn.__name__}({kwargs}) failed: {exc}") from exc
            time.sleep(5.0)


def _delete_volume(ec2, volume: str) -> None:
    """Detach if needed, wait for available, then delete."""
    deadline = time.monotonic() + 300.0
    while time.monotonic() < deadline:
        try:
            v = ec2.describe_volumes(VolumeIds=[volume])["Volumes"][0]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidVolume.NotFound":
                raise
            return
        if v["State"] == "available":
            break
        if v["Attachments"] and v["Attachments"][0]["State"] not in ("detaching",):
            try:
                ec2.detach_volume(VolumeId=volume, Force=True)
            except ClientError as err:
                error = err.response["Error"]
                if (
                    error["Code"] != "InvalidVolume.NotFound"
                    and not (error["Code"] == "IncorrectState" and "is in the 'available' state" in error.get("Message", ""))
                ):
                    raise
        time.sleep(5.0)
    _delete(ec2.delete_volume, VolumeId=volume)


def _terminate(ec2, instance: str) -> None:
    """Terminate and WAIT: the subnet and security group cannot be deleted while the ENI lives."""
    try:
        ec2.terminate_instances(InstanceIds=[instance])
    except Exception as exc:  # noqa: BLE001
        teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
        if teardown_code not in ("InvalidInstanceID.NotFound",):
            raise RuntimeError(f"could not terminate {instance}: {exc}") from exc
        return
    deadline = time.monotonic() + 420.0
    while time.monotonic() < deadline:
        try:
            state = _describe_instance(ec2, instance)["State"]["Name"]
        except ClientError as err:
            if err.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
                raise
            return
        if state == "terminated":
            return
        time.sleep(5.0)
    raise RuntimeError(f"instance {instance} did not reach terminated in time")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
