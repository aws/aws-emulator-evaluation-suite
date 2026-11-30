"""ec2-cross-az-volume-attach-rejected-invalidvolume-zonemismatch."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ec2-cross-az-volume-attach-rejected-invalidvolume-zonemismatch"
GROUP = "instance-storage"
SERVICES = ["ec2"]

_TYPE = "t3.micro"
_TAGS = [{"Key": "Name", "Value": "sim2real-scn-zonemismatch"}]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Multi-Attach-enabled volume in another AZ is rejected exactly like a plain one.

    The flag widens which instances may share a volume, never which zone it may cross; the same-zone
    volume, also Multi-Attach-enabled, still attaches to confirm only the zone was ever broken.
    """
    ec2 = ctx.client("ec2")

    # TWO zones are derived, and both halves matter: describe_instance_type_offerings says nothing
    # about zone state, describe_availability_zones says nothing about instance types.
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
        f"this check needs two distinct available AZs offering {_TYPE!r}; {ctx.region} offers "
        f"{sorted(offered)!r} of which {usable!r} are available"
    )
    home_az, other_az = usable[0], usable[1]

    vpc = ec2.create_vpc(
        CidrBlock="10.43.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": _TAGS}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _delete(ec2.delete_vpc, "InvalidVpcID.NotFound", VpcId=vpc))
    subnet = ec2.create_subnet(
        VpcId=vpc,
        CidrBlock="10.43.1.0/24",
        AvailabilityZone=home_az,
        TagSpecifications=[{"ResourceType": "subnet", "Tags": _TAGS}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _delete(ec2.delete_subnet, "InvalidSubnetID.NotFound", SubnetId=subnet))

    ami = ec2.describe_images(
        Owners=["amazon"],
        Filters=[
            {"Name": "name", "Values": ["al2023-ami-2023.*-kernel-6.1-x86_64"]},
            {"Name": "state", "Values": ["available"]},
        ],
    )["Images"]
    assert ami, f"no Amazon Linux 2023 x86_64 AMI is available in {ctx.region}"
    image_id = sorted(ami, key=lambda i: i["CreationDate"])[-1]["ImageId"]

    # --- full setup: a running instance in home_az, and two volumes, one per zone.
    instance = ec2.run_instances(
        ImageId=image_id,
        InstanceType=_TYPE,
        MinCount=1,
        MaxCount=1,
        SubnetId=subnet,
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
    assert running["Placement"]["AvailabilityZone"] == home_az, (
        f"the instance must be in {home_az!r} for the mismatch to be the only difference, it is in "
        f"{running['Placement']['AvailabilityZone']!r}"
    )

    far = _make_volume(ctx, ec2, other_az)
    near = _make_volume(ctx, ec2, home_az)

    # --- break exactly one thing: the volume's zone. Same instance, same device, same size, same
    #     Multi-Attach-enabled io2 type on both legs.
    code, message = _error(lambda: ec2.attach_volume(Device="/dev/sdf", InstanceId=instance, VolumeId=far))
    assert code == "InvalidVolume.ZoneMismatch", (
        f"attaching a Multi-Attach volume in {other_az!r} to an instance in {home_az!r} must be "
        f"rejected InvalidVolume.ZoneMismatch, got {code!r}: {message!r}"
    )
    expected_message = f"The volume '{far}' is not in the same availability zone as instance '{instance}'"
    assert message == expected_message, f"expected message {expected_message!r}, got {message!r}"

    # --- the effect is absent: the far volume is untouched, and the instance gained no device.
    far_after = _describe_volume(ec2, far)
    assert far_after["State"] == "available", (
        f"the rejected volume must stay 'available', it reports {far_after['State']!r}"
    )
    assert far_after["Attachments"] == [], (
        f"the rejected volume records attachments {far_after['Attachments']!r}"
    )
    assert far_after["MultiAttachEnabled"] is True, (
        f"the rejected volume must still report MultiAttachEnabled True, got "
        f"{far_after['MultiAttachEnabled']!r} -- the zone check must fire before Multi-Attach ever "
        f"matters"
    )
    devices = [m["DeviceName"] for m in _describe_instance(ec2, instance)["BlockDeviceMappings"]]
    assert "/dev/sdf" not in devices, (
        f"the instance gained /dev/sdf from the rejected attach: {devices!r}"
    )

    # --- the positive control: the same-zone Multi-Attach volume attaches to the same device on
    #     the same instance, so only the zone was ever the problem.
    ec2.attach_volume(Device="/dev/sdf", InstanceId=instance, VolumeId=near)
    attached = _poll_until(
        lambda: _describe_volume(ec2, near),
        lambda v: v["Attachments"] and v["Attachments"][0]["State"] == "attached",
        timeout_s=180.0,
        interval_s=3.0,
        description=f"volume {near} attaches to {instance}",
    )
    assert attached["Attachments"][0]["InstanceId"] == instance, (
        f"the control volume attached to {attached['Attachments'][0]['InstanceId']!r}"
    )
    assert attached["Attachments"][0]["Device"] == "/dev/sdf", (
        f"the control volume attached at {attached['Attachments'][0]['Device']!r}, the same device "
        f"the rejected call asked for"
    )


def _error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises.

    Raises when the call SUCCEEDS instead of returning a falsy sentinel: an emulator accepting input
    real AWS rejects is the strongest signal there is.
    """
    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _make_volume(ctx, ec2, az: str) -> str:
    volume = ec2.create_volume(
        AvailabilityZone=az,
        Size=4,
        VolumeType="io2",
        Iops=100,
        MultiAttachEnabled=True,
        TagSpecifications=[{"ResourceType": "volume", "Tags": _TAGS}],
    )["VolumeId"]
    ctx.on_cleanup(lambda: _delete_volume(ec2, volume))
    _poll_until(
        lambda: _describe_volume(ec2, volume)["State"],
        lambda s: s == "available",
        timeout_s=180.0,
        interval_s=3.0,
        description=f"volume {volume} in {az} becomes available",
    )
    return volume


def _describe_instance(ec2, instance: str):
    """The instance, or None while EC2 has not yet propagated the id.

    MEASURED on real AWS: DescribeInstances immediately after RunInstances raises
    InvalidInstanceID.NotFound for a few seconds. Only that one code is swallowed, and only inside a
    poll -- anything else is a real failure and must propagate.
    """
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


def _delete(fn, *not_found: str, **kwargs) -> None:
    """Call a delete_* with a bounded retry, because EC2 dependencies clear asynchronously.

    Only one of ``not_found`` means the resource is already gone; anything else raises once the
    deadline runs out.
    """
    deadline = time.monotonic() + 300.0
    while True:
        try:
            fn(**kwargs)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            if time.monotonic() >= deadline:
                raise
            time.sleep(5.0)


def _delete_volume(ec2, volume: str) -> None:
    """Detach if needed, wait for available, then delete; a stuck detach or delete raises."""
    deadline = time.monotonic() + 300.0
    while time.monotonic() < deadline:
        try:
            v = ec2.describe_volumes(VolumeIds=[volume])["Volumes"][0]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "InvalidVolume.NotFound":
                return
            raise
        if v["State"] == "available":
            break
        attachment = v["Attachments"][0] if v["Attachments"] else None
        if attachment and attachment["State"] not in ("detaching",):
            # a Multi-Attach-enabled volume's DetachVolume requires InstanceId.
            ec2.detach_volume(VolumeId=volume, InstanceId=attachment["InstanceId"], Force=True)
        time.sleep(5.0)
    else:
        raise AssertionError(f"volume {volume} did not reach 'available' to delete within 300s")
    _delete(ec2.delete_volume, "InvalidVolume.NotFound", VolumeId=volume)


def _terminate(ec2, instance: str) -> None:
    """Terminate and WAIT: the subnet cannot be deleted while the ENI lives."""
    ec2.terminate_instances(InstanceIds=[instance])
    deadline = time.monotonic() + 420.0
    while time.monotonic() < deadline:
        state = _describe_instance(ec2, instance)
        if state is None or state["State"]["Name"] == "terminated":
            return
        time.sleep(5.0)
    raise AssertionError(f"instance {instance} did not reach 'terminated' within 420s")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
