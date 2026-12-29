"""describe-images-executable-by-follows-a-self-launch-permission-grant."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-images-executable-by-follows-a-self-launch-permission-grant"
GROUP = "launch-permission"
SERVICES = ["ec2"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(read, done, what: str, ctx, cap: float = 600.0):
    """Poll ``read()`` until ``done(value)``; raise naming ``what`` and the last value on timeout."""
    left = ctx.time_left()
    budget = cap if left is None else max(5.0, min(cap, left - 120.0))
    deadline = time.monotonic() + budget
    value = read()
    while not done(value):
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not settle within {budget:.0f}s; last read {value!r}")
        time.sleep(2)
        value = read()
    return value


def _delete_snapshot(ec2, snap_id: str) -> None:
    """Delete the snapshot; a just-deregistered image can hold it briefly, so retry that code."""
    for attempt in range(8):
        try:
            ec2.delete_snapshot(SnapshotId=snap_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidSnapshot.NotFound":
                return
            if code != "InvalidSnapshot.InUse" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 20))


def _own_image(ctx, ec2) -> str:
    """Register a private AMI from a 1 GiB snapshot the check makes; every piece is torn down."""
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z.get("ZoneType", "availability-zone") == "availability-zone"
    )
    assert zones, "the region reports no available availability zone"
    name = ctx.unique_name("sim2real-amiown-")
    tag = [{"Key": "sim2real", "Value": "1"}, {"Key": "Name", "Value": name}]

    vol = ec2.create_volume(
        AvailabilityZone=zones[0], Size=1, VolumeType="gp3",
        TagSpecifications=[{"ResourceType": "volume", "Tags": tag}],
    )["VolumeId"]
    ctx.on_cleanup(_teardown(lambda v=vol: ec2.delete_volume(VolumeId=v), "InvalidVolume.NotFound"))
    assert re.fullmatch(r"vol-[0-9a-f]{8,17}", vol), f"CreateVolume returned VolumeId {vol!r}"
    _wait_for(
        lambda: ec2.describe_volumes(VolumeIds=[vol])["Volumes"][0]["State"],
        lambda s: s == "available", f"volume {vol}", ctx,
    )

    snap = ec2.create_snapshot(
        VolumeId=vol, Description=f"{name} root",
        TagSpecifications=[{"ResourceType": "snapshot", "Tags": tag}],
    )["SnapshotId"]
    ctx.on_cleanup(lambda s=snap: _delete_snapshot(ec2, s))
    assert re.fullmatch(r"snap-[0-9a-f]{8,17}", snap), f"CreateSnapshot returned SnapshotId {snap!r}"
    _wait_for(
        lambda: ec2.describe_snapshots(SnapshotIds=[snap])["Snapshots"][0]["State"],
        lambda s: s == "completed", f"snapshot {snap}", ctx,
    )

    image = ec2.register_image(
        Name=name, Description=f"{name} image", Architecture="x86_64",
        RootDeviceName="/dev/xvda", VirtualizationType="hvm", EnaSupport=True,
        BlockDeviceMappings=[{
            "DeviceName": "/dev/xvda",
            "Ebs": {"SnapshotId": snap, "VolumeType": "gp3", "DeleteOnTermination": True},
        }],
        TagSpecifications=[{"ResourceType": "image", "Tags": tag}],
    )["ImageId"]
    ctx.on_cleanup(_teardown(lambda i=image: ec2.deregister_image(ImageId=i), "InvalidAMIID.NotFound"))
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", image), f"RegisterImage returned ImageId {image!r}"
    _wait_for(
        lambda: [i["State"] for i in ec2.describe_images(ImageIds=[image])["Images"]],
        lambda s: s == ["available"], f"image {image}", ctx,
    )
    return image


def _grants(ec2, image: str) -> list:
    perms = ec2.describe_image_attribute(ImageId=image, Attribute="launchPermission")
    return perms.get("LaunchPermissions") or []


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An explicit launch permission the owner grants its own account brings its private image into
    DescribeImages ExecutableBy self, and removing the grant takes it out again.
    """
    ec2 = ctx.client("ec2")
    image = _own_image(ctx, ec2)
    me = {"UserId": ctx.account}

    def ids(**kw) -> list:
        return sorted(i["ImageId"] for i in ec2.describe_images(ImageIds=[image], **kw)["Images"])

    before = ids(ExecutableUsers=["self"])
    assert before == [], f"ExecutableUsers=['self'] listed {before!r} before any grant"

    ec2.modify_image_attribute(ImageId=image, LaunchPermission={"Add": [me]})
    ctx.on_cleanup(_teardown(
        lambda i=image: ec2.modify_image_attribute(ImageId=i, LaunchPermission={"Remove": [me]}),
        "InvalidAMIID.NotFound",
    ))
    granted = _wait_for(lambda: _grants(ec2, image), lambda g: me in g, "the self grant", ctx)
    assert granted == [me], f"launch permissions after the self grant are {granted!r}, expected only it"

    by_self = _wait_for(lambda: ids(ExecutableUsers=["self"]), lambda v: v == [image],
                        "ExecutableUsers=['self'] after the grant", ctx)
    assert by_self == [image], f"ExecutableUsers=['self'] listed {by_self!r} after the grant"
    by_account = ids(ExecutableUsers=[ctx.account])
    assert by_account == [image], f"ExecutableUsers=[the account id] listed {by_account!r} after the grant"
    public = ids(ExecutableUsers=["all"])
    assert public == [], f"a self grant made the image public: ExecutableUsers=['all'] listed {public!r}"

    ec2.modify_image_attribute(ImageId=image, LaunchPermission={"Remove": [me]})
    revoked = _wait_for(lambda: _grants(ec2, image), lambda g: me not in g, "the removal", ctx)
    assert revoked == [], f"launch permissions after the removal are {revoked!r}, expected none"
    after = _wait_for(lambda: ids(ExecutableUsers=["self"]), lambda v: v == [],
                      "ExecutableUsers=['self'] after the removal", ctx)
    assert after == [], f"ExecutableUsers=['self'] still listed {after!r} after the removal"
    owned = ids(Owners=["self"])
    assert owned == [image], f"Owners=['self'] listed {owned!r}; the grant change must not hide the image"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
