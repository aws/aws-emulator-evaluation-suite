"""describe-images-executable-by-scopes-out-an-own-unshared-image."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-images-executable-by-scopes-out-an-own-unshared-image"
GROUP = "scoping"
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


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ExecutableBy scopes DescribeImages to images with an explicit launch permission, so an own
    private image with none is left out for self, the account id and all, yet listed by owner;
    an explicit self grant then brings it into the self and account-id scopes.
    """
    ec2 = ctx.client("ec2")
    image = _own_image(ctx, ec2)

    def ids(**kw) -> list:
        return sorted(i["ImageId"] for i in ec2.describe_images(ImageIds=[image], **kw)["Images"])

    owned = ids(Owners=["self"])
    assert owned == [image], f"Owners=['self'] listed {owned!r}, expected the own image"

    perms = ec2.describe_image_attribute(ImageId=image, Attribute="launchPermission")
    granted = perms.get("LaunchPermissions")
    assert granted == [], f"a new private image carries launch permissions {granted!r}, expected none"

    for scope in ("self", ctx.account, "all"):
        listed = ids(ExecutableUsers=[scope])
        assert listed == [], (
            f"ExecutableUsers=[{'the account id' if scope == ctx.account else scope!r}] listed "
            f"{listed!r}; an image with no launch permission must be left out"
        )

    public = ids(Filters=[{"Name": "is-public", "Values": ["true"]}])
    assert public == [], f"the is-public=true filter listed the private image: {public!r}"
    private = ids(Filters=[{"Name": "is-public", "Values": ["false"]}])
    assert private == [image], f"the is-public=false filter listed {private!r}, expected the own image"

    unscoped = ids()
    assert unscoped == [image], f"DescribeImages with no owner scope listed {unscoped!r}"

    # Control: an explicit grant to the own account is what brings the image into the scope.
    me = {"UserId": ctx.account}
    ec2.modify_image_attribute(ImageId=image, LaunchPermission={"Add": [me]})
    ctx.on_cleanup(_teardown(
        lambda i=image: ec2.modify_image_attribute(ImageId=i, LaunchPermission={"Remove": [me]}),
        "InvalidAMIID.NotFound",
    ))
    shared = _wait_for(lambda: ids(ExecutableUsers=["self"]), lambda v: v == [image],
                       "ExecutableUsers=['self'] after an explicit self grant", ctx)
    assert shared == [image], f"ExecutableUsers=['self'] listed {shared!r} after the self grant"
    by_id = ids(ExecutableUsers=[ctx.account])
    assert by_id == [image], f"ExecutableUsers=[the account id] listed {by_id!r} after the self grant"
    still_private = ids(ExecutableUsers=["all"])
    assert still_private == [], f"ExecutableUsers=['all'] listed {still_private!r} after a self grant"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
