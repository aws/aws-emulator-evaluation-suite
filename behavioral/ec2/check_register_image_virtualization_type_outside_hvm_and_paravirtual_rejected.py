"""register-image-virtualization-type-outside-hvm-and-paravirtual-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "register-image-virtualization-type-outside-hvm-and-paravirtual-rejected"
GROUP = "images"
SERVICES = ["ec2"]

_ROOT = "/dev/xvda"


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success is itself a failure."""
    try:
        out = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"expected the request to be refused, but it returned {out!r}")


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return go


def _tagged(kind: str, name: str) -> list[dict]:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": name},
                                            {"Key": "Name", "Value": name}]}]


def _poll(read, done, what: str, budget_s: float):
    """Call ``read`` until ``done`` holds for its answer, backing off from 2 s."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        got = read()
        if done(got):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never settled; last answer {got!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _register(ec2, name: str, snapshot_id: str, **extra) -> dict:
    return ec2.register_image(
        Name=name, Architecture="x86_64", RootDeviceName=_ROOT, EnaSupport=True,
        BlockDeviceMappings=[{"DeviceName": _ROOT, "Ebs": {"SnapshotId": snapshot_id,
                                                          "DeleteOnTermination": True}}],
        TagSpecifications=_tagged("image", name), **extra,
    )


def _image_ids(ec2, image_ids: list[str], virtualization: str) -> list[str]:
    found = ec2.describe_images(
        ImageIds=image_ids, Filters=[{"Name": "virtualization-type", "Values": [virtualization]}],
    )["Images"]
    return sorted(i["ImageId"] for i in found)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An image is hvm or paravirtual (hvm when RegisterImage names none): any other value is refused
    and registers nothing, and the virtualization-type filter selects each image by its own type.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeImages.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-virt-")
    zone = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert zone, "no available zone is listed in the region"

    volume_id = ec2.create_volume(AvailabilityZone=zone[0], Size=1, VolumeType="gp3",
                                  TagSpecifications=_tagged("volume", name))["VolumeId"]
    ctx.on_cleanup(_teardown(lambda v=volume_id: ec2.delete_volume(VolumeId=v),
                             "InvalidVolume.NotFound"))
    _poll(lambda: ec2.describe_volumes(VolumeIds=[volume_id])["Volumes"][0]["State"],
          lambda s: s == "available", "the volume", 120.0)

    snapshot_id = ec2.create_snapshot(VolumeId=volume_id,
                                      TagSpecifications=_tagged("snapshot", name))["SnapshotId"]
    ctx.on_cleanup(_teardown(lambda s=snapshot_id: ec2.delete_snapshot(SnapshotId=s),
                             "InvalidSnapshot.NotFound"))
    assert re.fullmatch(r"snap-[0-9a-f]{8,17}", snapshot_id), f"snapshot id shape: {snapshot_id!r}"
    _poll(lambda: ec2.describe_snapshots(SnapshotIds=[snapshot_id])["Snapshots"][0]["State"],
          lambda s: s == "completed", "the snapshot", 600.0)

    hvm_name, pv_name, bad_name, bare_name = (f"{name}-hvm", f"{name}-pv", f"{name}-xen", f"{name}-bare")
    hvm = _register(ec2, hvm_name, snapshot_id, VirtualizationType="hvm")["ImageId"]
    ctx.on_cleanup(_teardown(lambda i=hvm: ec2.deregister_image(ImageId=i), "InvalidAMIID.NotFound"))
    pv = _register(ec2, pv_name, snapshot_id, VirtualizationType="paravirtual")["ImageId"]
    ctx.on_cleanup(_teardown(lambda i=pv: ec2.deregister_image(ImageId=i), "InvalidAMIID.NotFound"))
    bare = _register(ec2, bare_name, snapshot_id)["ImageId"]
    ctx.on_cleanup(_teardown(lambda i=bare: ec2.deregister_image(ImageId=i), "InvalidAMIID.NotFound"))
    for image_id in (hvm, pv, bare):
        assert re.fullmatch(r"ami-[0-9a-f]{8,17}", image_id), f"image id shape: {image_id!r}"

    got = _refusal(lambda: _register(ec2, bad_name, snapshot_id, VirtualizationType="xen"))
    assert got == ("InvalidParameterValue", "Invalid value 'xen' for virtualizationType."), (
        f"registering with virtualization type 'xen' answered {got!r}"
    )

    mine = [hvm, pv, bare]
    images = _poll(lambda: ec2.describe_images(ImageIds=mine)["Images"],
                   lambda imgs: len(imgs) == 3, "the registered images", 120.0)
    kinds = {i["ImageId"]: i["VirtualizationType"] for i in images}
    assert kinds == {hvm: "hvm", pv: "paravirtual", bare: "hvm"}, (
        f"virtualization types read back {kinds!r}; expected hvm, paravirtual and hvm for the default"
    )

    by_hvm = _image_ids(ec2, mine, "hvm")
    by_pv = _image_ids(ec2, mine, "paravirtual")
    assert by_hvm == sorted([hvm, bare]), f"the hvm filter selected {by_hvm!r}"
    assert by_pv == [pv], f"the paravirtual filter selected {by_pv!r}"

    def listed(pattern: str) -> list[str]:
        return sorted(i["Name"] for i in ec2.describe_images(
            Owners=["self"], Filters=[{"Name": "name", "Values": [pattern]}])["Images"])

    _poll(lambda: listed(f"{name}-*"),
          lambda got: {hvm_name, pv_name, bare_name} <= set(got), "the images listed by name", 120.0)

    # The accepted images list by now; the refused name stays absent on every later read.
    for _ in range(4):
        time.sleep(5.0)
        refused = listed(bad_name)
        assert refused == [], f"the refused registration's name lists {len(refused)} image(s)"

    names = listed(f"{name}-*")
    assert names == sorted([hvm_name, pv_name, bare_name]), (
        f"images of this run listed by name are {names!r}; the refused one must not be among them"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
