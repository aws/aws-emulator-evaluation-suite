"""attach-image-watermark-name-outside-character-set-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "attach-image-watermark-name-outside-character-set-rejected"
GROUP = "ami-watermarks"
SERVICES = ["ec2"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a call that succeeds raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the watermark was expected to be refused, but the call returned {answer!r}")


def _wait(read, settled, what: str, budget_s: float):
    """Read until ``settled(value)``; raise naming ``what`` and the last value."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if settled(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _deadline(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 90.0))


def _keys(ec2, image_id: str) -> set:
    found = ec2.describe_images(ImageIds=[image_id])["Images"][0]
    return {w["WatermarkKey"] for w in found.get("ImageWatermarks", [])}


def _owned_image(ctx, ec2) -> str:
    """A private image registered over a snapshot of a new 1 GiB volume."""
    labels = [{"Key": "sim2real", "Value": CHECK}]
    zone = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])[0]
    vol = ec2.create_volume(AvailabilityZone=zone, Size=1, VolumeType="gp3",
                            TagSpecifications=[{"ResourceType": "volume", "Tags": labels}])["VolumeId"]
    ctx.on_cleanup(_teardown(lambda v=vol: ec2.delete_volume(VolumeId=v), "InvalidVolume.NotFound"))
    assert re.fullmatch(r"vol-[0-9a-f]{8,17}", vol), f"CreateVolume returned {vol!r}"
    _wait(lambda: ec2.describe_volumes(VolumeIds=[vol])["Volumes"][0]["State"], lambda s: s == "available",
          "volume available", _deadline(ctx, 120.0))
    snap = ec2.create_snapshot(VolumeId=vol, Description="sim2real watermark name",
                               TagSpecifications=[{"ResourceType": "snapshot", "Tags": labels}])["SnapshotId"]
    ctx.on_cleanup(_teardown(lambda s=snap: ec2.delete_snapshot(SnapshotId=s), "InvalidSnapshot.NotFound"))
    assert re.fullmatch(r"snap-[0-9a-f]{8,17}", snap), f"CreateSnapshot returned {snap!r}"
    _wait(lambda: ec2.describe_snapshots(SnapshotIds=[snap])["Snapshots"][0]["State"],
          lambda s: s == "completed", "snapshot completed", _deadline(ctx, 400.0))
    ami = ec2.register_image(
        Name=ctx.unique_name("sim2real-wm-name-"), Architecture="x86_64", RootDeviceName="/dev/xvda",
        VirtualizationType="hvm", EnaSupport=True,
        BlockDeviceMappings=[{"DeviceName": "/dev/xvda", "Ebs": {"SnapshotId": snap}}],
        TagSpecifications=[{"ResourceType": "image", "Tags": labels}],
    )["ImageId"]
    ctx.on_cleanup(_teardown(lambda i=ami: ec2.deregister_image(ImageId=i), "InvalidAMIID.NotFound",
                             "InvalidAMIID.Unavailable"))
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", ami), f"RegisterImage returned {ami!r}"
    _wait(lambda: ec2.describe_images(ImageIds=[ami])["Images"][0]["State"], lambda s: s == "available",
          "image available", _deadline(ctx, 300.0))
    return ami


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """AttachImageWatermark refuses a name holding a character outside the documented set and the
    image keeps no watermark, while the same name with an underscore in its place is attached.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ami-watermark.html
    """
    ec2 = ctx.client("ec2")
    image = _owned_image(ctx, ec2)
    stem = ctx.unique_name("sim2real-origin")
    bad = f"{stem}#approved"
    good = f"{stem}_approved"

    got = _refusal(lambda: ec2.attach_image_watermark(ImageId=image, WatermarkName=bad))
    rule = ("The watermark name isn't valid. The name must be 3-128 characters and can contain only "
            "letters (A-Z, a-z), numbers (0-9), spaces, and the following characters: () [] . / - ' @ _.")
    assert got == ("InvalidParameter", rule), f"a name containing '#' answered {got!r}"
    after_refusal = _keys(ec2, image)
    assert after_refusal == set(), f"the refused name left watermarks {sorted(after_refusal)!r}"

    key = ec2.attach_image_watermark(ImageId=image, WatermarkName=good)["WatermarkKey"]
    assert key == f"{ctx.account}:{good}", f"the legal neighbour was attached as {key!r}"
    listed = _wait(lambda: _keys(ec2, image), lambda keys: key in keys, "the attached watermark listed",
                   _deadline(ctx, 120.0))
    assert listed == {key}, f"the image lists watermarks {sorted(listed)!r}, expected only the legal one"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
