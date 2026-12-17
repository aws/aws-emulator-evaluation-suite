"""register-image-nitrotpm-with-legacy-bios-boot-mode-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "register-image-nitrotpm-with-legacy-bios-boot-mode-rejected"
GROUP = "images"
SERVICES = ["ec2"]

_ROOT = "/dev/xvda"
_REFUSAL = ("InvalidParameterValue", "Invalid bootMode value 'legacy-bios' for tpmSupport.")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(read, done, what: str, *, budget_s: float):
    """Poll ``read`` until ``done`` holds on its value; raise with the last value otherwise."""
    deadline = time.monotonic() + budget_s
    delay = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: not reached in {budget_s:.0f}s, last {value!r}")
        time.sleep(delay)
        delay = min(2.0, delay * 1.5)


def _refusal(ctx, ec2, call):
    """(code, message) the call is refused with. A success deregisters the image it made, then raises."""
    try:
        made = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    leaked = made.get("ImageId")
    if leaked:
        ctx.on_cleanup(
            _teardown(lambda i=leaked: ec2.deregister_image(ImageId=i), "InvalidAMIID.NotFound")
        )
    raise AssertionError(f"RegisterImage was expected to be refused but returned {made!r}")


def _register(ec2, name: str, snap_id: str, boot_mode: str, marker):
    return ec2.register_image(
        Name=name,
        Architecture="x86_64",
        BootMode=boot_mode,
        TpmSupport="v2.0",
        EnaSupport=True,
        VirtualizationType="hvm",
        RootDeviceName=_ROOT,
        BlockDeviceMappings=[{"DeviceName": _ROOT, "Ebs": {"SnapshotId": snap_id}}],
        TagSpecifications=[{"ResourceType": "image", "Tags": marker}],
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """NitroTPM needs UEFI: RegisterImage with TpmSupport v2.0 and BootMode legacy-bios is refused
    with InvalidParameterValue and registers nothing, while the same request with BootMode
    uefi registers an image that reads back with TpmSupport v2.0.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/enable-nitrotpm-prerequisites.html
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-ami-tpm-")
    marker = [{"Key": "sim2real", "Value": label}]

    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
    )
    assert zones, "the region reports no available Availability Zone"
    vol_id = ec2.create_volume(
        AvailabilityZone=zones[0],
        Size=1,
        VolumeType="gp3",
        TagSpecifications=[{"ResourceType": "volume", "Tags": marker}],
    )["VolumeId"]
    assert re.fullmatch(r"vol-[0-9a-f]{8,17}", vol_id), f"unexpected volume id {vol_id!r}"
    ctx.on_cleanup(
        _teardown(lambda v=vol_id: ec2.delete_volume(VolumeId=v), "InvalidVolume.NotFound")
    )
    _until(
        lambda: ec2.describe_volumes(VolumeIds=[vol_id])["Volumes"][0]["State"],
        lambda s: s == "available",
        "volume available",
        budget_s=180,
    )
    snap_id = ec2.create_snapshot(
        VolumeId=vol_id,
        Description=f"{label} source",
        TagSpecifications=[{"ResourceType": "snapshot", "Tags": marker}],
    )["SnapshotId"]
    assert re.fullmatch(r"snap-[0-9a-f]{8,17}", snap_id), f"unexpected snapshot id {snap_id!r}"
    ctx.on_cleanup(
        _teardown(lambda s=snap_id: ec2.delete_snapshot(SnapshotId=s), "InvalidSnapshot.NotFound")
    )
    _until(
        lambda: ec2.describe_snapshots(SnapshotIds=[snap_id])["Snapshots"][0]["State"],
        lambda s: s == "completed",
        "snapshot completed",
        budget_s=600,
    )

    refused_name = f"{label}-bios"
    got = _refusal(ctx, ec2, lambda: _register(ec2, refused_name, snap_id, "legacy-bios", marker))
    assert got == _REFUSAL, f"expected refusal {_REFUSAL!r}, got {got!r}"

    control_name = f"{label}-uefi"
    image_id = _register(ec2, control_name, snap_id, "uefi", marker)["ImageId"]
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", image_id), f"unexpected image id {image_id!r}"
    ctx.on_cleanup(
        _teardown(lambda i=image_id: ec2.deregister_image(ImageId=i), "InvalidAMIID.NotFound")
    )
    control = _until(
        lambda: (ec2.describe_images(ImageIds=[image_id])["Images"] or [{}])[0],
        lambda i: i.get("State") == "available",
        "control image available",
        budget_s=300,
    )
    pair = (control.get("BootMode"), control.get("TpmSupport"))
    assert pair == ("uefi", "v2.0"), f"control image should read (uefi, v2.0), got {pair!r}"

    # The control is listed by name, so the same read finding nothing under the refused name
    # is an absence and not a listing that misses everything.
    listed = _until(
        lambda: ec2.describe_images(
            Owners=["self"], Filters=[{"Name": "name", "Values": [control_name, refused_name]}]
        )["Images"],
        lambda imgs: len(imgs) > 0,
        "owned images listed by name",
        budget_s=120,
    )
    names = sorted(i["Name"] for i in listed)
    assert names == [control_name], (
        f"only the uefi control should be registered; the name read listed {names!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
