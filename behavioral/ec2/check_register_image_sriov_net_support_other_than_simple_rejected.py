"""register-image-sriov-net-support-other-than-simple-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "register-image-sriov-net-support-other-than-simple-rejected"
GROUP = "image-attributes"
SERVICES = ["ec2"]

_DEVICE = "/dev/xvda"
_LEGAL = "simple"
_ILLEGAL = "enabled"
_EXPECTED_CODE = "InvalidParameterValue"
_EXPECTED_MESSAGE = f"Invalid value '{_ILLEGAL}' for sriovNetSupport."


def _labelled(name: str) -> list[dict]:
    return [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}]


class _Ids:
    """Every image this check got back, so a wrongly accepted registration is deregistered too."""

    def __init__(self, ctx, ec2) -> None:
        self.ctx, self.ec2 = ctx, ec2

    def keep(self, image_id: str) -> None:
        def _undo() -> None:
            try:
                self.ec2.deregister_image(ImageId=image_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "InvalidAMIID.NotFound":
                    raise
        self.ctx.on_cleanup(_undo)


def _remaining(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 30.0))


def _settle(look, finished, *, seconds: float, what: str):
    """Read ``look`` now and every 2 s until ``finished``; raise with the last read on timeout."""
    end_at = time.monotonic() + seconds
    while True:
        value = look()
        if finished(value):
            return value
        if time.monotonic() >= end_at:
            raise AssertionError(f"waited {seconds:.0f}s for {what}; last read {value!r}")
        time.sleep(2)


def _state_of(fetch, missing: str, placeholder: str):
    try:
        return fetch()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != missing:
            raise
        return placeholder


def _drop_snapshot(ec2, sid: str) -> None:
    for i in range(9):
        try:
            ec2.delete_snapshot(SnapshotId=sid)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidSnapshot.NotFound":
                return
            if code != "InvalidSnapshot.InUse" or i == 8:
                raise
        time.sleep(min(3 * 2 ** i, 30))


def _drop_volume(ec2, vid: str) -> None:
    try:
        ec2.delete_volume(VolumeId=vid)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidVolume.NotFound":
            raise


def _own_images(ec2, image_name: str) -> list[str]:
    pages = ec2.get_paginator("describe_images").paginate(
        Owners=["self"], Filters=[{"Name": "name", "Values": [image_name]}])
    return [img["ImageId"] for page in pages for img in page["Images"]]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """RegisterImage refuses a SriovNetSupport value other than 'simple' with InvalidParameterValue
    and registers nothing, while the identical request carrying 'simple' registers the image.
    """
    ec2 = ctx.client("ec2")
    images = _Ids(ctx, ec2)
    base = ctx.unique_name("sim2real-sriovbad-")

    zone = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])[0]
    volume = ec2.create_volume(AvailabilityZone=zone, Size=1, VolumeType="gp3",
                               TagSpecifications=[{"ResourceType": "volume", "Tags": _labelled(base)}])["VolumeId"]
    ctx.on_cleanup(lambda: _drop_volume(ec2, volume))
    assert re.fullmatch(r"vol-[0-9a-f]{8,17}", volume), f"CreateVolume returned {volume!r}"
    _settle(lambda: _state_of(lambda: ec2.describe_volumes(VolumeIds=[volume])["Volumes"][0]["State"],
                              "InvalidVolume.NotFound", "creating"),
            lambda s: s == "available", seconds=_remaining(ctx, 300.0), what=f"volume {volume}")
    snapshot = ec2.create_snapshot(VolumeId=volume, Description="sim2real refused registration",
                                   TagSpecifications=[{"ResourceType": "snapshot", "Tags": _labelled(base)}],
                                   )["SnapshotId"]
    ctx.on_cleanup(lambda: _drop_snapshot(ec2, snapshot))
    assert re.fullmatch(r"snap-[0-9a-f]{8,17}", snapshot), f"CreateSnapshot returned {snapshot!r}"
    _settle(lambda: _state_of(lambda: ec2.describe_snapshots(SnapshotIds=[snapshot])["Snapshots"][0]["State"],
                              "InvalidSnapshot.NotFound", "pending"),
            lambda s: s == "completed", seconds=_remaining(ctx, 600.0), what=f"snapshot {snapshot}")

    def _request(value: str) -> dict:
        return ec2.register_image(
            Name=base, Architecture="x86_64", VirtualizationType="hvm", RootDeviceName=_DEVICE,
            BlockDeviceMappings=[{"DeviceName": _DEVICE, "Ebs": {"SnapshotId": snapshot,
                                                                 "DeleteOnTermination": True}}],
            SriovNetSupport=value,
            TagSpecifications=[{"ResourceType": "image", "Tags": _labelled(base)}],
        )

    try:
        accepted = _request(_ILLEGAL)
    except ClientError as exc:
        refusal = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        images.keep(accepted["ImageId"])
        raise AssertionError(f"SriovNetSupport={_ILLEGAL!r} was accepted as image {accepted['ImageId']!r}")
    assert refusal == (_EXPECTED_CODE, _EXPECTED_MESSAGE), (
        f"SriovNetSupport={_ILLEGAL!r} was refused with {refusal!r}, expected "
        f"{(_EXPECTED_CODE, _EXPECTED_MESSAGE)!r}")
    leaked = _own_images(ec2, base)
    assert leaked == [], f"the refused registration left images named {base!r}: {leaked!r}"

    created = _request(_LEGAL)["ImageId"]
    images.keep(created)
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", created), f"RegisterImage returned {created!r}"
    listed = _settle(lambda: _own_images(ec2, base), lambda ids: bool(ids),
                     seconds=_remaining(ctx, 120.0), what=f"image {base} listed")
    assert listed == [created], f"images named {base!r} are {listed!r}, expected only {created!r}"
    view = ec2.describe_images(ImageIds=[created])["Images"][0]
    assert view.get("SriovNetSupport") == _LEGAL, f"the registered image reports {view.get('SriovNetSupport')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
