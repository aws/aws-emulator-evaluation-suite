"""tpm-support-set-only-at-register-image-modify-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tpm-support-set-only-at-register-image-modify-rejected"
GROUP = "ami-registration"
SERVICES = ["ec2"]


def _tags(kind: str) -> list:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": CHECK}]}]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _id_form(value, prefix: str) -> str:
    """``value`` unchanged once it matches the documented ``<prefix>-<hex>`` id form."""
    assert isinstance(value, str) and re.fullmatch(rf"{prefix}-[0-9a-f]{{8,17}}", value), (
        f"expected a {prefix}- id, got {value!r}"
    )
    return value


def _refusal(fn) -> tuple:
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _wait(read, done, what: str, budget_s: float):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _register(ec2, name: str, snap: str, **extra) -> str:
    image_id = ec2.register_image(
        Name=name, Architecture="x86_64", VirtualizationType="hvm", BootMode="uefi",
        EnaSupport=True, RootDeviceName="/dev/xvda",
        BlockDeviceMappings=[{"DeviceName": "/dev/xvda",
                              "Ebs": {"SnapshotId": snap, "VolumeType": "gp3",
                                      "DeleteOnTermination": True}}],
        TagSpecifications=_tags("image"), **extra,
    )["ImageId"]
    return _id_form(image_id, "ami")


def _tpm_attr(ec2, image_id: str):
    return ec2.describe_image_attribute(ImageId=image_id, Attribute="tpmSupport").get("TpmSupport")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """NitroTPM support is fixed when an AMI is registered: TpmSupport v2.0 given to RegisterImage
    reads back, while ModifyImageAttribute refuses to add it to an AMI registered without it.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/enable-nitrotpm-support-on-ami.html
    """
    ec2 = ctx.client("ec2")
    left = ctx.time_left()
    budget = 600.0 if left is None else max(60.0, min(600.0, left - 120.0))

    zone = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert zone, "no available zone in the region"
    vol = ec2.create_volume(AvailabilityZone=zone[0], Size=1, VolumeType="gp3",
                            TagSpecifications=_tags("volume"))["VolumeId"]
    _id_form(vol, "vol")
    ctx.on_cleanup(_teardown(lambda: ec2.delete_volume(VolumeId=vol), "InvalidVolume.NotFound"))
    _wait(lambda: ec2.describe_volumes(VolumeIds=[vol])["Volumes"][0]["State"],
          lambda s: s == "available", "volume available", budget)

    snap = ec2.create_snapshot(VolumeId=vol, Description="sim2real tpm registration",
                               TagSpecifications=_tags("snapshot"))["SnapshotId"]
    _id_form(snap, "snap")
    ctx.on_cleanup(_teardown(lambda: ec2.delete_snapshot(SnapshotId=snap),
                             "InvalidSnapshot.NotFound"))
    _wait(lambda: ec2.describe_snapshots(SnapshotIds=[snap])["Snapshots"][0]["State"],
          lambda s: s == "completed", "snapshot completed", budget)

    tpm_image = _register(ec2, ctx.unique_name("sim2real-tpm-on-"), snap, TpmSupport="v2.0")
    ctx.on_cleanup(_teardown(lambda: ec2.deregister_image(ImageId=tpm_image),
                             "InvalidAMIID.NotFound", "InvalidAMIID.Unavailable"))
    plain_image = _register(ec2, ctx.unique_name("sim2real-tpm-off-"), snap)
    ctx.on_cleanup(_teardown(lambda: ec2.deregister_image(ImageId=plain_image),
                             "InvalidAMIID.NotFound", "InvalidAMIID.Unavailable"))

    images = {i["ImageId"]: i for i in ec2.describe_images(
        ImageIds=[tpm_image, plain_image])["Images"]}
    assert set(images) == {tpm_image, plain_image}, f"DescribeImages returned {sorted(images)!r}"
    assert images[tpm_image].get("TpmSupport") == "v2.0", (
        f"the AMI registered with TpmSupport v2.0 reads {images[tpm_image].get('TpmSupport')!r}"
    )
    assert "TpmSupport" not in images[plain_image], (
        f"the AMI registered without TpmSupport reads {images[plain_image].get('TpmSupport')!r}"
    )
    assert _tpm_attr(ec2, tpm_image) == {"Value": "v2.0"}, (
        f"tpmSupport attribute of the TPM AMI was {_tpm_attr(ec2, tpm_image)!r}"
    )

    # The legal neighbour: the same call on a modifiable attribute succeeds.
    ec2.modify_image_attribute(ImageId=plain_image, Attribute="description",
                               Value="sim2real tpm control")
    desc = ec2.describe_image_attribute(ImageId=plain_image, Attribute="description")
    assert desc["Description"].get("Value") == "sim2real tpm control", (
        f"description after ModifyImageAttribute was {desc['Description']!r}"
    )

    got = _refusal(lambda: ec2.modify_image_attribute(
        ImageId=plain_image, Attribute="tpmSupport", Value="v2.0"))
    assert got == ("InvalidParameterCombination", "No attributes specified."), (
        f"adding tpmSupport after registration answered {got!r}"
    )
    after = ec2.describe_images(ImageIds=[plain_image])["Images"][0]
    assert "TpmSupport" not in after, (
        f"after the refused modify the AMI reads TpmSupport={after.get('TpmSupport')!r}"
    )
    attr = _tpm_attr(ec2, plain_image)
    assert not (attr or {}).get("Value"), (
        f"after the refused modify the tpmSupport attribute reads {attr!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
