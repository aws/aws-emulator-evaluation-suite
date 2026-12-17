"""copy-image-to-a-zone-outside-its-regions-local-zones-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "copy-image-to-a-zone-outside-its-regions-local-zones-rejected"
GROUP = "ami-copy"
SERVICES = ["ec2"]

_IMAGE_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_NO_ZONE = (
    "InvalidRequest",
    "No destination availability zone supporting local snapshots corresponding to the "
    "specified DestinationAvailabilityZone was found.",
)


def _discard_copy(ec2, image_id: str) -> None:
    """Deregister a copy AWS should have refused, once it settles, and delete its snapshots."""
    deadline = time.monotonic() + 600
    while True:
        images = ec2.describe_images(ImageIds=[image_id])["Images"]
        if not images or images[0]["State"] != "pending" or time.monotonic() > deadline:
            break
        time.sleep(2)
    snapshots = [
        m["Ebs"]["SnapshotId"]
        for image in images
        for m in image.get("BlockDeviceMappings", [])
        if m.get("Ebs", {}).get("SnapshotId")
    ]
    try:
        ec2.deregister_image(ImageId=image_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidAMIID.NotFound":
            raise
    for snapshot_id in snapshots:
        try:
            ec2.delete_snapshot(SnapshotId=snapshot_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidSnapshot.NotFound":
                raise


def _refusal(ctx, ec2, **request) -> tuple:
    """``(code, message)`` of a refused CopyImage; an accepted copy is torn down and fails."""
    try:
        reply = ec2.copy_image(**request)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    ctx.on_cleanup(lambda i=reply["ImageId"]: _discard_copy(ec2, i))
    raise AssertionError(
        f"CopyImage into {request.get('DestinationAvailabilityZone')!r} was accepted, "
        "expected a refusal"
    )


def _foreign_local_zone(ctx, ec2) -> str:
    """A Local Zone whose parent is another Region, read from that Region's own zone list."""
    regions = sorted(
        r["RegionName"]
        for r in ec2.describe_regions(
            Filters=[{"Name": "opt-in-status", "Values": ["opt-in-not-required"]}]
        )["Regions"]
        if r["RegionName"] != ctx.region
    )
    for name in regions[:6]:
        zones = ctx.client("ec2", region=name).describe_availability_zones(
            AllAvailabilityZones=True,
            Filters=[{"Name": "zone-type", "Values": ["local-zone"]}],
        )["AvailabilityZones"]
        if zones:
            zone = sorted(zones, key=lambda z: z["ZoneName"])[0]
            assert zone["RegionName"] == name != ctx.region, f"zone read was {zone!r}"
            return zone["ZoneName"]
    raise AssertionError(f"none of the Regions {regions[:6]!r} lists a Local Zone")


def _own_copies(ec2, name: str) -> list:
    return ec2.describe_images(
        Owners=["self"], Filters=[{"Name": "name", "Values": [name]}]
    )["Images"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CopyImage with a destination zone that is a standard zone of the Region or another
    Region's Local Zone is refused as having no local-snapshot zone, and registers no copy.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/CopyingAMIs.html
    """
    ec2 = ctx.client("ec2")
    source = ctx.client("ssm").get_parameter(Name=_IMAGE_PARAM)["Parameter"]["Value"]
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", source), f"public image parameter gave {source!r}"

    standard = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "zone-type", "Values": ["availability-zone"]},
                     {"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
    )
    assert standard, "the Region lists no available standard zone"
    foreign = _foreign_local_zone(ctx, ec2)

    name = ctx.unique_name("sim2real-copy-zone-")
    request = {
        "SourceImageId": source,
        "SourceRegion": ctx.region,
        "Name": name,
        "TagSpecifications": [{"ResourceType": "image",
                               "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    }

    try:
        ec2.copy_image(**request, DryRun=True)
        raise AssertionError("a DryRun CopyImage returned success instead of DryRunOperation")
    except ClientError as exc:
        control = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    assert control == ("DryRunOperation", "Request would have succeeded, but DryRun flag is set."), (
        f"the Region-to-Region copy of the same source was not authorized: {control!r}"
    )

    got = _refusal(ctx, ec2, **request, DestinationAvailabilityZone=standard[0])
    assert got == _NO_ZONE, f"copy into the standard zone {standard[0]!r} answered {got!r}"

    got = _refusal(ctx, ec2, **request, DestinationAvailabilityZone=foreign)
    assert got == _NO_ZONE, f"copy into another Region's Local Zone {foreign!r} answered {got!r}"

    registered = _own_copies(ec2, name)
    assert registered == [], (
        f"{len(registered)} image(s) named {name!r} were registered by refused copies"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
