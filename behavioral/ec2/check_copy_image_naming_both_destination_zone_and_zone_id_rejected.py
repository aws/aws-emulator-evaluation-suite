"""copy-image-naming-both-destination-zone-and-zone-id-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "copy-image-naming-both-destination-zone-and-zone-id-rejected"
GROUP = "ami-copy"
SERVICES = ["ec2"]

_SOURCE_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64"
_BOTH = (
    "InvalidRequest",
    "Specifying both DestinationAvailabilityZone and DestinationAvailabilityZoneId is unsupported.",
)
_NOT_LOCAL = "No destination availability zone supporting local snapshots corresponding to the " \
    "specified {member} was found."


def _undo_copy(ec2, image_id: str) -> None:
    """Remove an image copy that should never have been started, with its snapshots."""
    deadline = time.monotonic() + 600
    while True:
        images = ec2.describe_images(ImageIds=[image_id])["Images"]
        settled = not images or images[0]["State"] != "pending"
        if settled or time.monotonic() >= deadline:
            break
        time.sleep(2)
    snaps = [
        bdm["Ebs"]["SnapshotId"]
        for img in images
        for bdm in img.get("BlockDeviceMappings", [])
        if bdm.get("Ebs", {}).get("SnapshotId")
    ]
    try:
        ec2.deregister_image(ImageId=image_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidAMIID.NotFound":
            raise
    for snap in snaps:
        try:
            ec2.delete_snapshot(SnapshotId=snap)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidSnapshot.NotFound":
                raise


def _refused(ctx, ec2, request: dict) -> tuple:
    """``(code, message)`` CopyImage answers; if it starts a copy, that copy is undone and this raises."""
    try:
        started = ec2.copy_image(**request)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    ctx.on_cleanup(lambda image_id=started["ImageId"]: _undo_copy(ec2, image_id))
    raise AssertionError(f"CopyImage started a copy for {sorted(request)!r}; a refusal was expected")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CopyImage takes at most one destination: a request naming a zone by both name and id is
    refused for that alone, an answer distinct from either member's own, and starts no copy.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_CopyImage.html
    """
    ec2 = ctx.client("ec2")
    image = ctx.client("ssm").get_parameter(Name=_SOURCE_PARAM)["Parameter"]["Value"]
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", image), f"source image parameter resolved to {image!r}"

    zones = ec2.describe_availability_zones(
        Filters=[{"Name": "zone-type", "Values": ["availability-zone"]},
                 {"Name": "state", "Values": ["available"]}]
    )["AvailabilityZones"]
    assert zones, "no available standard zone in the Region"
    zone = sorted(zones, key=lambda z: z["ZoneName"])[-1]
    zone_name, zone_id = zone["ZoneName"], zone["ZoneId"]

    copy_name = ctx.unique_name("sim2real-copy-dest-")
    request = {
        "SourceImageId": image,
        "SourceRegion": ctx.region,
        "Name": copy_name,
        "TagSpecifications": [{"ResourceType": "image",
                               "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    }

    try:
        ec2.copy_image(**request, DryRun=True)
        raise AssertionError("DryRun CopyImage succeeded outright instead of answering DryRunOperation")
    except ClientError as exc:
        dry = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    assert dry == ("DryRunOperation", "Request would have succeeded, but DryRun flag is set."), (
        f"the copy into the Region itself was not authorized: {dry!r}"
    )

    by_name = _refused(ctx, ec2, {**request, "DestinationAvailabilityZone": zone_name})
    assert by_name == ("InvalidRequest", _NOT_LOCAL.format(member="DestinationAvailabilityZone")), (
        f"the zone named alone ({zone_name!r}) answered {by_name!r}"
    )
    by_id = _refused(ctx, ec2, {**request, "DestinationAvailabilityZoneId": zone_id})
    assert by_id == ("InvalidRequest", _NOT_LOCAL.format(member="DestinationAvailabilityZoneId")), (
        f"the zone id alone ({zone_id!r}) answered {by_id!r}"
    )

    both = _refused(ctx, ec2, {**request, "DestinationAvailabilityZone": zone_name,
                               "DestinationAvailabilityZoneId": zone_id})
    assert both == _BOTH, f"naming the zone by name and id together answered {both!r}"

    copies = ec2.describe_images(
        Owners=["self"], Filters=[{"Name": "name", "Values": [copy_name]}]
    )["Images"]
    assert copies == [], f"{len(copies)} image(s) named {copy_name!r} exist after three refusals"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
