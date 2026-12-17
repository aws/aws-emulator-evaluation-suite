"""recipe-version-naming-an-ami-deregistered-in-ec2-rejected."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "recipe-version-naming-an-ami-deregistered-in-ec2-rejected"
GROUP = "recipe-parent-image"
SERVICES = ["ec2", "imagebuilder"]

_ROOT = "/dev/xvda"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _own_versions(ib, name: str) -> set[str]:
    """The versions of the account's own recipe ``name``, across every page."""
    found: set[str] = set()
    pages = ib.get_paginator("list_image_recipes").paginate(
        owner="Self", filters=[{"name": "name", "values": [name]}]
    )
    for page in pages:
        for summary in page["imageRecipeSummaryList"]:
            if summary["name"] == name:
                found.add(summary["arn"].rsplit("/", 1)[-1])
    return found


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A recipe version naming an AMI deregistered in EC2 is refused as a missing image and is not
    stored, while the version made while the AMI was registered keeps it as its parent.
    """
    ec2 = ctx.client("ec2")
    ib = ctx.client("imagebuilder")
    marker = [{"Key": "sim2real", "Value": CHECK}]

    zone = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
    )[0]
    volume_id = ec2.create_volume(
        AvailabilityZone=zone, Size=1, VolumeType="gp3",
        TagSpecifications=[{"ResourceType": "volume", "Tags": marker}],
    )["VolumeId"]
    ctx.on_cleanup(
        _teardown(lambda: ec2.delete_volume(VolumeId=volume_id), "InvalidVolume.NotFound")
    )
    assert re.fullmatch(r"vol-[0-9a-f]{8,17}", volume_id), f"volume id form: {volume_id!r}"
    ec2.get_waiter("volume_available").wait(
        VolumeIds=[volume_id], WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )

    snapshot_id = ec2.create_snapshot(
        VolumeId=volume_id, Description="sim2real recipe parent root",
        TagSpecifications=[{"ResourceType": "snapshot", "Tags": marker}],
    )["SnapshotId"]
    ctx.on_cleanup(
        _teardown(lambda: ec2.delete_snapshot(SnapshotId=snapshot_id), "InvalidSnapshot.NotFound")
    )
    assert re.fullmatch(r"snap-[0-9a-f]{8,17}", snapshot_id), f"snapshot id form: {snapshot_id!r}"
    ec2.get_waiter("snapshot_completed").wait(
        SnapshotIds=[snapshot_id], WaiterConfig={"Delay": 2, "MaxAttempts": 300}
    )

    image_id = ec2.register_image(
        Name=ctx.unique_name("sim2real-xsvc-parent-"), Architecture="x86_64",
        RootDeviceName=_ROOT, VirtualizationType="hvm", EnaSupport=True,
        BlockDeviceMappings=[
            {"DeviceName": _ROOT, "Ebs": {"SnapshotId": snapshot_id, "DeleteOnTermination": True}}
        ],
        TagSpecifications=[{"ResourceType": "image", "Tags": marker}],
    )["ImageId"]
    # A deregistered image answers InvalidAMIID.Unavailable to a second deregister.
    ctx.on_cleanup(_teardown(
        lambda: ec2.deregister_image(ImageId=image_id),
        "InvalidAMIID.NotFound", "InvalidAMIID.Unavailable",
    ))
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", image_id), f"image id form: {image_id!r}"
    ec2.get_waiter("image_available").wait(
        ImageIds=[image_id], WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )
    platform = ec2.describe_images(ImageIds=[image_id])["Images"][0].get("PlatformDetails")
    assert platform == "Linux/UNIX", f"the registered image reports platform {platform!r}"

    name = ctx.unique_name("sim2real-xsvc-recipe-")
    first_arn = ib.create_image_recipe(
        name=name, semanticVersion="1.0.0", parentImage=image_id, clientToken=str(uuid.uuid4()),
        tags={"sim2real": CHECK},
    )["imageRecipeArn"]
    ctx.on_cleanup(_teardown(
        lambda: ib.delete_image_recipe(imageRecipeArn=first_arn), "ResourceNotFoundException"
    ))
    assert re.fullmatch(
        rf"arn:[^:]+:imagebuilder:{re.escape(ctx.region)}:{ctx.account}:image-recipe/"
        rf"{re.escape(name)}/1\.0\.0",
        first_arn,
    ), f"recipe ARN has an unexpected form: {first_arn!r}"
    first = ib.get_image_recipe(imageRecipeArn=first_arn)["imageRecipe"]
    assert first["parentImage"] == image_id, f"parent read back {first['parentImage']!r}"
    assert first["platform"] == "Linux", f"platform derived from the AMI: {first['platform']!r}"

    dereg = ec2.deregister_image(ImageId=image_id)
    assert dereg.get("Return") is True, f"DeregisterImage answered {dereg!r}"
    deadline = time.monotonic() + 120
    while ec2.describe_images(ImageIds=[image_id])["Images"]:
        if time.monotonic() > deadline:
            raise AssertionError("the deregistered image still describes after 120 s")
        time.sleep(2)

    code, msg = _refusal(lambda: ib.create_image_recipe(
        name=name, semanticVersion="1.0.1", parentImage=image_id, clientToken=str(uuid.uuid4()),
        tags={"sim2real": CHECK},
    ))
    assert (code, msg) == (
        "ResourceNotFoundException",
        f"The following required resource 'Image' cannot be found: '{image_id}'.",
    ), f"a recipe version naming the deregistered image answered {(code, msg)!r}"

    deadline = time.monotonic() + 60
    versions = _own_versions(ib, name)
    while "1.0.0" not in versions:
        if time.monotonic() > deadline:
            raise AssertionError(f"recipe versions listed {sorted(versions)!r}, never 1.0.0")
        time.sleep(2)
        versions = _own_versions(ib, name)
    assert versions == {"1.0.0"}, f"the refused version was stored: {sorted(versions)!r}"

    kept = ib.get_image_recipe(imageRecipeArn=first_arn)["imageRecipe"]
    assert kept["parentImage"] == image_id, (
        f"the earlier version's parent changed to {kept['parentImage']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
