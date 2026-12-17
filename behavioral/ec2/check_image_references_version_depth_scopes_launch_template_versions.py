"""image-references-version-depth-scopes-launch-template-versions."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "image-references-version-depth-scopes-launch-template-versions"
GROUP = "image-references"
SERVICES = ["ec2"]


def _newest_al2023(ec2, arch):
    """The newest Amazon-owned AL2023 image for ``arch``."""
    imgs = ec2.describe_images(
        Owners=["amazon"],
        Filters=[
            {"Name": "name", "Values": [f"al2023-ami-2023.*-kernel-6.1-{arch}"]},
            {"Name": "state", "Values": ["available"]},
        ],
    )["Images"]
    assert imgs, f"no Amazon-owned AL2023 {arch} image is visible in this region"
    return max(imgs, key=lambda i: i["CreationDate"])["ImageId"]


def _partition(region):
    if region.startswith("cn-"):
        return "aws-cn"
    if region.startswith("us-gov-"):
        return "aws-us-gov"
    return "aws"


def _refs_to(ec2, images, arn, depth):
    """Image ids the launch template ``arn`` is reported to reference, scanning ``depth`` versions."""
    kind = {"ResourceType": "ec2:LaunchTemplate"}
    if depth is not None:
        kind["ResourceTypeOptions"] = [{"OptionName": "version-depth", "OptionValues": [depth]}]
    found, token = [], None
    while True:
        extra = {"NextToken": token} if token else {}
        page = ec2.describe_image_references(ImageIds=images, ResourceTypes=[kind], **extra)
        found.extend(r for r in page["ImageReferences"] if r.get("Arn") == arn)
        token = page.get("NextToken")
        if not token:
            return found


def _drop_template(ec2, lt_id):
    try:
        ec2.delete_launch_template(LaunchTemplateId=lt_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidLaunchTemplateId.NotFound":
            raise


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeImageReferences scans only the newest version-depth launch template versions:
    depth 1 sees the image of the latest version alone, depth 2 and the default see both.
    """
    ec2 = ctx.client("ec2")
    lt_name = ctx.unique_name("sim2real-imgref-depth-")
    older = _newest_al2023(ec2, "x86_64")
    newer = _newest_al2023(ec2, "arm64")
    assert older != newer, "the two architectures resolved to one image id"

    lt = ec2.create_launch_template(
        LaunchTemplateName=lt_name,
        LaunchTemplateData={"ImageId": older},
        TagSpecifications=[
            {"ResourceType": "launch-template", "Tags": [{"Key": "sim2real", "Value": CHECK}]}
        ],
    )["LaunchTemplate"]
    lt_id = lt["LaunchTemplateId"]
    ctx.on_cleanup(lambda: _drop_template(ec2, lt_id))
    assert re.fullmatch(r"lt-[0-9a-f]{8,17}", lt_id), (
        f"launch template id {lt_id!r} is not of the lt- form"
    )
    v2 = ec2.create_launch_template_version(
        LaunchTemplateId=lt_id, LaunchTemplateData={"ImageId": newer}
    )["LaunchTemplateVersion"]
    assert v2["VersionNumber"] == 2, f"the second version is numbered {v2['VersionNumber']!r}"

    arn = f"arn:{_partition(ctx.region)}:ec2:{ctx.region}:{ctx.account}:launch-template/{lt_id}"
    images = [older, newer]

    stop = time.monotonic() + 120.0
    while True:
        shallow = _refs_to(ec2, images, arn, "1")
        deep = _refs_to(ec2, images, arn, "2")
        default = _refs_to(ec2, images, arn, None)
        settled = (
            {r["ImageId"] for r in shallow} == {newer}
            and {r["ImageId"] for r in deep} == {older, newer}
            and {r["ImageId"] for r in default} == {older, newer}
        )
        if settled or time.monotonic() > stop:
            break
        time.sleep(2)

    assert {r["ImageId"] for r in shallow} == {newer}, (
        f"version-depth 1 reported images {sorted(r['ImageId'] for r in shallow)!r} for the "
        f"template; expected only the latest version's image"
    )
    assert {r["ImageId"] for r in deep} == {older, newer}, (
        f"version-depth 2 reported images {sorted(r['ImageId'] for r in deep)!r}; expected both"
    )
    assert {r["ImageId"] for r in default} == {older, newer}, (
        f"the default depth reported images {sorted(r['ImageId'] for r in default)!r}; expected both"
    )
    shapes = {(r["ResourceType"], r["Arn"]) for r in deep}
    assert shapes == {("ec2:LaunchTemplate", arn)}, (
        f"each reference should carry ResourceType ec2:LaunchTemplate and the template ARN; "
        f"got {len(shapes)} distinct (type, arn) pairs with types "
        f"{sorted({s[0] for s in shapes})!r}"
    )

    described = ec2.describe_launch_templates(LaunchTemplateIds=[lt_id])["LaunchTemplates"][0]
    assert (described["DefaultVersionNumber"], described["LatestVersionNumber"]) == (1, 2), (
        f"default/latest versions are {(described['DefaultVersionNumber'], described['LatestVersionNumber'])!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
