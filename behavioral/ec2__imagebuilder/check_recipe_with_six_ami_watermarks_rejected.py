"""recipe-with-six-ami-watermarks-rejected."""
from __future__ import annotations

import re
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "recipe-with-six-ami-watermarks-rejected"
GROUP = "ami-watermarks"
SERVICES = ["ec2", "imagebuilder"]

_COMPONENT = """
name: lineage-marker-step
description: writes one line during the build phase
schemaVersion: 1.0
phases:
  - name: build
    steps:
      - name: NoteLineage
        action: ExecuteBash
        inputs:
          commands:
            - echo 'lineage marker'
""".strip()


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _amazon_linux_ami(ec2) -> dict:
    """The newest available Amazon-owned Amazon Linux 2023 x86_64 AMI in the Region."""
    images = ec2.describe_images(
        Owners=["amazon"],
        Filters=[{"Name": "name", "Values": ["al2023-ami-2023.*-kernel-6.1-x86_64"]},
                 {"Name": "state", "Values": ["available"]},
                 {"Name": "architecture", "Values": ["x86_64"]}],
    )["Images"]
    assert images, "EC2 lists no available Amazon-owned Amazon Linux 2023 x86_64 AMI"
    return max(images, key=lambda i: i["CreationDate"])


def _recipe(ctx, ib, name: str, ami: str, component: str, marks: list[str]) -> str:
    """Create image recipe ``name`` with ``marks`` and register its delete."""
    arn = ib.create_image_recipe(
        name=name, semanticVersion="1.0.0", parentImage=ami,
        components=[{"componentArn": component}], amiWatermarks=marks,
        clientToken=str(uuid.uuid4()), tags={"sim2real": CHECK},
    )["imageRecipeArn"]
    ctx.on_cleanup(_teardown(lambda a=arn: ib.delete_image_recipe(imageRecipeArn=a),
                             "ResourceNotFoundException"))
    return arn


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """An image recipe on an EC2 AMI keeps up to five AMI watermark names; a sixth name is refused
    with InvalidParameterValueException and no recipe is stored under the refused name.

    Reference: https://docs.aws.amazon.com/imagebuilder/latest/userguide/ami-watermarks.html
    """
    ib, ec2 = ctx.client("imagebuilder"), ctx.client("ec2")
    image = _amazon_linux_ami(ec2)
    ami = image["ImageId"]
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", ami), f"AMI id has an unexpected form: {ami!r}"

    component = ib.create_component(
        name=ctx.unique_name("sim2real-xsvc-wmcomp-"), semanticVersion="1.0.0",
        platform="Linux", data=_COMPONENT, clientToken=str(uuid.uuid4()),
        tags={"sim2real": CHECK},
    )["componentBuildVersionArn"]
    ctx.on_cleanup(_teardown(lambda: ib.delete_component(componentBuildVersionArn=component),
                             "ResourceNotFoundException"))

    marks = [f"lineage-{label}" for label in ("alpha", "bravo", "charlie", "delta", "echo")]
    kept_name = ctx.unique_name("sim2real-xsvc-wm5-")
    kept = _recipe(ctx, ib, kept_name, ami, component, marks)
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:imagebuilder:{re.escape(ctx.region)}:{ctx.account}"
        rf":image-recipe/{re.escape(kept_name.lower())}/1\.0\.0", kept,
    ), f"image recipe ARN has an unexpected form: {kept!r}"
    stored = ib.get_image_recipe(imageRecipeArn=kept)["imageRecipe"]
    assert sorted(stored.get("amiWatermarks", [])) == sorted(marks), (
        f"the five-name recipe stored watermarks {stored.get('amiWatermarks')!r}, sent {marks!r}")
    assert stored.get("parentImage") == ami, (
        f"the recipe stored parent image {stored.get('parentImage')!r}, not the EC2 AMI it was sent")
    assert stored.get("platform") == "Linux", (
        f"a recipe on an EC2 {image.get('PlatformDetails')!r} AMI reports platform "
        f"{stored.get('platform')!r}, expected 'Linux'")

    refused_name = ctx.unique_name("sim2real-xsvc-wm6-")
    try:
        ghost = _recipe(ctx, ib, refused_name, ami, component, marks + ["lineage-foxtrot"])
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        raise AssertionError(f"a recipe with six watermark names was created: {ghost!r}")
    assert got == ("InvalidParameterValueException",
                   "The value supplied for parameter 'amiWatermarks' is not valid. "
                   "amiWatermarks must contain less than or equal to 5 items"), (
        f"six watermark names were refused with {got!r}")

    refused_arn = kept.replace(f"/{kept_name.lower()}/", f"/{refused_name.lower()}/")
    try:
        found = ib.get_image_recipe(imageRecipeArn=refused_arn)["imageRecipe"]
    except ClientError as exc:
        missing = exc.response["Error"]["Code"]
    else:
        raise AssertionError(f"the refused recipe is readable: {found!r}")
    assert missing == "ResourceNotFoundException", (
        f"reading the refused recipe gave {missing!r}, expected ResourceNotFoundException")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
