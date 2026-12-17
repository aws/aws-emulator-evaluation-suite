"""recipe-repeating-an-ami-watermark-name-rejected."""
from __future__ import annotations

import re
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "recipe-repeating-an-ami-watermark-name-rejected"
GROUP = "ami-watermarks"
SERVICES = ["ec2", "imagebuilder"]

_BUILD_DOC = """
name: watermark-case-probe
description: a build step that prints a fixed string
schemaVersion: 1.0
phases:
  - name: build
    steps:
      - name: PrintMarker
        action: ExecuteBash
        inputs:
          commands:
            - printf 'case probe\\n'
""".strip()


def _guarded(fn, *absent: str):
    """Run ``fn`` at cleanup; any error but the resource's ``absent`` codes propagates."""

    def go() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return go


def _base_ami(ec2) -> str:
    """Id of the newest Amazon-owned, available Amazon Linux 2023 arm64 AMI."""
    found = ec2.describe_images(
        Owners=["amazon"],
        Filters=[{"Name": "name", "Values": ["al2023-ami-2023.*-kernel-6.1-arm64"]},
                 {"Name": "architecture", "Values": ["arm64"]},
                 {"Name": "state", "Values": ["available"]}],
    )["Images"]
    assert found, "EC2 lists no available Amazon-owned Amazon Linux 2023 arm64 AMI"
    newest = sorted(found, key=lambda i: i["CreationDate"])[-1]["ImageId"]
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", newest), f"AMI id has an unexpected form: {newest!r}"
    return newest


def _make_recipe(ctx, ib, name: str, parent: str, component: str, marks: list[str]) -> str:
    arn = ib.create_image_recipe(
        name=name, semanticVersion="3.0.0", parentImage=parent,
        components=[{"componentArn": component}], amiWatermarks=marks,
        clientToken=str(uuid.uuid4()), tags={"sim2real": CHECK},
    )["imageRecipeArn"]
    ctx.on_cleanup(_guarded(lambda a=arn: ib.delete_image_recipe(imageRecipeArn=a),
                            "ResourceNotFoundException"))
    return arn


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """AMI watermark names are case-sensitive and unique within a recipe: two names differing only
    in case are kept, while the same name twice is refused with InvalidParameterValueException.

    Reference: https://docs.aws.amazon.com/imagebuilder/latest/userguide/ami-watermarks.html
    """
    ib, ec2 = ctx.client("imagebuilder"), ctx.client("ec2")
    parent = _base_ami(ec2)
    component = ib.create_component(
        name=ctx.unique_name("sim2real-xsvc-wmcase-"), semanticVersion="1.0.0",
        platform="Linux", data=_BUILD_DOC, clientToken=str(uuid.uuid4()),
        tags={"sim2real": CHECK},
    )["componentBuildVersionArn"]
    ctx.on_cleanup(_guarded(lambda: ib.delete_component(componentBuildVersionArn=component),
                            "ResourceNotFoundException"))

    distinct = ["Release Line", "release line"]
    ok_name = ctx.unique_name("sim2real-xsvc-wmcase-ok-")
    ok_arn = _make_recipe(ctx, ib, ok_name, parent, component, distinct)
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:imagebuilder:{re.escape(ctx.region)}:{ctx.account}"
        rf":image-recipe/{re.escape(ok_name.lower())}/3\.0\.0", ok_arn,
    ), f"image recipe ARN has an unexpected form: {ok_arn!r}"
    kept = ib.get_image_recipe(imageRecipeArn=ok_arn)["imageRecipe"]
    assert sorted(kept.get("amiWatermarks", [])) == sorted(distinct), (
        f"names differing only in case read back as {kept.get('amiWatermarks')!r}")
    assert kept.get("parentImage") == parent, (
        f"the recipe kept parent {kept.get('parentImage')!r} rather than the EC2 AMI it named")

    bad_name = ctx.unique_name("sim2real-xsvc-wmcase-dup-")
    try:
        made = _make_recipe(ctx, ib, bad_name, parent, component, [distinct[0], distinct[0]])
    except ClientError as exc:
        answer = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        raise AssertionError(f"a recipe naming one watermark twice was created: {made!r}")
    assert answer == (
        "InvalidParameterValueException",
        f"The value supplied for parameter 'amiWatermarks[1]' is not valid. "
        f"Duplicate watermark name: '{distinct[0]}'.",
    ), (
        f"a repeated watermark name was refused with {answer!r}")

    bad_arn = ok_arn.replace(f"/{ok_name.lower()}/", f"/{bad_name.lower()}/")
    try:
        leaked = ib.get_image_recipe(imageRecipeArn=bad_arn)["imageRecipe"]
    except ClientError as exc:
        absent = exc.response["Error"]["Code"]
    else:
        raise AssertionError(f"the refused recipe is readable: {leaked!r}")
    assert absent == "ResourceNotFoundException", (
        f"reading the refused recipe gave {absent!r}, expected ResourceNotFoundException")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
