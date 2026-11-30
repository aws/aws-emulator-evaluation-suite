"""ibp-image-recipe-round-trips-block-devices-and-derives-its-platform."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ibp-image-recipe-round-trips-block-devices-and-derives-its-platform"
GROUP = "recipe-round-trip"
SERVICES = ['imagebuilder']


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetImageRecipe returns the block device mapping as a nested list-of-maps with every EBS
    field intact, the x.x.x parent image verbatim and the component list, and derives a platform
    of 'Linux' from the parent image even though the request carries no platform field.
    """
    ib = ctx.client("imagebuilder")
    comp = _component(ctx)
    bdm = [{"deviceName": "/dev/xvda", "ebs": {"encrypted": False, "deleteOnTermination": True,
                                               "volumeSize": 20, "volumeType": "gp3"}}]
    name = ctx.unique_name("sim2real-ibp-")
    arn = _recipe(ctx, comp, name=name, description="Amazon Linux 2 with AWS CLI v2",
                  blockDeviceMappings=bdm)
    assert arn.endswith(f":image-recipe/{name}/1.0.0"), f"recipe ARN {arn!r}"
    got = ib.get_image_recipe(imageRecipeArn=arn)["imageRecipe"]
    assert got["blockDeviceMappings"] == bdm, f"blockDeviceMappings {got['blockDeviceMappings']!r}"
    assert got["parentImage"] == _parent(ctx), f"parentImage {got['parentImage']!r}"
    assert got["components"] == [{"componentArn": comp}], f"components {got['components']!r}"
    assert got["platform"] == "Linux", f"derived platform {got.get('platform')!r}"
    assert got["version"] == "1.0.0", f"version {got['version']!r}"
    for absent in ("workingDirectory", "additionalInstanceConfiguration", "amiTags"):
        assert absent not in got, f"undeclared {absent!r} present: {got[absent]!r}"

#: A minimal valid component document that installs and validates a CLI tool.
_DOC = (
    "name: install-awscli-v2\n"
    "description: Installs AWS CLI version 2 on Amazon Linux 2\n"
    "schemaVersion: 1.0\n"
    "phases:\n"
    "  - name: build\n"
    "    steps:\n"
    "      - name: InstallAWSCLIv2\n"
    "        action: ExecuteBash\n"
    "        inputs:\n"
    "          commands:\n"
    "            - echo install\n"
    "  - name: validate\n"
    "    steps:\n"
    "      - name: ValidateAWSCLIv2\n"
    "        action: ExecuteBash\n"
    "        inputs:\n"
    "          commands:\n"
    "            - echo validate\n"
)


def _parent(ctx) -> str:
    return f"arn:aws:imagebuilder:{ctx.region}:aws:image/amazon-linux-2-x86/x.x.x"


def _quiet(fn) -> None:
    """A teardown step: an already-absent resource is fine, anything else must raise."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("ResourceNotFoundException", "NoSuchEntity"):
            raise


def _component(ctx, name=None, data=_DOC, version="1.0.0", **kw) -> str:
    ib = ctx.client("imagebuilder")
    name = name or ctx.unique_name("sim2real-ibp-")
    kw.setdefault("tags", {"sim2real": CHECK})
    arn = ib.create_component(name=name, semanticVersion=version, platform="Linux", data=data,
                              **kw)["componentBuildVersionArn"]
    ctx.on_cleanup(lambda: _quiet(lambda: ib.delete_component(componentBuildVersionArn=arn)))
    return arn


def _recipe(ctx, component_arn, name=None, version="1.0.0", **kw) -> str:
    ib = ctx.client("imagebuilder")
    name = name or ctx.unique_name("sim2real-ibp-")
    kw.setdefault("tags", {"sim2real": CHECK})
    arn = ib.create_image_recipe(name=name, semanticVersion=version, parentImage=_parent(ctx),
                                 components=[{"componentArn": component_arn}],
                                 **kw)["imageRecipeArn"]
    ctx.on_cleanup(lambda: _quiet(lambda: ib.delete_image_recipe(imageRecipeArn=arn)))
    return arn


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
