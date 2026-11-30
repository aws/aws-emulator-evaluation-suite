"""ibp-create-image-recipe-rejects-a-volume-above-16000-gib."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ibp-create-image-recipe-rejects-a-volume-above-16000-gib"
GROUP = "recipe-validation"
SERVICES = ['imagebuilder']


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateImageRecipe rejects a block device mapping with volumeSize 16001 with the exact server-
    side bound message; 16000, the documented maximum, is accepted and round-trips.
    """
    ib = ctx.client("imagebuilder")
    comp = _component(ctx)
    name = ctx.unique_name("sim2real-ibp-")

    def bdm(size):
        return [{"deviceName": "/dev/xvda", "ebs": {"volumeSize": size, "volumeType": "gp3"}}]

    code, msg = _error(lambda: ib.create_image_recipe(
        name=name, semanticVersion="1.0.0", parentImage=_parent(ctx),
        components=[{"componentArn": comp}], blockDeviceMappings=bdm(16001)), _undo_recipe(ctx))
    assert code == "InvalidParameterValueException", f"volumeSize 16001 raised {code!r}"
    expected = (
        "The value supplied for parameter 'blockDeviceMappings[0].ebs.volumeSize' is not valid. "
        "blockDeviceMappings[0].ebs.volumeSize must be smaller than or equal to 16000"
    )
    assert msg == expected, f"expected message {expected!r}, got {msg!r}"
    arn = _recipe(ctx, comp, name=name, blockDeviceMappings=bdm(16000))
    got = ib.get_image_recipe(imageRecipeArn=arn)["imageRecipe"]["blockDeviceMappings"]
    assert got[0]["ebs"]["volumeSize"] == 16000, f"stored mapping {got!r}"

#: A minimal valid component document.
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


def _error(fn, undo=None) -> tuple[str, str]:
    """The AWS (code, message) fn() raises. Raises when the call SUCCEEDS — after handing the
    response to `undo`, so an accepted create real AWS rejects does not leak."""
    try:
        resp = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    if undo is not None:
        undo(resp)
    raise AssertionError(f"the call succeeded; real AWS rejects it. Response: {resp!r}")


def _quiet(fn) -> None:
    """A teardown step: an already-absent resource is fine, anything else raises."""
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


def _undo_recipe(ctx):
    ib = ctx.client("imagebuilder")
    return lambda r: ctx.on_cleanup(lambda: _quiet(lambda: ib.delete_image_recipe(
        imageRecipeArn=r["imageRecipeArn"])))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
