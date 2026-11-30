"""ibp-create-image-recipe-rejects-a-duplicate-semantic-version."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ibp-create-image-recipe-rejects-a-duplicate-semantic-version"
GROUP = "recipe-versions"
SERVICES = ['imagebuilder']


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A second CreateImageRecipe under an existing name and version is rejected with
    ResourceAlreadyExistsException and its exact message, and leaves the first recipe's stored
    components untouched; version 1.0.1 of the same name is accepted.
    """
    ib = ctx.client("imagebuilder")
    first_comp = _component(ctx)
    second_comp = _component(ctx)
    name = ctx.unique_name("sim2real-ibp-")
    arn = _recipe(ctx, first_comp, name=name)
    code, msg = _error(lambda: ib.create_image_recipe(
        name=name, semanticVersion="1.0.0", parentImage=_parent(ctx),
        components=[{"componentArn": second_comp}]), _undo_recipe(ctx))
    assert code == "ResourceAlreadyExistsException", f"duplicate recipe version raised {code!r}"
    expected_msg = f"The following resource 'ImageRecipe' already exists: '{arn}'."
    assert msg == expected_msg, f"expected message {expected_msg!r}, got {msg!r}"
    kept = ib.get_image_recipe(imageRecipeArn=arn)["imageRecipe"]["components"]
    assert kept == [{"componentArn": first_comp}], f"the rejected create rewrote it: {kept!r}"
    nxt = _recipe(ctx, second_comp, name=name, version="1.0.1")
    assert nxt.endswith(f"/{name}/1.0.1"), f"version 1.0.1 control returned {nxt!r}"

#: A minimal valid component document that installs and validates the AWS CLI.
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


def _error(fn, undo=None):
    """The AWS error (code, message) fn() raises. Raises when the call SUCCEEDS — after handing
    the response to `undo`, so an accepted create real AWS rejects does not leak."""
    try:
        resp = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    if undo is not None:
        undo(resp)
    raise AssertionError(f"the call succeeded; real AWS rejects it. Response: {resp!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` codes mean
    the resource is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _component(ctx, name=None, data=_DOC, version="1.0.0", **kw) -> str:
    ib = ctx.client("imagebuilder")
    name = name or ctx.unique_name("sim2real-ibp-")
    kw.setdefault("tags", {"sim2real": CHECK})
    arn = ib.create_component(name=name, semanticVersion=version, platform="Linux", data=data,
                              **kw)["componentBuildVersionArn"]
    ctx.on_cleanup(_teardown(lambda: ib.delete_component(componentBuildVersionArn=arn),
                             "ResourceNotFoundException"))
    return arn


def _recipe(ctx, component_arn, name=None, version="1.0.0", **kw) -> str:
    ib = ctx.client("imagebuilder")
    name = name or ctx.unique_name("sim2real-ibp-")
    kw.setdefault("tags", {"sim2real": CHECK})
    arn = ib.create_image_recipe(name=name, semanticVersion=version, parentImage=_parent(ctx),
                                 components=[{"componentArn": component_arn}],
                                 **kw)["imageRecipeArn"]
    ctx.on_cleanup(_teardown(lambda: ib.delete_image_recipe(imageRecipeArn=arn),
                             "ResourceNotFoundException"))
    return arn


def _undo_recipe(ctx):
    ib = ctx.client("imagebuilder")
    return lambda r: ctx.on_cleanup(_teardown(
        lambda: ib.delete_image_recipe(imageRecipeArn=r["imageRecipeArn"]),
        "ResourceNotFoundException"))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
