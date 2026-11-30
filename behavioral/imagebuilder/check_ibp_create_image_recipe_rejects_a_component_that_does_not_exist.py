"""ibp-create-image-recipe-rejects-a-component-that-does-not-exist."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ibp-create-image-recipe-rejects-a-component-that-does-not-exist"
GROUP = "recipe-references"
SERVICES = ['imagebuilder']


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateImageRecipe referencing a component build ARN that does not exist is rejected
    ResourceNotFoundException naming that ARN; the same recipe over the real component is accepted.
    """
    ib = ctx.client("imagebuilder")
    comp = _component(ctx)
    ghost = comp.replace(":component/", ":component/ghost-")
    name = ctx.unique_name("sim2real-ibp-")
    code, msg = _error(lambda: ib.create_image_recipe(
        name=name, semanticVersion="1.0.0", parentImage=_parent(ctx),
        components=[{"componentArn": ghost}]), _undo_recipe(ctx))
    expected = f"The following required resource 'Component' cannot be found: '{ghost}'."
    assert (code, msg) == ("ResourceNotFoundException", expected), \
        f"missing component raised {(code, msg)!r}, expected {('ResourceNotFoundException', expected)!r}"
    arn = _recipe(ctx, comp, name=name)
    got = ib.get_image_recipe(imageRecipeArn=arn)["imageRecipe"]["components"]
    assert got == [{"componentArn": comp}], f"control recipe components {got!r}"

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


def _teardown(fn, *not_found: str) -> None:
    """A cleanup step where a failed delete raises; only the resource's own not-found codes mean
    it is already gone."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in not_found:
            raise


def _component(ctx, name=None, data=_DOC, version="1.0.0", **kw) -> str:
    ib = ctx.client("imagebuilder")
    name = name or ctx.unique_name("sim2real-ibp-")
    kw.setdefault("tags", {"sim2real": CHECK})
    arn = ib.create_component(name=name, semanticVersion=version, platform="Linux", data=data,
                              **kw)["componentBuildVersionArn"]
    ctx.on_cleanup(lambda: _teardown(
        lambda: ib.delete_component(componentBuildVersionArn=arn), "ResourceNotFoundException"))
    return arn


def _recipe(ctx, component_arn, name=None, version="1.0.0", **kw) -> str:
    ib = ctx.client("imagebuilder")
    name = name or ctx.unique_name("sim2real-ibp-")
    kw.setdefault("tags", {"sim2real": CHECK})
    arn = ib.create_image_recipe(name=name, semanticVersion=version, parentImage=_parent(ctx),
                                 components=[{"componentArn": component_arn}],
                                 **kw)["imageRecipeArn"]
    ctx.on_cleanup(lambda: _teardown(
        lambda: ib.delete_image_recipe(imageRecipeArn=arn), "ResourceNotFoundException"))
    return arn


def _undo_recipe(ctx):
    ib = ctx.client("imagebuilder")
    return lambda r: ctx.on_cleanup(lambda: _teardown(
        lambda: ib.delete_image_recipe(imageRecipeArn=r["imageRecipeArn"]),
        "ResourceNotFoundException"))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
