"""ibp-start-image-pipeline-execution-rejects-a-pipeline-that-does-not-exist."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ibp-start-image-pipeline-execution-rejects-a-pipeline-that-does-not-exist"
GROUP = "pipeline-execution"
SERVICES = ['imagebuilder']


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """StartImagePipelineExecution on a pipeline ARN that does not exist is rejected with the exact
    ResourceNotFoundException message; GetImagePipeline on the same ARN agrees, and no image is
    created for the recipe.
    """
    ib = ctx.client("imagebuilder")
    comp = _component(ctx)
    recipe = _recipe(ctx, comp)
    ghost = recipe.replace(":image-recipe/", ":image-pipeline/").rsplit("/", 1)[0]
    expected = (
        "ResourceNotFoundException",
        f"The following required resource 'ImagePipeline' cannot be found: '{ghost}'.",
    )
    got = _error(lambda: ib.start_image_pipeline_execution(imagePipelineArn=ghost))
    assert got == expected, f"start on a missing pipeline: expected {expected!r}, got {got!r}"
    probe = _error(lambda: ib.get_image_pipeline(imagePipelineArn=ghost))
    assert probe == expected, f"GetImagePipeline on it: expected {expected!r}, got {probe!r}"
    images = ib.list_image_build_versions(
        imageVersionArn=recipe.replace(":image-recipe/", ":image/"))["imageSummaryList"]
    assert images == [], f"a refused start minted images: {images!r}"

#: A minimal valid component document, shaped like the task's install-awscli-v2 component.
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


def _error(fn):
    """fn()'s botocore (code, message). Raises when the call SUCCEEDS."""
    try:
        resp = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call succeeded; real AWS rejects it. Response: {resp!r}")


def _quiet(fn) -> None:
    """A teardown step: an already-absent resource is fine; any other failure is raised."""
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
