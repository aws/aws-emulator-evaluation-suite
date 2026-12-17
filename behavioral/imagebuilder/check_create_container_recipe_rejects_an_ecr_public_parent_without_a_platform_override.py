"""create-container-recipe-rejects-an-ecr-public-parent-without-a-platform-override."""
from __future__ import annotations

import re
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-container-recipe-rejects-an-ecr-public-parent-without-a-platform-override"
GROUP = "validation"
SERVICES = ["imagebuilder"]

_DOCUMENT = """name: platform-guard-step
schemaVersion: 1.0
phases:
  - name: build
    steps:
      - name: Mark
        action: ExecuteBash
        inputs:
          commands:
            - echo guarded
"""

_TEMPLATE = "FROM {{ imagebuilder:parentImage }}\n{{ imagebuilder:components }}\n"

# AWS-published Amazon Linux base on ECR Public; the recipe names it and nothing pulls it.
_PUBLIC_PARENT = "public.ecr.aws/amazonlinux/amazonlinux:2023"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _listed(ib, name: str) -> list[str]:
    """ARNs of this account's container recipes with exactly this name."""
    resp = ib.list_container_recipes(owner="Self", filters=[{"name": "name", "values": [name]}])
    return [s["arn"] for s in resp["containerRecipeSummaryList"]]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateContainerRecipe refuses an ECR Public parent image that names no platformOverride and
    stores nothing; the identical request with platformOverride Linux creates the recipe.

    Reference: https://docs.aws.amazon.com/imagebuilder/latest/APIReference/API_CreateContainerRecipe.html
    """
    ib = ctx.client("imagebuilder")
    ecr = ctx.client("ecr")

    repo = ctx.unique_name("sim2real-ibplat-").lower()
    ecr.create_repository(repositoryName=repo, tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ecr.delete_repository(repositoryName=repo, force=True),
                             "RepositoryNotFoundException"))

    comp_name = ctx.unique_name("sim2real-ibplat-comp-")
    comp = ib.create_component(
        name=comp_name, semanticVersion="1.0.0", platform="Linux",
        data=_DOCUMENT, clientToken=str(uuid.uuid4()), tags={"sim2real": CHECK},
    )["componentBuildVersionArn"]
    ctx.on_cleanup(_teardown(lambda: ib.delete_component(componentBuildVersionArn=comp),
                             "ResourceNotFoundException"))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:imagebuilder:{re.escape(ctx.region)}:{ctx.account}:component/"
        rf"{re.escape(comp_name.lower())}/1\.0\.0/\d+", comp,
    ), f"CreateComponent returned build version ARN {comp!r}"

    name = ctx.unique_name("sim2real-ibplat-recipe-")
    request = {
        "name": name, "semanticVersion": "1.0.0", "containerType": "DOCKER",
        "parentImage": _PUBLIC_PARENT, "components": [{"componentArn": comp}],
        "targetRepository": {"service": "ECR", "repositoryName": repo},
        "dockerfileTemplateData": _TEMPLATE, "tags": {"sim2real": CHECK},
    }

    try:
        accepted = ib.create_container_recipe(clientToken=str(uuid.uuid4()), **request)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        arn = accepted["containerRecipeArn"]
        ctx.on_cleanup(_teardown(lambda: ib.delete_container_recipe(containerRecipeArn=arn),
                                 "ResourceNotFoundException"))
        raise AssertionError("a recipe with an ECR Public parent and no platformOverride was created")
    expected = (
        "InvalidParameterCombinationException",
        "The value supplied for parameter 'parentImage' is not valid. You must specify a platform "
        "override when using ECR Public Repositories as your parent image.",
    )
    assert got == expected, f"refusal was {got!r}, expected {expected!r}"
    stored = _listed(ib, name)
    assert stored == [], f"the refused request left recipes listed under its name: {stored!r}"

    arn = ib.create_container_recipe(
        clientToken=str(uuid.uuid4()), platformOverride="Linux", **request
    )["containerRecipeArn"]
    ctx.on_cleanup(_teardown(lambda: ib.delete_container_recipe(containerRecipeArn=arn),
                             "ResourceNotFoundException"))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:imagebuilder:{re.escape(ctx.region)}:{ctx.account}:container-recipe/"
        rf"{re.escape(name.lower())}/1\.0\.0", arn,
    ), f"CreateContainerRecipe returned ARN {arn!r}"
    recipe = ib.get_container_recipe(containerRecipeArn=arn)["containerRecipe"]
    seen = (recipe["parentImage"], recipe["platform"])
    assert seen == (_PUBLIC_PARENT, "Linux"), f"stored parentImage and platform were {seen!r}"
    listed = _listed(ib, name)
    assert listed == [arn], f"listing by name returned {listed!r}, expected only the created recipe"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
