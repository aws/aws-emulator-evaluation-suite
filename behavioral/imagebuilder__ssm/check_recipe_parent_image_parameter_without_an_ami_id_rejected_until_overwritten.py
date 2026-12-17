"""recipe-parent-image-parameter-without-an-ami-id-rejected-until-overwritten."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "recipe-parent-image-parameter-without-an-ami-id-rejected-until-overwritten"
GROUP = "parent-image-reference"
SERVICES = ["imagebuilder", "ssm"]

_AL2023_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_BUILD_DOC = """name: marker-step
schemaVersion: 1.0
phases:
  - name: build
    steps:
      - name: Marker
        action: ExecuteBash
        inputs:
          commands:
            - printf 'parent value check'
"""


def _undo(call, *gone_codes: str):
    """Teardown running ``call()``; any error but the resource's own not-found codes raises."""

    def teardown() -> None:
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return teardown


def _rejected(call) -> tuple[str, str]:
    """The code and message ``call`` is refused with; raises when it is accepted."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was accepted, expected a refusal: {answer!r}")


def _own_recipe_arns(ib, name: str) -> list[str]:
    """Every recipe ARN listed for ``name`` among the caller's own recipes, all pages."""
    found: list[str] = []
    token = None
    while True:
        kwargs = {"owner": "Self", "filters": [{"name": "name", "values": [name]}]}
        if token:
            kwargs["nextToken"] = token
        page = ib.list_image_recipes(**kwargs)
        found.extend(s["arn"] for s in page["imageRecipeSummaryList"] if s["name"] == name)
        token = page.get("nextToken")
        if not token:
            return found


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A recipe's ``ssm:`` parent image is read when the recipe is created: a parameter whose value is
    not an AMI id is refused, and after the value is overwritten with one the same request succeeds.
    """
    ib = ctx.client("imagebuilder")
    ssm = ctx.client("ssm")

    component = ib.create_component(
        name=ctx.unique_name("sim2real-xsvc-step-"), semanticVersion="1.0.0", platform="Linux",
        data=_BUILD_DOC, clientToken=str(uuid.uuid4()), tags={"sim2real": CHECK},
    )["componentBuildVersionArn"]
    ctx.on_cleanup(_undo(lambda: ib.delete_component(componentBuildVersionArn=component),
                         "ResourceNotFoundException"))

    image_id = ssm.get_parameter(Name=_AL2023_PARAMETER)["Parameter"]["Value"]
    assert image_id.startswith("ami-"), f"{_AL2023_PARAMETER} holds {image_id!r}"

    holder = "/" + ctx.unique_name("sim2real-xsvc-holder-")
    first = ssm.put_parameter(Name=holder, Value="release-candidate-7", Type="String",
                              Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_undo(lambda: ssm.delete_parameter(Name=holder), "ParameterNotFound"))
    assert first["Version"] == 1, f"the new parameter started at version {first['Version']!r}"

    name = ctx.unique_name("sim2real-xsvc-rcp-")
    reference = f"ssm:{holder}"

    def create():
        return ib.create_image_recipe(
            name=name, semanticVersion="2.0.0", parentImage=reference,
            components=[{"componentArn": component}], clientToken=str(uuid.uuid4()),
            tags={"sim2real": CHECK},
        )

    refusal = _rejected(create)
    assert refusal == (
        "InvalidParameterValueException",
        "The value supplied for parameter 'parentImage' is not valid. "
        "The supplied SSM Parameter is not an AMI ID.",
    ), f"a parent parameter holding plain text was refused with {refusal!r}"
    assert _own_recipe_arns(ib, name) == [], "a refused recipe appears in the recipe list"

    second = ssm.put_parameter(Name=holder, Value=image_id, Type="String", Overwrite=True)
    assert second["Version"] == 2, f"the overwrite produced version {second['Version']!r}"
    current = ssm.get_parameter(Name=holder)["Parameter"]
    assert current["Value"] == image_id and current["Version"] == 2, (
        f"the parameter reads back at version {current['Version']!r}"
    )

    arn = create()["imageRecipeArn"]
    ctx.on_cleanup(_undo(lambda: ib.delete_image_recipe(imageRecipeArn=arn), "ResourceNotFoundException"))
    stored = ib.get_image_recipe(imageRecipeArn=arn)["imageRecipe"]
    assert stored["parentImage"] == reference, (
        f"the recipe kept parent image {stored['parentImage']!r} rather than {reference!r}"
    )
    assert stored["version"] == "2.0.0", f"the recipe reads back at version {stored['version']!r}"
    assert _own_recipe_arns(ib, name) == [arn], f"recipes listed under {name!r}: {_own_recipe_arns(ib, name)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
