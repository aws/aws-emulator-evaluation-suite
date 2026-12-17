"""recipe-parent-image-naming-a-missing-parameter-rejected-until-it-exists."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "recipe-parent-image-naming-a-missing-parameter-rejected-until-it-exists"
GROUP = "parent-image-reference"
SERVICES = ["imagebuilder", "ssm"]

# Amazon Linux 2023 AMI id that AWS publishes in its own public parameter namespace.
_PUBLIC_AMI_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_COMPONENT_DOC = """name: echo-only
schemaVersion: 1.0
phases:
  - name: build
    steps:
      - name: Say
        action: ExecuteBash
        inputs:
          commands:
            - echo recipe-reference
"""


def _teardown(undo, *not_found: str):
    """A cleanup whose failure raises; only the named not-found codes mean already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an acceptance fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call was accepted: {result!r}")


def _recipes_named(ib, name: str) -> list[str]:
    """ARNs of every image recipe this account owns under ``name``."""
    arns: list[str] = []
    kwargs = {"owner": "Self", "filters": [{"name": "name", "values": [name]}]}
    while True:
        page = ib.list_image_recipes(**kwargs)
        arns += [r["arn"] for r in page["imageRecipeSummaryList"] if r["name"] == name]
        if not page.get("nextToken"):
            return arns
        kwargs["nextToken"] = page["nextToken"]


def _read_once_validated(ctx, ssm, name: str, _budget_s: float = 60.0) -> dict:
    """The parameter ``name`` once GetParameter finds it.

    Parameter Store validates an aws:ec2:image value after PutParameter returns, and the parameter
    reads as ParameterNotFound until that validation completes; this waits for it under a deadline.
    """
    wait_s = min(_budget_s, ctx.time_left())
    deadline = time.monotonic() + wait_s
    while True:
        try:
            return ssm.get_parameter(Name=name)["Parameter"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ParameterNotFound":
                raise
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"the aws:ec2:image parameter {name!r} still read as ParameterNotFound "
                f"{wait_s:.0f} s after PutParameter returned"
            )
        time.sleep(1.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An image recipe whose parent image is ``ssm:<name>`` is refused while that parameter is absent,
    and the identical request is accepted, keeping the reference, once the parameter holds an AMI id.
    """
    ib = ctx.client("imagebuilder")
    ssm = ctx.client("ssm")
    marker = {"sim2real": CHECK}

    component_arn = ib.create_component(
        name=ctx.unique_name("sim2real-xsvc-comp-"), semanticVersion="1.0.0", platform="Linux",
        data=_COMPONENT_DOC, clientToken=str(uuid.uuid4()), tags=marker,
    )["componentBuildVersionArn"]
    ctx.on_cleanup(_teardown(
        lambda: ib.delete_component(componentBuildVersionArn=component_arn), "ResourceNotFoundException"
    ))

    ami = ssm.get_parameter(Name=_PUBLIC_AMI_PARAMETER)["Parameter"]["Value"]
    assert ami.startswith("ami-"), f"the public AMI parameter held {ami!r}, not an AMI id"

    recipe_name = ctx.unique_name("sim2real-xsvc-recipe-")
    parameter = "/" + ctx.unique_name("sim2real-xsvc-parent-")
    parent = f"ssm:{parameter}"

    def create_recipe():
        return ib.create_image_recipe(
            name=recipe_name, semanticVersion="1.0.0", parentImage=parent,
            components=[{"componentArn": component_arn}], clientToken=str(uuid.uuid4()), tags=marker,
        )

    code, message = _refusal(create_recipe)
    assert code == "ResourceNotFoundException", (
        f"a parent image naming an absent parameter was refused with code {code!r}"
    )
    # The message wraps the absent parameter's name, which differs on every run, in fixed text.
    head = "The following required resource 'SsmParameter' cannot be found: '"
    assert message.startswith(head) and message.endswith("'."), (
        f"the refusal of an absent parent parameter said {message!r}, expected {head!r} + <name> + \"'.\""
    )
    assert message[len(head) : -2] == parameter, "the refusal does not name the absent parameter"
    assert _recipes_named(ib, recipe_name) == [], "the refused recipe is listed anyway"

    ssm.put_parameter(
        Name=parameter, Value=ami, Type="String", DataType="aws:ec2:image",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ssm.delete_parameter(Name=parameter), "ParameterNotFound"))

    stored = _read_once_validated(ctx, ssm, parameter)
    assert stored["Value"] == ami and stored["DataType"] == "aws:ec2:image", (
        f"the parent parameter reads back as {stored['Value'][:4]!r}… of type {stored['DataType']!r}"
    )

    recipe_arn = create_recipe()["imageRecipeArn"]
    ctx.on_cleanup(_teardown(
        lambda: ib.delete_image_recipe(imageRecipeArn=recipe_arn), "ResourceNotFoundException"
    ))
    recipe = ib.get_image_recipe(imageRecipeArn=recipe_arn)["imageRecipe"]
    assert recipe["parentImage"] == parent, (
        f"the recipe stored parent image {recipe['parentImage']!r}, not the reference {parent!r}"
    )
    assert [c["componentArn"] for c in recipe["components"]] == [component_arn], (
        f"the recipe holds components {recipe['components']!r}"
    )
    assert _recipes_named(ib, recipe_name) == [recipe_arn], (
        f"listing recipes named {recipe_name!r} gave {_recipes_named(ib, recipe_name)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
