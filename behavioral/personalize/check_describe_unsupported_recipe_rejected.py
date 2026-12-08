"""describe-unsupported-recipe-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-unsupported-recipe-rejected"
GROUP = "recipes"
SERVICES = ["personalize"]
_UNSUPPORTED_TEMPLATE = (
    "This recipe with ARN {arn} is unsupported. Please use the supported recipes listed at "
    "https://docs.aws.amazon.com/personalize/latest/dg/working-with-predefined-recipes.html"
)


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises with what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _listed_arns(p) -> set[str]:
    """Every recipe ARN ListRecipes returns, all pages."""
    arns, kwargs = set(), {"maxResults": 25}
    while True:
        page = p.list_recipes(**kwargs)
        arns |= {r["recipeArn"] for r in page["recipes"]}
        token = page.get("nextToken")
        if not token:
            return arns
        kwargs["nextToken"] = token


@tags("axis:rejection", "cap:c5", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeRecipe of a well-formed recipe ARN that names no recipe is refused as an unsupported
    recipe, while a listed recipe under the same ARN prefix is described.

    Reference: https://docs.aws.amazon.com/personalize/latest/dg/working-with-predefined-recipes.html
    """
    p = ctx.client("personalize")
    arns = _listed_arns(p)
    assert arns, "ListRecipes returned no recipes to use as the control"
    control = sorted(arns)[0]
    described = p.describe_recipe(recipeArn=control)["recipe"]
    assert described.get("recipeArn") == control, (
        f"control DescribeRecipe of a listed recipe answered recipeArn {described.get('recipeArn')!r}"
    )

    prefix = control.rsplit("/", 1)[0]
    unknown = f"{prefix}/{ctx.unique_name('sim2real-behav-recipe-')}"
    assert unknown not in arns, f"the fabricated recipe ARN {unknown!r} is listed"

    code, message = _refusal(lambda: p.describe_recipe(recipeArn=unknown))
    assert code == "InvalidInputException", (
        f"DescribeRecipe of an unknown recipe answered code {code!r}: {message!r}"
    )
    assert message.replace(unknown, "{arn}") == _UNSUPPORTED_TEMPLATE, (
        f"the refusal message, with the refused ARN masked, differs: {message!r}"
    )
    assert unknown not in _listed_arns(p), f"the refused recipe ARN {unknown!r} appeared in ListRecipes"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
