"""recipe-description-agrees-with-listing."""
from __future__ import annotations

import re

from behavioral_harness import tags

CHECK = "recipe-description-agrees-with-listing"
GROUP = "recipes"
SERVICES = ["personalize"]

_NAME = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9\-_]*$")
_RECIPE_ARN = re.compile(r"^arn:aws[a-z-]*:personalize:::recipe/(?P<name>.+)$")
_ALGORITHM_ARN = re.compile(r"^arn:aws[a-z-]*:personalize:::algorithm/.+$")
# The recipe types the developer guide documents, plus TRENDING_NOW, which Trending-Now recipes report.
_RECIPE_TYPES = {
    "PERSONALIZED_ACTIONS",
    "PERSONALIZED_RANKING",
    "POPULAR_ITEMS",
    "RELATED_ITEMS",
    "TRENDING_NOW",
    "USER_PERSONALIZATION",
    "USER_SEGMENTATION",
}


def _every_recipe(p) -> list[dict]:
    """All recipe summaries, following nextToken to the last page."""
    found, kwargs = [], {"maxResults": 25}
    while True:
        page = p.list_recipes(**kwargs)
        found.extend(page["recipes"])
        token = page.get("nextToken")
        if not token:
            return found
        kwargs["nextToken"] = token


@tags("axis:happy-path", "cap:c5", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Every recipe ListRecipes returns is described by DescribeRecipe under the same ARN, name and
    status, every predefined recipe is ACTIVE, and each description names the algorithm that trains
    it and one of the documented recipe types.

    Reference: https://docs.aws.amazon.com/personalize/latest/dg/working-with-predefined-recipes.html
    """
    p = ctx.client("personalize")
    listed = _every_recipe(p)
    assert listed, "ListRecipes returned no recipes across all pages"
    arns = [r["recipeArn"] for r in listed]
    assert len(set(arns)) == len(arns), f"ListRecipes repeated a recipe ARN across pages: {sorted(arns)!r}"

    for summary in listed:
        arn = summary["recipeArn"]
        parsed = _RECIPE_ARN.match(arn)
        assert parsed, f"listed recipe ARN {arn!r} is not a personalize recipe ARN"
        assert parsed.group("name") == summary["name"], (
            f"listed recipe ARN {arn!r} does not end in its name {summary['name']!r}"
        )
        assert _NAME.match(summary["name"]), f"listed recipe name {summary['name']!r} breaks the name pattern"
        assert summary.get("status") == "ACTIVE", f"listed recipe {arn!r} has status {summary.get('status')!r}"

        recipe = p.describe_recipe(recipeArn=arn)["recipe"]
        got = (recipe.get("recipeArn"), recipe.get("name"), recipe.get("status"))
        want = (arn, summary["name"], summary["status"])
        assert got == want, f"DescribeRecipe of {arn!r} answered (arn, name, status) {got!r}, listing said {want!r}"
        algorithm = recipe.get("algorithmArn", "")
        assert _ALGORITHM_ARN.match(algorithm), f"recipe {arn!r} names algorithm {algorithm!r}"
        recipe_type = recipe.get("recipeType")
        assert recipe_type in _RECIPE_TYPES, f"recipe {arn!r} has recipeType {recipe_type!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
