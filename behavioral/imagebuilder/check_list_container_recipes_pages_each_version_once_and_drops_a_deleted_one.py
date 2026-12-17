"""list-container-recipes-pages-each-version-once-and-drops-a-deleted-one."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-container-recipes-pages-each-version-once-and-drops-a-deleted-one"
GROUP = "pagination"
SERVICES = ["imagebuilder"]

_VERSIONS = ("2.4.0", "2.4.1", "2.5.0")
_PARENT = "public.ecr.aws/amazonlinux/amazonlinux:2023"
_DOCKERFILE = "FROM {{ imagebuilder:parentImage }}\n{{ imagebuilder:environments }}\n{{ imagebuilder:components }}\n"


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _walk(ib, name: str) -> list[list[str]]:
    """The recipe ARNs under ``name``, page by page, following nextToken with maxResults 1."""
    pages: list[list[str]] = []
    token = None
    for _ in range(20):
        request = {"owner": "Self", "maxResults": 1,
                   "filters": [{"name": "name", "values": [name]}]}
        if token:
            request["nextToken"] = token
        page = ib.list_container_recipes(**request)
        pages.append([s["arn"] for s in page["containerRecipeSummaryList"]])
        token = page.get("nextToken")
        if not token:
            return pages
    raise AssertionError(f"still paging after 20 pages; pages so far {pages!r}")


def _settled(ib, name: str, want: set[str]) -> list[list[str]]:
    """Poll the paged listing until its ARNs are exactly ``want``; the last walk is returned."""
    deadline = time.monotonic() + 90
    while True:
        pages = _walk(ib, name)
        if {a for page in pages for a in page} == want:
            return pages
        if time.monotonic() > deadline:
            raise AssertionError(f"listing under the name gave pages {pages!r}, wanted {sorted(want)!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListContainerRecipes pages one recipe version per page with maxResults 1, each version
    exactly once and only under its own name, and stops listing a version once it is deleted.

    Reference: https://docs.aws.amazon.com/imagebuilder/latest/APIReference/API_ListContainerRecipes.html
    """
    ib = ctx.client("imagebuilder")
    ecr = ctx.client("ecr")
    name = ctx.unique_name("sim2real-ctr-pages-")
    other = ctx.unique_name("sim2real-ctr-other-")
    repo = name.lower()

    ecr.create_repository(repositoryName=repo, tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ecr.delete_repository(repositoryName=repo, force=True),
                             "RepositoryNotFoundException"))

    def create(recipe_name: str, version: str) -> str:
        arn = ib.create_container_recipe(
            containerType="DOCKER",
            name=recipe_name,
            semanticVersion=version,
            description="sim2real container recipe for paging",
            parentImage=_PARENT,
            platformOverride="Linux",
            dockerfileTemplateData=_DOCKERFILE,
            targetRepository={"service": "ECR", "repositoryName": repo},
            tags={"sim2real": CHECK},
            clientToken=str(uuid.uuid4()),
        )["containerRecipeArn"]
        ctx.on_cleanup(_teardown(lambda a=arn: ib.delete_container_recipe(containerRecipeArn=a),
                                 "ResourceNotFoundException"))
        return arn

    arns = {version: create(name, version) for version in _VERSIONS}
    decoy = create(other, _VERSIONS[0])
    for version, arn in arns.items():
        assert arn.endswith(f":container-recipe/{name.lower()}/{version}"), (
            f"version {version} was minted as an ARN ending {arn.rsplit(':', 1)[-1]!r}"
        )

    pages = _settled(ib, name, set(arns.values()))
    listed = [a for page in pages for a in page]
    assert all(len(page) <= 1 for page in pages), f"a page held more than maxResults 1: {pages!r}"
    assert len(listed) == len(_VERSIONS), f"a version was listed twice across pages: {pages!r}"
    assert decoy not in listed, "the name filter let a recipe with another name through"

    gone = arns[_VERSIONS[1]]
    ib.delete_container_recipe(containerRecipeArn=gone)
    pages = _settled(ib, name, {arns[_VERSIONS[0]], arns[_VERSIONS[2]]})
    remaining = [a for page in pages for a in page]
    assert len(remaining) == 2, f"after the delete the pages listed {pages!r}"

    try:
        ib.get_container_recipe(containerRecipeArn=gone)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        raise AssertionError("the deleted version still reads back through GetContainerRecipe")
    expected = (
        "ResourceNotFoundException",
        f"The following required resource 'ContainerRecipe' cannot be found: '{gone}'.",
    )
    assert got == expected, f"reading the deleted version gave {got!r}, expected {expected!r}"
    kept = ib.get_container_recipe(containerRecipeArn=arns[_VERSIONS[2]])["containerRecipe"]
    assert (kept["version"], kept["parentImage"]) == (_VERSIONS[2], _PARENT), (
        f"a surviving version read back as {kept['version']!r} with parent {kept['parentImage']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
