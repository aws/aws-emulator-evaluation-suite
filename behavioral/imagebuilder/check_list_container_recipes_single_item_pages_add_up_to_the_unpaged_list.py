"""list-container-recipes-single-item-pages-add-up-to-the-unpaged-list."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-container-recipes-single-item-pages-add-up-to-the-unpaged-list"
GROUP = "pagination"
SERVICES = ["imagebuilder"]

_STEP = """name: sim2real-recipe-step
schemaVersion: 1.0
phases:
  - name: build
    steps:
      - name: WriteMarker
        action: ExecuteBash
        inputs:
          commands:
            - printf 'built\\n' > /tmp/sim2real-marker
"""

_DOCKERFILE = "FROM {{ imagebuilder:parentImage }}\n{{ imagebuilder:components }}\n"


def _gone(undo, *missing_codes):
    """Cleanup that treats only the resource's own not-found codes as already deleted."""

    def _run():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing_codes:
                raise

    return _run


def _refusal(call) -> tuple:
    """(code, message) of the error ``call`` raises; a success fails the check with its answer."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but succeeded with {answer!r}")


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListContainerRecipes paged one item at a time returns each recipe the filter matches exactly
    once, the pages together equal the unpaged answer, and a token it never issued is refused.

    Reference: https://docs.aws.amazon.com/imagebuilder/latest/APIReference/API_ListContainerRecipes.html
    """
    ib = ctx.client("imagebuilder")
    ecr = ctx.client("ecr")

    repo = ctx.unique_name("sim2real-ibcr-repo-").lower()
    ecr.create_repository(repositoryName=repo, tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(
        _gone(lambda: ecr.delete_repository(repositoryName=repo, force=True), "RepositoryNotFoundException")
    )

    component_name = ctx.unique_name("sim2real-ibcr-comp-")
    component_arn = ib.create_component(
        name=component_name,
        semanticVersion="1.0.0",
        platform="Linux",
        data=_STEP,
        clientToken=str(uuid.uuid4()),
        tags={"sim2real": CHECK},
    )["componentBuildVersionArn"]
    ctx.on_cleanup(
        _gone(lambda: ib.delete_component(componentBuildVersionArn=component_arn), "ResourceNotFoundException")
    )
    assert re.fullmatch(
        rf"arn:aws[^:]*:imagebuilder:{re.escape(ctx.region)}:{ctx.account}:"
        rf"component/{re.escape(component_name.lower())}/1\.0\.0/1",
        component_arn,
    ), f"component build version ARN has an unexpected form: {component_arn!r}"

    names = [ctx.unique_name(f"sim2real-ibcr-{i}-") for i in range(3)]
    made = set()
    for name in names:
        arn = ib.create_container_recipe(
            name=name,
            semanticVersion="1.0.0",
            containerType="DOCKER",
            parentImage="public.ecr.aws/amazonlinux/amazonlinux:2023",
            platformOverride="Linux",
            components=[{"componentArn": component_arn}],
            targetRepository={"service": "ECR", "repositoryName": repo},
            dockerfileTemplateData=_DOCKERFILE,
            clientToken=str(uuid.uuid4()),
            tags={"sim2real": CHECK},
        )["containerRecipeArn"]
        ctx.on_cleanup(
            _gone(lambda a=arn: ib.delete_container_recipe(containerRecipeArn=a), "ResourceNotFoundException")
        )
        assert re.fullmatch(
            rf"arn:aws[^:]*:imagebuilder:{re.escape(ctx.region)}:{ctx.account}:"
            rf"container-recipe/{re.escape(name.lower())}/1\.0\.0",
            arn,
        ), f"container recipe ARN has an unexpected form: {arn!r}"
        made.add(arn)
    assert len(made) == 3, f"three creates returned {len(made)} distinct ARNs"
    scope = [{"name": "name", "values": names}]

    # A fresh recipe may reach the listing a moment after its create returns.
    deadline = time.monotonic() + 60
    while True:
        unpaged = [r["arn"] for r in ib.list_container_recipes(filters=scope)["containerRecipeSummaryList"]]
        if set(unpaged) == made or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert sorted(unpaged) == sorted(made), (
        f"the unpaged, name-filtered listing returned {sorted(unpaged)!r}, expected {sorted(made)!r}"
    )

    paged, sizes, token = [], [], None
    for _ in range(10):
        request = {"filters": scope, "maxResults": 1}
        if token:
            request["nextToken"] = token
        page = ib.list_container_recipes(**request)
        items = page["containerRecipeSummaryList"]
        sizes.append(len(items))
        paged.extend(r["arn"] for r in items)
        token = page.get("nextToken")
        if not token:
            break
    assert token is None, f"the listing still offered a nextToken after {len(sizes)} single-item pages"
    assert max(sizes) == 1, f"pages requested with maxResults=1 held {sizes!r} items"
    assert len(paged) == len(set(paged)), f"a recipe appeared on more than one page: {paged!r}"
    assert sorted(paged) == sorted(unpaged), (
        f"single-item pages returned {sorted(paged)!r}, the unpaged listing {sorted(unpaged)!r}"
    )

    forged = "sim2real-never-issued-" + uuid.uuid4().hex
    got = _refusal(lambda: ib.list_container_recipes(filters=scope, maxResults=1, nextToken=forged))
    assert got == (
        "InvalidParameterValueException",
        "The value supplied for parameter 'nextToken' is not valid. "
        "The provided token does not meet the required format.",
    ), (
        f"a nextToken the listing never issued answered {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
