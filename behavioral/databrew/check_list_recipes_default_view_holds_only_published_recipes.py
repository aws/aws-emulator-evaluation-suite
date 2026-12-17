"""list-recipes-default-view-holds-only-published-recipes."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-recipes-default-view-holds-only-published-recipes"
GROUP = "recipes"
SERVICES = ["databrew"]

_LIST_BUDGET_S = 60


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _remove_recipe(db, name):
    published = [
        r["RecipeVersion"]
        for page in db.get_paginator("list_recipe_versions").paginate(Name=name)
        for r in page.get("Recipes", [])
    ]
    for version in published:
        db.delete_recipe_version(Name=name, RecipeVersion=version)
    db.delete_recipe_version(Name=name, RecipeVersion="LATEST_WORKING")


def _versions_listed(db, name, **view):
    """The RecipeVersion of every ListRecipes entry named ``name`` in the requested view."""
    return sorted(
        r.get("RecipeVersion")
        for page in db.get_paginator("list_recipes").paginate(**view)
        for r in page.get("Recipes", [])
        if r.get("Name") == name
    )


def _until(read, want):
    deadline = time.monotonic() + _LIST_BUDGET_S
    while True:
        got = read()
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"ListRecipes kept answering {got!r}, expected {want!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListRecipes without RecipeVersion lists published versions only: a never-published recipe
    appears just under LATEST_WORKING, and after publishing the default view lists it at 1.0.
    """
    db = ctx.client("databrew")
    draft = ctx.unique_name("sim2real-behav-dbr-lr-draft-")
    released = ctx.unique_name("sim2real-behav-dbr-lr-rel-")
    steps = [{"Action": {"Operation": "LOWER_CASE", "Parameters": {"sourceColumn": "label"}}}]

    for name in (draft, released):
        db.create_recipe(Name=name, Steps=steps, Tags={"sim2real": CHECK})
        ctx.on_cleanup(
            _teardown(lambda n=name: _remove_recipe(db, n), "ResourceNotFoundException")
        )

    db.publish_recipe(Name=released, Description="first release")

    _until(lambda: _versions_listed(db, released), ["1.0"])
    _until(lambda: _versions_listed(db, draft, RecipeVersion="LATEST_WORKING"), ["0.1"])
    _until(lambda: _versions_listed(db, released, RecipeVersion="LATEST_PUBLISHED"), ["1.0"])

    # The draft was never published, so it has no version the default view could list.
    hidden = _versions_listed(db, draft)
    assert hidden == [], f"the default ListRecipes view lists the unpublished recipe at {hidden!r}"
    hidden = _versions_listed(db, draft, RecipeVersion="LATEST_PUBLISHED")
    assert hidden == [], f"the LATEST_PUBLISHED view lists the unpublished recipe at {hidden!r}"

    db.publish_recipe(Name=draft)
    _until(lambda: _versions_listed(db, draft), ["1.0"])


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
