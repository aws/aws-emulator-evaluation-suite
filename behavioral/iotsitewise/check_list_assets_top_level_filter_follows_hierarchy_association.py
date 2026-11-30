"""list-assets-top-level-filter-follows-hierarchy-association."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-assets-top-level-filter-follows-hierarchy-association"
GROUP = "hierarchy"
SERVICES = ["iotsitewise"]

_TAGS = {"sim2real": CHECK}
_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _await_state(read, want: str, label: str, budget_s: float = 180.0) -> None:
    """Poll ``read()`` (a status state) until it equals ``want``; FAILED or the deadline raises."""
    deadline = time.monotonic() + budget_s
    while True:
        state = read()
        if state == want:
            return
        if state == "FAILED":
            raise AssertionError(f"{label} reached FAILED while waiting for {want}")
        if time.monotonic() > deadline:
            raise AssertionError(f"{label} still {state!r} after {budget_s}s, wanted {want}")
        time.sleep(2)


def _delete_and_wait(delete, read, label: str, budget_s: float = 60.0) -> None:
    """Issue ``delete()`` and poll ``read()`` until ResourceNotFoundException; others raise."""
    try:
        delete()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"{label} still readable {budget_s}s after its delete")
        time.sleep(2)


def _id(value: str, label: str) -> str:
    """``value`` once it has the service's lowercase UUID id shape; any other shape raises."""
    assert _ID.fullmatch(value), f"{label} id {value!r} is not a lowercase UUID"
    return value


def _top_level_has(sw, asset_id: str) -> bool:
    """Whether ListAssets with the TOP_LEVEL filter, read across every page, names ``asset_id``."""
    pages = sw.get_paginator("list_assets").paginate(filter="TOP_LEVEL")
    return any(s["id"] == asset_id for page in pages for s in page["assetSummaries"])


def _converge(probe, want: bool, label: str, budget_s: float = 120.0) -> None:
    """Poll ``probe()`` until it returns ``want``; the deadline raises naming ``label``."""
    deadline = time.monotonic() + budget_s
    while probe() != want:
        if time.monotonic() > deadline:
            raise AssertionError(f"{label}: still {not want} after {budget_s}s")
        time.sleep(2)


def _all_for_model(sw, model_id: str) -> list[str]:
    """Ids ListAssets with the ALL filter returns for ``model_id``, read across every page."""
    pages = sw.get_paginator("list_assets").paginate(filter="ALL", assetModelId=model_id)
    return [s["id"] for page in pages for s in page["assetSummaries"]]


def _disassociate_if_linked(sw, parent: str, hierarchy: str, child: str) -> None:
    """Remove the parent-child link when it is still present."""
    linked = sw.list_associated_assets(assetId=parent, hierarchyId=hierarchy)["assetSummaries"]
    if any(s["id"] == child for s in linked):
        sw.disassociate_assets(assetId=parent, hierarchyId=hierarchy, childAssetId=child)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListAssets TOP_LEVEL omits an asset while it is associated under a parent and lists it again
    once disassociated; the ALL filter for its model lists it throughout.

    Reference: https://docs.aws.amazon.com/iot-sitewise/latest/APIReference/API_ListAssets.html
    """
    sw = ctx.client("iotsitewise")

    child_model = _id(sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-tl-child-"), tags=_TAGS
    )["assetModelId"], "child asset model")
    ctx.on_cleanup(lambda m=child_model: _delete_and_wait(
        lambda: sw.delete_asset_model(assetModelId=m),
        lambda: sw.describe_asset_model(assetModelId=m), "child asset model"))
    _await_state(lambda: sw.describe_asset_model(assetModelId=child_model)["assetModelStatus"]["state"],
                 "ACTIVE", "child asset model")

    parent_model = _id(sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-tl-parent-"),
        assetModelHierarchies=[{"name": "Units", "childAssetModelId": child_model}],
        tags=_TAGS,
    )["assetModelId"], "parent asset model")
    ctx.on_cleanup(lambda m=parent_model: _delete_and_wait(
        lambda: sw.delete_asset_model(assetModelId=m),
        lambda: sw.describe_asset_model(assetModelId=m), "parent asset model"))
    _await_state(lambda: sw.describe_asset_model(assetModelId=parent_model)["assetModelStatus"]["state"],
                 "ACTIVE", "parent asset model")

    child = _id(sw.create_asset(
        assetName=ctx.unique_name("sim2real-tl-unit-"), assetModelId=child_model, tags=_TAGS
    )["assetId"], "child asset")
    ctx.on_cleanup(lambda a=child: _delete_and_wait(
        lambda: sw.delete_asset(assetId=a), lambda: sw.describe_asset(assetId=a), "child asset"))
    parent = _id(sw.create_asset(
        assetName=ctx.unique_name("sim2real-tl-site-"), assetModelId=parent_model, tags=_TAGS
    )["assetId"], "parent asset")
    ctx.on_cleanup(lambda a=parent: _delete_and_wait(
        lambda: sw.delete_asset(assetId=a), lambda: sw.describe_asset(assetId=a), "parent asset"))
    _await_state(lambda: sw.describe_asset(assetId=child)["assetStatus"]["state"], "ACTIVE", "child asset")
    _await_state(lambda: sw.describe_asset(assetId=parent)["assetStatus"]["state"], "ACTIVE", "parent asset")

    _converge(lambda: _top_level_has(sw, child), True, "unassociated child listed in TOP_LEVEL")
    before = _all_for_model(sw, child_model)
    assert before == [child], f"ALL for the child model listed {before!r} before association, not just the child"

    hierarchy = _id(sw.describe_asset(assetId=parent)["assetHierarchies"][0]["id"], "hierarchy")
    sw.associate_assets(assetId=parent, hierarchyId=hierarchy, childAssetId=child)
    ctx.on_cleanup(lambda: _disassociate_if_linked(sw, parent, hierarchy, child))

    _converge(lambda: _top_level_has(sw, child), False, "associated child still listed as TOP_LEVEL")
    assert _top_level_has(sw, parent), "the parent asset fell out of the TOP_LEVEL listing"
    during = _all_for_model(sw, child_model)
    assert during == [child], f"ALL for the child model listed {during!r} while associated, not just the child"

    sw.disassociate_assets(assetId=parent, hierarchyId=hierarchy, childAssetId=child)
    _converge(lambda: _top_level_has(sw, child), True, "disassociated child missing from TOP_LEVEL")
    after = _all_for_model(sw, child_model)
    assert after == [child], f"ALL for the child model listed {after!r} after disassociation, not just the child"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
