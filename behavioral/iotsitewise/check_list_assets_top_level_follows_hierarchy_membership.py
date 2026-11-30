"""list-assets-top-level-follows-hierarchy-membership."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'list-assets-top-level-follows-hierarchy-membership'
GROUP = 'hierarchy'
SERVICES = ['iotsitewise']


def _absorb_missing(fn) -> None:
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _until_active(read, key: str, budget_s: float = 240.0) -> dict:
    """Poll ``read()`` until ``key`` reports ACTIVE; FAILED or an exhausted budget raises."""
    deadline = time.monotonic() + budget_s
    while True:
        out = read()
        state = out[key]["state"]
        if state == "ACTIVE":
            return out
        if state == "FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"{key} stopped at {state!r}: {out[key].get('error')!r}")
        time.sleep(2)


def _remove_asset(sw, asset_id: str, budget_s: float = 240.0) -> None:
    """Delete an asset and wait until it can no longer be described."""
    _absorb_missing(lambda: sw.delete_asset(assetId=asset_id))
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        try:
            sw.describe_asset(assetId=asset_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"asset was still described {budget_s}s after its delete")


def _remove_model(sw, model_id: str, budget_s: float = 240.0) -> None:
    """Delete an asset model and wait until it can no longer be described."""
    _absorb_missing(lambda: sw.delete_asset_model(assetModelId=model_id))
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        try:
            sw.describe_asset_model(assetModelId=model_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"asset model was still described {budget_s}s after its delete")


def _ids(sw, **query) -> set:
    found = set()
    for page in sw.get_paginator("list_assets").paginate(**query):
        found.update(a["id"] for a in page["assetSummaries"])
    return found


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListAssets TOP_LEVEL drops an asset once it is associated under a parent and lists it again
    after it is disassociated, while ALL for its model lists it throughout.
    """
    sw = ctx.client("iotsitewise")
    leaf = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-tl-leaf-"), tags={"sim2real": CHECK})
    leaf_model = leaf["assetModelId"]
    ctx.on_cleanup(lambda m=leaf_model: _remove_model(sw, m))
    _until_active(lambda: sw.describe_asset_model(assetModelId=leaf_model), "assetModelStatus")

    root = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-tl-root-"),
        assetModelHierarchies=[{"name": "Pumps", "childAssetModelId": leaf_model}],
        tags={"sim2real": CHECK},
    )
    root_model = root["assetModelId"]
    ctx.on_cleanup(lambda m=root_model: _remove_model(sw, m))
    root_desc = _until_active(lambda: sw.describe_asset_model(assetModelId=root_model),
                              "assetModelStatus")
    hierarchy_id = root_desc["assetModelHierarchies"][0]["id"]

    parent = sw.create_asset(assetName=ctx.unique_name("sim2real-tl-parent-"),
                             assetModelId=root_model, tags={"sim2real": CHECK})["assetId"]
    ctx.on_cleanup(lambda a=parent: _remove_asset(sw, a))
    _until_active(lambda: sw.describe_asset(assetId=parent), "assetStatus")
    child = sw.create_asset(assetName=ctx.unique_name("sim2real-tl-child-"),
                            assetModelId=leaf_model, tags={"sim2real": CHECK})["assetId"]
    ctx.on_cleanup(lambda a=child: _remove_asset(sw, a))
    _until_active(lambda: sw.describe_asset(assetId=child), "assetStatus")

    top = _ids(sw, filter="TOP_LEVEL")
    assert {parent, child} <= top, (
        f"before association TOP_LEVEL held parent={parent in top}, child={child in top}")

    sw.associate_assets(assetId=parent, hierarchyId=hierarchy_id, childAssetId=child)
    linked = {"child": None}

    def _unlink() -> None:
        if linked["child"]:
            _absorb_missing(lambda: sw.disassociate_assets(
                assetId=parent, hierarchyId=hierarchy_id, childAssetId=child))
            _until_active(lambda: sw.describe_asset(assetId=parent), "assetStatus")
    linked["child"] = child
    ctx.on_cleanup(_unlink)

    children = [s["id"] for page in sw.get_paginator("list_associated_assets").paginate(
        assetId=parent, hierarchyId=hierarchy_id) for s in page["assetSummaries"]]
    assert children == [child], f"the parent lists children {len(children)} long, not the child"
    top = _ids(sw, filter="TOP_LEVEL")
    assert parent in top and child not in top, (
        f"while associated TOP_LEVEL held parent={parent in top}, child={child in top}")
    under_model = _ids(sw, filter="ALL", assetModelId=leaf_model)
    assert under_model == {child}, (
        f"ALL for the child's model held {len(under_model)} asset(s), child={child in under_model}")

    sw.disassociate_assets(assetId=parent, hierarchyId=hierarchy_id, childAssetId=child)
    linked["child"] = None
    _until_active(lambda: sw.describe_asset(assetId=parent), "assetStatus")
    top = _ids(sw, filter="TOP_LEVEL")
    assert {parent, child} <= top, (
        f"after disassociation TOP_LEVEL held parent={parent in top}, child={child in top}")
    assert _ids(sw, filter="ALL", assetModelId=leaf_model) == {child}, (
        "ALL for the child's model no longer lists exactly the child")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
