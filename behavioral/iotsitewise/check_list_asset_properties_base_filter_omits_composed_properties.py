"""list-asset-properties-base-filter-omits-composed-properties."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-asset-properties-base-filter-omits-composed-properties"
GROUP = "composition"
SERVICES = ["iotsitewise"]

_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _uuid_id(value, what):
    """Return ``value`` after asserting it is the lowercase UUID AWS mints for ``what``."""
    assert isinstance(value, str) and _UUID.fullmatch(value), (
        f"{what} is not a lowercase UUID: {type(value).__name__} of length {len(str(value))}"
    )
    return value


def _drop(undo, *gone_codes):
    """Cleanup that runs ``undo`` and re-raises anything but the resource's own not-found."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return go


def _until(read, done, what, budget_s=240.0):
    """Re-read until ``done`` holds for the answer; raise naming ``what`` and the last answer."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {seen!r}")
        time.sleep(2)


def _vanished(read):
    """True once ``read`` answers ResourceNotFoundException."""
    try:
        read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _model_ready(sw, model_id, what):
    state = _until(
        lambda: sw.describe_asset_model(assetModelId=model_id)["assetModelStatus"]["state"],
        lambda s: s in ("ACTIVE", "FAILED"), what)
    assert state == "ACTIVE", f"{what} settled in {state!r}, expected 'ACTIVE'"


def _remove_model(sw, model_id):
    sw.delete_asset_model(assetModelId=model_id)
    _until(lambda: _vanished(lambda: sw.describe_asset_model(assetModelId=model_id)), bool,
           "asset model deletion")


def _remove_asset(sw, asset_id):
    sw.delete_asset(assetId=asset_id)
    _until(lambda: _vanished(lambda: sw.describe_asset(assetId=asset_id)), bool, "asset deletion")


def _listed(sw, asset_id, which):
    pages = sw.get_paginator("list_asset_properties").paginate(assetId=asset_id, filter=which)
    rows = {}
    for page in pages:
        for s in page["assetPropertySummaries"]:
            rows[s["id"]] = (s.get("assetCompositeModelId"), [p["name"] for p in s["path"]])
    return rows


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListAssetProperties ALL returns the asset's own and its composed properties, each with its
    path and composite model id, while BASE returns only the properties defined on the asset itself.
    """
    sw = ctx.client("iotsitewise")

    part_id = _uuid_id(sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-pump-"),
        assetModelType="COMPONENT_MODEL",
        assetModelProperties=[{"name": "Vibration", "dataType": "DOUBLE", "type": {"measurement": {}}}],
        tags={"sim2real": CHECK},
    )["assetModelId"], "the component model's assetModelId")
    ctx.on_cleanup(_drop(lambda m=part_id: _remove_model(sw, m), "ResourceNotFoundException"))

    station_id = _uuid_id(sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-station-"),
        assetModelProperties=[{"name": "Inflow", "dataType": "DOUBLE", "type": {"measurement": {}}}],
        tags={"sim2real": CHECK},
    )["assetModelId"], "the station model's assetModelId")
    ctx.on_cleanup(_drop(lambda m=station_id: _remove_model(sw, m), "ResourceNotFoundException"))

    _model_ready(sw, part_id, "component model activation")
    _model_ready(sw, station_id, "asset model activation")
    sw.create_asset_model_composite_model(
        assetModelId=station_id,
        assetModelCompositeModelName="MainPump",
        assetModelCompositeModelType="CUSTOM",
        composedAssetModelId=part_id,
    )
    _model_ready(sw, station_id, "asset model update")

    asset_name = ctx.unique_name("sim2real-station-asset-")
    asset_id = _uuid_id(sw.create_asset(
        assetName=asset_name, assetModelId=station_id, tags={"sim2real": CHECK},
    )["assetId"], "assetId")
    ctx.on_cleanup(_drop(lambda a=asset_id: _remove_asset(sw, a), "ResourceNotFoundException"))
    state = _until(lambda: sw.describe_asset(assetId=asset_id)["assetStatus"]["state"],
                   lambda s: s in ("ACTIVE", "FAILED"), "asset activation")
    assert state == "ACTIVE", f"asset settled in {state!r}, expected 'ACTIVE'"

    asset = sw.describe_asset(assetId=asset_id)
    own = {p["name"]: _uuid_id(p["id"], f"the {p['name']} property id")
           for p in asset["assetProperties"]}
    assert sorted(own) == ["Inflow"], f"DescribeAsset listed own properties {sorted(own)!r}"
    composites = asset["assetCompositeModelSummaries"]
    assert [c["name"] for c in composites] == ["MainPump"], (
        f"DescribeAsset listed composite models {[c['name'] for c in composites]!r}"
    )
    composite_id = _uuid_id(composites[0]["id"], "the asset composite model id")
    detail = sw.describe_asset_composite_model(assetId=asset_id, assetCompositeModelId=composite_id)
    composed = {p["name"]: _uuid_id(p["id"], f"the composed {p['name']} property id")
                for p in detail["assetCompositeModelProperties"]}
    assert sorted(composed) == ["Vibration"], (
        f"DescribeAssetCompositeModel listed properties {sorted(composed)!r}"
    )
    minted = [part_id, station_id, asset_id, composite_id, own["Inflow"], composed["Vibration"]]
    assert len(set(minted)) == len(minted), (
        "model, asset, composite model and property ids are not all distinct: "
        f"{len(set(minted))} distinct of {len(minted)}"
    )

    everything = _listed(sw, asset_id, "ALL")
    assert everything == {
        own["Inflow"]: (None, [asset_name, "Inflow"]),
        composed["Vibration"]: (composite_id, [asset_name, "MainPump", "Vibration"]),
    }, f"ListAssetProperties ALL gave {everything!r}"

    base = _listed(sw, asset_id, "BASE")
    assert base == {own["Inflow"]: (None, [asset_name, "Inflow"])}, (
        f"ListAssetProperties BASE gave {base!r}; expected only the asset's own Inflow property"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
