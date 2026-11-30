"""asset-composite-model-properties-listed-only-under-all."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'asset-composite-model-properties-listed-only-under-all'
GROUP = 'composite-models'
SERVICES = ['iotsitewise']


def _skip_missing(fn) -> None:
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _poll_active(read, key: str, budget_s: float = 240.0) -> dict:
    """Read until ``key`` says ACTIVE; FAILED or a spent budget raises with the status."""
    deadline = time.monotonic() + budget_s
    while True:
        out = read()
        state = out[key]["state"]
        if state == "ACTIVE":
            return out
        if state == "FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"{key} was {state!r}: {out[key].get('error')!r}")
        time.sleep(2)


def _delete_and_wait(delete, read, budget_s: float = 240.0) -> None:
    """Issue ``delete`` then poll ``read`` until it answers not found."""
    _skip_missing(delete)
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"still readable {budget_s}s after the delete")


def _properties(sw, asset_id: str, **query) -> dict:
    found = {}
    for page in sw.get_paginator("list_asset_properties").paginate(assetId=asset_id, **query):
        for p in page["assetPropertySummaries"]:
            found[p["id"]] = [step["name"] for step in p.get("path", [])]
    return found


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:data", "dp:api")
def run(ctx) -> None:
    """An asset's custom composite-model property appears in ListAssetProperties only under filter
    ALL, DescribeAssetCompositeModel lists it under the same id, and that id stores values.
    """
    sw = ctx.client("iotsitewise")
    model_id = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-cmp-model-"),
        assetModelProperties=[{"name": "Speed", "dataType": "DOUBLE",
                               "type": {"measurement": {}}}],
        tags={"sim2real": CHECK},
    )["assetModelId"]
    ctx.on_cleanup(lambda m=model_id: _delete_and_wait(
        lambda: sw.delete_asset_model(assetModelId=m),
        lambda: sw.describe_asset_model(assetModelId=m)))
    _poll_active(lambda: sw.describe_asset_model(assetModelId=model_id), "assetModelStatus")
    sw.create_asset_model_composite_model(
        assetModelId=model_id, assetModelCompositeModelName="Gearbox",
        assetModelCompositeModelType="CUSTOM", assetModelCompositeModelExternalId="gearbox_part",
        assetModelCompositeModelProperties=[{"name": "Torque", "dataType": "DOUBLE",
                                             "type": {"measurement": {}}}],
    )
    _poll_active(lambda: sw.describe_asset_model(assetModelId=model_id), "assetModelStatus")

    asset_id = sw.create_asset(assetName=ctx.unique_name("sim2real-cmp-asset-"),
                               assetModelId=model_id, tags={"sim2real": CHECK})["assetId"]
    ctx.on_cleanup(lambda a=asset_id: _delete_and_wait(
        lambda: sw.delete_asset(assetId=a), lambda: sw.describe_asset(assetId=a)))
    asset = _poll_active(lambda: sw.describe_asset(assetId=asset_id), "assetStatus")
    base_ids = {p["id"] for p in asset["assetProperties"] if p["name"] == "Speed"}
    assert len(base_ids) == 1, f"the asset carries {len(base_ids)} base Speed properties"
    composite = asset["assetCompositeModelSummaries"]
    assert [c["name"] for c in composite] == ["Gearbox"], (
        f"the asset's composite models are {[c['name'] for c in composite]!r}")
    composite_id = composite[0]["id"]
    on_model = [c["name"] for page in sw.get_paginator("list_asset_model_composite_models").paginate(
        assetModelId=model_id) for c in page["assetModelCompositeModelSummaries"]]
    assert on_model == ["Gearbox"], f"the asset model lists composite models {on_model!r}"

    base_listing = _properties(sw, asset_id)
    assert set(base_listing) == base_ids, (
        f"the default listing held {len(base_listing)} properties, expected only the base one")
    full_listing = _properties(sw, asset_id, filter="ALL")
    extra = set(full_listing) - base_ids
    assert base_ids <= set(full_listing) and len(extra) == 1, (
        f"filter ALL held {len(full_listing)} properties, expected the base one plus Torque")
    torque_id = extra.pop()
    assert full_listing[torque_id][-2:] == ["Gearbox", "Torque"], (
        f"the composite property's path ends {full_listing[torque_id][-2:]!r}")

    described = sw.describe_asset_composite_model(
        assetId=asset_id, assetCompositeModelId=composite_id)
    assert (described["assetCompositeModelId"], described["assetCompositeModelName"],
            described["assetCompositeModelType"]) == (composite_id, "Gearbox", "CUSTOM"), (
        f"DescribeAssetCompositeModel returned name {described['assetCompositeModelName']!r}, "
        f"type {described['assetCompositeModelType']!r}")
    props = [(p["id"], p["name"]) for p in described["assetCompositeModelProperties"]]
    assert props == [(torque_id, "Torque")], f"the composite model describes properties {props!r}"

    stamp = int(time.time()) - 30
    put = sw.batch_put_asset_property_value(entries=[{
        "entryId": "torque", "assetId": asset_id, "propertyId": torque_id,
        "propertyValues": [{"value": {"doubleValue": 41.5}, "timestamp": {"timeInSeconds": stamp},
                            "quality": "GOOD"}],
    }])
    assert put["errorEntries"] == [], f"the composite property refused a value: {put['errorEntries']!r}"
    deadline = time.monotonic() + 120
    while True:
        try:
            latest = sw.get_asset_property_value(assetId=asset_id, propertyId=torque_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            latest = {}
        value = latest.get("propertyValue")
        if value:
            break
        if time.monotonic() > deadline:
            raise AssertionError("the stored Torque value never became readable")
        time.sleep(2)
    assert (value["value"].get("doubleValue"), value["timestamp"]["timeInSeconds"]) == (41.5, stamp), (
        f"the composite property read back {value!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
