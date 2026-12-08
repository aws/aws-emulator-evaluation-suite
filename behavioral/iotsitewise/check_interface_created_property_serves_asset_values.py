"""interface-created-property-serves-asset-values."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "interface-created-property-serves-asset-values"
GROUP = "interfaces"
SERVICES = ["iotsitewise"]

_TAGS = {"sim2real": "interface-created-property"}
_GONE = "ResourceNotFoundException"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _deadline(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    budget = cap_s if left is None else max(10.0, min(cap_s, left - 20.0))
    return time.monotonic() + budget


def _until(ctx, read, done, what: str, cap_s: float = 180.0):
    """Re-read until ``done(result)``; raises naming the last result when the time runs out."""
    end = _deadline(ctx, cap_s)
    while True:
        result = read()
        if done(result):
            return result
        if time.monotonic() > end:
            raise AssertionError(f"{what}: condition not reached; last read {result!r}")
        time.sleep(2)


def _wait_model_active(ctx, sw, model_id: str) -> dict:
    model = _until(
        ctx,
        lambda: sw.describe_asset_model(assetModelId=model_id),
        lambda m: m["assetModelStatus"]["state"] in ("ACTIVE", "FAILED"),
        f"asset model {model_id} to settle",
    )
    assert model["assetModelStatus"]["state"] == "ACTIVE", (
        f"asset model settled as {model['assetModelStatus']!r}, expected ACTIVE"
    )
    return model


def _gone(read) -> bool:
    try:
        read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == _GONE:
            return True
        raise
    return False


def _delete_model(ctx, sw, model_id: str) -> None:
    sw.delete_asset_model(assetModelId=model_id)
    _until(ctx, lambda: _gone(lambda: sw.describe_asset_model(assetModelId=model_id)),
           bool, f"asset model {model_id} to be deleted", cap_s=60.0)


def _delete_asset(ctx, sw, asset_id: str) -> None:
    sw.delete_asset(assetId=asset_id)
    _until(ctx, lambda: _gone(lambda: sw.describe_asset(assetId=asset_id)),
           bool, f"asset {asset_id} to be deleted", cap_s=60.0)


def _linked_models(sw, interface_id: str) -> set[str]:
    ids: set[str] = set()
    kwargs = {"interfaceAssetModelId": interface_id, "maxResults": 50}
    while True:
        page = sw.list_interface_relationships(**kwargs)
        ids.update(s["id"] for s in page["interfaceRelationshipSummaries"])
        if not page.get("nextToken"):
            return ids
        kwargs["nextToken"] = page["nextToken"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """Applying an interface creates its missing property in the asset model; an asset of that
    model stores and serves values on that property, and the model is listed under the interface.

    Reference: https://docs.aws.amazon.com/iot-sitewise/latest/userguide/interfaces-link-asset-model.html
    """
    sw = ctx.client("iotsitewise")

    interface = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-behav-iface-"),
        assetModelType="INTERFACE",
        assetModelProperties=[{"name": "FlowRate", "dataType": "DOUBLE", "unit": "L/min",
                               "type": {"measurement": {}}}],
        tags=_TAGS,
    )
    interface_id = interface["assetModelId"]
    ctx.on_cleanup(_teardown(lambda i=interface_id: _delete_model(ctx, sw, i), _GONE))

    model = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-behav-pump-"),
        assetModelType="ASSET_MODEL",
        tags=_TAGS,
    )
    model_id = model["assetModelId"]
    ctx.on_cleanup(_teardown(lambda m=model_id: _delete_model(ctx, sw, m), _GONE))

    iface_desc = _wait_model_active(ctx, sw, interface_id)
    _wait_model_active(ctx, sw, model_id)
    iface_props = {p["name"]: p["id"] for p in iface_desc["assetModelProperties"]}
    assert set(iface_props) == {"FlowRate"}, f"interface properties were {sorted(iface_props)!r}"

    put = sw.put_asset_model_interface_relationship(
        assetModelId=model_id,
        interfaceAssetModelId=interface_id,
        propertyMappingConfiguration={"matchByPropertyName": True, "createMissingProperty": True},
    )
    assert (put["assetModelId"], put["interfaceAssetModelId"]) == (model_id, interface_id), (
        f"relationship response named {put['assetModelId']!r} / {put['interfaceAssetModelId']!r}"
    )
    applied = _wait_model_active(ctx, sw, model_id)
    created = [p for p in applied["assetModelProperties"] if p["name"] == "FlowRate"]
    assert len(created) == 1, f"model properties after applying: {applied['assetModelProperties']!r}"
    created_prop = created[0]
    assert (created_prop["dataType"], created_prop.get("unit")) == ("DOUBLE", "L/min"), (
        f"created property was {created_prop!r}, expected DOUBLE in L/min like the interface's"
    )
    details = [d["id"] for d in applied.get("interfaceDetails", [])]
    assert details == [interface_id], f"model interfaceDetails were {applied.get('interfaceDetails')!r}"

    rel = sw.describe_asset_model_interface_relationship(
        assetModelId=model_id, interfaceAssetModelId=interface_id)
    mappings = [(m["assetModelPropertyId"], m["interfaceAssetModelPropertyId"])
                for m in rel["propertyMappings"]]
    assert mappings == [(created_prop["id"], iface_props["FlowRate"])], (
        f"property mappings were {rel['propertyMappings']!r}, expected the created property "
        "mapped to the interface's FlowRate"
    )
    linked = _until(ctx, lambda: _linked_models(sw, interface_id), lambda s: model_id in s,
                    "the model to be listed under its interface")
    assert linked == {model_id}, f"interface lists {len(linked)} model(s), expected only this one"

    asset = sw.create_asset(
        assetName=ctx.unique_name("sim2real-behav-pump-asset-"), assetModelId=model_id, tags=_TAGS)
    asset_id = asset["assetId"]
    ctx.on_cleanup(_teardown(lambda a=asset_id: _delete_asset(ctx, sw, a), _GONE))
    described = _until(ctx, lambda: sw.describe_asset(assetId=asset_id),
                       lambda a: a["assetStatus"]["state"] in ("ACTIVE", "FAILED"),
                       "asset to settle")
    assert described["assetStatus"]["state"] == "ACTIVE", f"asset status {described['assetStatus']!r}"
    asset_props = {p["name"]: p["id"] for p in described["assetProperties"]}
    assert asset_props == {"FlowRate": created_prop["id"]}, (
        f"asset properties were {asset_props!r}, expected FlowRate with the model property's id"
    )

    stamp = int(time.time()) - 5
    written = sw.batch_put_asset_property_value(entries=[{
        "entryId": "flow-1",
        "assetId": asset_id,
        "propertyId": created_prop["id"],
        "propertyValues": [{"value": {"doubleValue": 37.25},
                            "timestamp": {"timeInSeconds": stamp, "offsetInNanos": 0},
                            "quality": "GOOD"}],
    }])
    assert written["errorEntries"] == [], f"value write refused: {written['errorEntries']!r}"

    def _latest():
        try:
            return sw.get_asset_property_value(
                assetId=asset_id, propertyId=created_prop["id"]).get("propertyValue")
        except ClientError as exc:
            if exc.response["Error"]["Code"] == _GONE:
                return None
            raise

    value = _until(ctx, _latest, lambda v: v is not None, "the written value to be readable")
    got = (value["value"].get("doubleValue"), value["timestamp"]["timeInSeconds"], value["quality"])
    assert got == (37.25, stamp, "GOOD"), f"read back {got!r}, expected (37.25, {stamp}, 'GOOD')"

    _delete_asset(ctx, sw, asset_id)
    _delete_model(ctx, sw, model_id)
    remaining = _linked_models(sw, interface_id)
    assert model_id not in remaining, (
        f"a deleted model is still listed under the interface ({len(remaining)} listed)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
