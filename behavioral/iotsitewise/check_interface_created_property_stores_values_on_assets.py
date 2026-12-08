"""interface-created-property-stores-values-on-assets."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'interface-created-property-stores-values-on-assets'
GROUP = 'interfaces'
SERVICES = ['iotsitewise']

_SHARED = "SpindleSpeed"
_ADDED = "CoolantTemperature"
_READING = 21.75


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _deadline(ctx) -> float:
    return time.monotonic() + max(30.0, min(240.0, ctx.time_left() - 90.0))


def _settled(read, state_of, ctx) -> dict:
    """Poll ``read()`` until its state is ACTIVE; FAILED stops at once."""
    deadline = _deadline(ctx)
    while True:
        desc = read()
        state = state_of(desc)
        if state == "ACTIVE":
            return desc
        assert state != "FAILED", f"resource went FAILED: {desc!r}"
        assert time.monotonic() < deadline, f"resource still {state!r} at the wait's end"
        time.sleep(2)


def _delete_until_gone(describe, delete, state_of) -> None:
    """Delete once the resource stops changing, then poll until it reads not found."""
    for _ in range(20):
        if state_of(describe()) not in ("CREATING", "UPDATING", "PROPAGATING"):
            break
        time.sleep(2)
    delete()
    for _ in range(30):
        try:
            describe()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("resource still readable after its delete was accepted")


def _measurement(prop_id: str, name: str) -> dict:
    return {"id": prop_id, "name": name, "dataType": "DOUBLE", "type": {"measurement": {}}}


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "concern:representation",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """Applying an interface with createMissingProperty adds its missing property to the asset model,
    maps it, and an asset of that model stores and returns a value at the added property.
    """
    sw = ctx.client("iotsitewise")
    tag = {"sim2real": CHECK}
    model_state = lambda d: d["assetModelStatus"]["state"]  # noqa: E731

    iface_shared, iface_added = str(uuid.uuid4()), str(uuid.uuid4())
    iface_id = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-behav-iface-"), assetModelType="INTERFACE",
        assetModelProperties=[_measurement(iface_shared, _SHARED), _measurement(iface_added, _ADDED)],
        tags=tag,
    )["assetModelId"]
    ctx.on_cleanup(_teardown(lambda: _delete_until_gone(
        lambda: sw.describe_asset_model(assetModelId=iface_id),
        lambda: sw.delete_asset_model(assetModelId=iface_id), model_state,
    ), "ResourceNotFoundException"))

    own_shared = str(uuid.uuid4())
    model_id = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-behav-model-"),
        assetModelProperties=[_measurement(own_shared, _SHARED)], tags=tag,
    )["assetModelId"]
    ctx.on_cleanup(_teardown(lambda: _delete_until_gone(
        lambda: sw.describe_asset_model(assetModelId=model_id),
        lambda: sw.delete_asset_model(assetModelId=model_id), model_state,
    ), "ResourceNotFoundException"))
    _settled(lambda: sw.describe_asset_model(assetModelId=iface_id), model_state, ctx)
    _settled(lambda: sw.describe_asset_model(assetModelId=model_id), model_state, ctx)

    sw.put_asset_model_interface_relationship(
        assetModelId=model_id, interfaceAssetModelId=iface_id,
        propertyMappingConfiguration={"matchByPropertyName": True, "createMissingProperty": True},
    )
    ctx.on_cleanup(_teardown(
        lambda: sw.delete_asset_model_interface_relationship(
            assetModelId=model_id, interfaceAssetModelId=iface_id),
        "ResourceNotFoundException",
    ))
    model = _settled(lambda: sw.describe_asset_model(assetModelId=model_id), model_state, ctx)
    by_name = {p["name"]: p for p in model["assetModelProperties"]}
    assert set(by_name) == {_SHARED, _ADDED}, (
        f"after applying the interface the model holds {sorted(by_name)!r}"
    )
    assert by_name[_SHARED]["id"] == own_shared, (
        f"the model's own {_SHARED} property no longer carries the id the model created it with"
    )
    added = by_name[_ADDED]
    assert added["dataType"] == "DOUBLE" and "measurement" in added["type"], (
        f"the added property is {added['dataType']!r} / {sorted(added['type'])!r}"
    )

    mappings = sw.describe_asset_model_interface_relationship(
        assetModelId=model_id, interfaceAssetModelId=iface_id)["propertyMappings"]
    pairs = {(m["assetModelPropertyId"], m["interfaceAssetModelPropertyId"]) for m in mappings}
    assert pairs == {(own_shared, iface_shared), (added["id"], iface_added)}, (
        f"the relationship maps {len(pairs)} pair(s); matched-by-name present: "
        f"{(own_shared, iface_shared) in pairs}, added present: {(added['id'], iface_added) in pairs}"
    )

    listed = []
    for page in sw.get_paginator("list_interface_relationships").paginate(
            interfaceAssetModelId=iface_id):
        listed += [s["id"] for s in page["interfaceRelationshipSummaries"]]
    assert listed == [model_id], f"the interface lists {len(listed)} asset model(s), expected only its own"

    asset_id = sw.create_asset(
        assetName=ctx.unique_name("sim2real-behav-asset-"), assetModelId=model_id, tags=tag,
    )["assetId"]
    asset_state = lambda d: d["assetStatus"]["state"]  # noqa: E731
    ctx.on_cleanup(_teardown(lambda: _delete_until_gone(
        lambda: sw.describe_asset(assetId=asset_id),
        lambda: sw.delete_asset(assetId=asset_id), asset_state,
    ), "ResourceNotFoundException"))
    asset = _settled(lambda: sw.describe_asset(assetId=asset_id), asset_state, ctx)
    asset_props = {p["name"]: p["id"] for p in asset["assetProperties"]}
    assert asset_props.get(_ADDED) == added["id"], (
        f"the asset's {_ADDED} property does not carry the model's property id: {sorted(asset_props)!r}"
    )

    stamp = int(time.time()) - 60
    put = sw.batch_put_asset_property_value(entries=[{
        "entryId": "reading1", "assetId": asset_id, "propertyId": added["id"],
        "propertyValues": [{"value": {"doubleValue": _READING},
                            "timestamp": {"timeInSeconds": stamp, "offsetInNanos": 0},
                            "quality": "GOOD"}],
    }])
    assert put["errorEntries"] == [], f"the write to the added property was refused: {put['errorEntries']!r}"

    deadline = _deadline(ctx)
    while True:
        current = sw.get_asset_property_value(assetId=asset_id, propertyId=added["id"])
        value = current.get("propertyValue")
        if value is not None:
            break
        assert time.monotonic() < deadline, "the written value never became readable"
        time.sleep(2)
    assert value["value"] == {"doubleValue": _READING}, f"the added property returned {value['value']!r}"
    assert value["timestamp"]["timeInSeconds"] == stamp, (
        f"the value came back at {value['timestamp']!r}, written at {stamp}"
    )
    assert value["quality"] == "GOOD", f"the value came back with quality {value['quality']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
