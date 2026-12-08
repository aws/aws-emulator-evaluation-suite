"""interface-applied-by-name-adds-missing-property-that-outlives-the-link."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "interface-applied-by-name-adds-missing-property-that-outlives-the-link"
GROUP = "interfaces"
SERVICES = ["iotsitewise"]

_ID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_UNLINKED = "Interface is not enforced to the asset model"


def _measurement(name: str) -> dict:
    return {"name": name, "dataType": "DOUBLE", "type": {"measurement": {}}}


def _settled(ctx, sw, model_id: str, until=lambda desc: True) -> dict:
    """DescribeAssetModel once the model is ACTIVE and ``until`` holds for what it reads."""
    deadline = time.monotonic() + max(30.0, min(240.0, ctx.time_left() - 90.0))
    while True:
        desc = sw.describe_asset_model(assetModelId=model_id)
        state = desc["assetModelStatus"]["state"]
        if state == "ACTIVE" and until(desc):
            return desc
        assert state != "FAILED", f"asset model ended FAILED: {desc['assetModelStatus']!r}"
        assert time.monotonic() < deadline, (
            f"asset model never showed the change; last read {state!r} with "
            f"{sorted(p['name'] for p in desc['assetModelProperties'])!r}"
        )
        time.sleep(2)


def _remove_model(sw, model_id: str):
    """Cleanup deleting one asset model and waiting until it reads not found."""

    def undo() -> None:
        try:
            sw.delete_asset_model(assetModelId=model_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        for _ in range(60):
            try:
                sw.describe_asset_model(assetModelId=model_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            time.sleep(2)
        raise AssertionError("asset model was still readable two minutes after its delete")

    return undo


def _unlink(sw, model_id: str, interface_id: str):
    """Cleanup removing the link, then waiting for the model to settle so it can be deleted."""

    def undo() -> None:
        try:
            sw.delete_asset_model_interface_relationship(
                assetModelId=model_id, interfaceAssetModelId=interface_id
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        for _ in range(60):
            desc = sw.describe_asset_model(assetModelId=model_id)
            if desc["assetModelStatus"]["state"] in ("ACTIVE", "FAILED") and not desc.get("interfaceDetails"):
                return
            time.sleep(2)
        raise AssertionError("asset model had not settled two minutes after the unlink")

    return undo


def _refusal(fn) -> tuple:
    """(code, message) of the refusal ``fn`` must raise; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call answered {answer!r}")


def _linked_models(sw, interface_id: str) -> set:
    found, token = set(), None
    while True:
        kw = {"nextToken": token} if token else {}
        page = sw.list_interface_relationships(interfaceAssetModelId=interface_id, **kw)
        found |= {s["id"] for s in page["interfaceRelationshipSummaries"]}
        token = page.get("nextToken")
        if not token:
            return found


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Applying an interface by property name keeps the model's matching property, adds the missing
    one, and lists the model under the interface; unlinking removes the link but keeps the property.

    Reference: https://docs.aws.amazon.com/iot-sitewise/latest/userguide/interfaces-link-asset-model.html
    """
    sw = ctx.client("iotsitewise")

    made = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-behav-iface-"),
        assetModelType="INTERFACE",
        assetModelProperties=[_measurement("Temperature"), _measurement("Pressure")],
        tags={"sim2real": CHECK},
    )
    interface_id = made["assetModelId"]
    ctx.on_cleanup(_remove_model(sw, interface_id))
    assert _ID.match(interface_id), f"interface model id {interface_id!r} is not a lowercase UUID"

    made = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-behav-pump-"),
        assetModelProperties=[_measurement("Temperature"), _measurement("Humidity")],
        tags={"sim2real": CHECK},
    )
    model_id = made["assetModelId"]
    ctx.on_cleanup(_remove_model(sw, model_id))
    assert _ID.match(model_id), f"asset model id {model_id!r} is not a lowercase UUID"

    iface = _settled(ctx, sw, interface_id)
    assert iface["assetModelType"] == "INTERFACE", f"interface read back as {iface['assetModelType']!r}"
    iface_props = {p["name"]: p["id"] for p in iface["assetModelProperties"]}
    before = {p["name"]: p["id"] for p in _settled(ctx, sw, model_id)["assetModelProperties"]}
    assert set(before) == {"Temperature", "Humidity"}, f"model began with {sorted(before)!r}"

    linked = sw.put_asset_model_interface_relationship(
        assetModelId=model_id,
        interfaceAssetModelId=interface_id,
        propertyMappingConfiguration={"matchByPropertyName": True, "createMissingProperty": True},
    )
    ctx.on_cleanup(_unlink(sw, model_id, interface_id))
    assert (linked["assetModelId"], linked["interfaceAssetModelId"]) == (model_id, interface_id), (
        f"the link answered ids {linked['assetModelId']!r}, {linked['interfaceAssetModelId']!r}"
    )
    assert linked["assetModelStatus"]["state"] in ("UPDATING", "ACTIVE"), (
        f"the link started the model in {linked['assetModelStatus']!r}"
    )

    after = _settled(
        ctx, sw, model_id, until=lambda d: len(d["assetModelProperties"]) > len(before)
    )
    after_props = {p["name"]: p["id"] for p in after["assetModelProperties"]}
    assert set(after_props) == {"Temperature", "Humidity", "Pressure"}, (
        f"after the link the model holds {sorted(after_props)!r}"
    )
    assert after_props["Temperature"] == before["Temperature"], (
        "the property matched by name was replaced instead of kept"
    )
    assert after_props["Humidity"] == before["Humidity"], "an unmapped model property changed id"
    added = after_props["Pressure"]
    assert _ID.match(added) and added not in set(before.values()) | set(iface_props.values()), (
        f"the added Pressure property has id {added!r}, not a new one of its own"
    )
    assert after.get("interfaceDetails") == [{"id": interface_id}], (
        f"the model's interfaceDetails read {after.get('interfaceDetails')!r}"
    )

    rel = sw.describe_asset_model_interface_relationship(
        assetModelId=model_id, interfaceAssetModelId=interface_id
    )
    pairs = {(m["assetModelPropertyId"], m["interfaceAssetModelPropertyId"]) for m in rel["propertyMappings"]}
    want = {(before["Temperature"], iface_props["Temperature"]), (added, iface_props["Pressure"])}
    assert pairs == want, f"the relationship maps {sorted(pairs)!r}, expected {sorted(want)!r}"
    assert rel["hierarchyMappings"] == [], f"hierarchy mappings were {rel['hierarchyMappings']!r}"
    listed = _linked_models(sw, interface_id)
    assert listed == {model_id}, f"the interface lists {len(listed)} model(s), expected only its own"

    sw.delete_asset_model_interface_relationship(assetModelId=model_id, interfaceAssetModelId=interface_id)
    unlinked = _settled(ctx, sw, model_id, until=lambda d: not d.get("interfaceDetails"))
    kept = {p["name"]: p["id"] for p in unlinked["assetModelProperties"]}
    assert kept == after_props, f"unlinking changed the model's properties to {sorted(kept)!r}"
    got = _refusal(
        lambda: sw.describe_asset_model_interface_relationship(
            assetModelId=model_id, interfaceAssetModelId=interface_id
        )
    )
    assert got == ("ResourceNotFoundException", _UNLINKED), f"reading the removed link gave {got!r}"
    assert _linked_models(sw, interface_id) == set(), "the interface still lists the unlinked model"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
