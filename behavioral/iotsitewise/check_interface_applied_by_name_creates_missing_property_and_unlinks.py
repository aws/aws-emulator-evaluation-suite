"""interface-applied-by-name-creates-missing-property-and-unlinks."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'interface-applied-by-name-creates-missing-property-and-unlinks'
GROUP = 'interfaces'
SERVICES = ['iotsitewise']

_ID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll(ctx, read, done, what: str, *, floor_s: float = 30.0):
    """Re-read until ``done(value)``; fail naming the last value once the budget runs out."""
    deadline = time.monotonic() + max(floor_s, min(240.0, ctx.time_left() - 60.0))
    delay = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never settled; last read {value!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 2.0)


def _settled(ctx, sw, model_id: str) -> dict:
    """The asset model once it leaves CREATING/UPDATING/PROPAGATING; it must be ACTIVE."""
    model = _poll(
        ctx,
        lambda: sw.describe_asset_model(assetModelId=model_id),
        lambda d: d["assetModelStatus"]["state"] in ("ACTIVE", "FAILED"),
        "asset model status",
    )
    assert model["assetModelStatus"]["state"] == "ACTIVE", (
        f"asset model settled at {model['assetModelStatus']!r}"
    )
    return model


def _delete_model(ctx, sw, model_id: str) -> None:
    """Delete an asset model and re-read it, within the run's remaining budget, until not found."""
    sw.delete_asset_model(assetModelId=model_id)

    def gone() -> bool:
        try:
            sw.describe_asset_model(assetModelId=model_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        return False

    _poll(ctx, gone, bool, f"deletion of asset model {model_id}")


def _unlink(ctx, sw, model_id: str, interface_id: str) -> None:
    sw.delete_asset_model_interface_relationship(
        assetModelId=model_id, interfaceAssetModelId=interface_id, clientToken=str(uuid.uuid4())
    )
    _poll(
        ctx,
        lambda: sw.describe_asset_model(assetModelId=model_id)["assetModelStatus"]["state"],
        lambda state: state == "ACTIVE",
        f"asset model {model_id} after its interface was removed",
    )


def _linked(sw, interface_id: str) -> list[str]:
    ids, token = [], None
    while True:
        kw = {"interfaceAssetModelId": interface_id, "maxResults": 50}
        if token:
            kw["nextToken"] = token
        page = sw.list_interface_relationships(**kw)
        ids += [s["id"] for s in page["interfaceRelationshipSummaries"]]
        token = page.get("nextToken")
        if not token:
            return ids


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; an answer raises, naming what came back."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    answer.pop("ResponseMetadata", None)
    return "answered", repr(answer)


def _measurement(name: str) -> dict:
    return {"name": name, "dataType": "DOUBLE", "type": {"measurement": {}}}


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Applying an interface by property name maps the shared property, creates the missing one
    on the asset model, lists the model under the interface, and the link reads not found once removed.

    Reference: https://docs.aws.amazon.com/iot-sitewise/latest/userguide/interfaces-link-asset-model.html
    """
    sw = ctx.client("iotsitewise")
    interface = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-behav-iface-"),
        assetModelType="INTERFACE",
        assetModelProperties=[_measurement("discharge_pressure"), _measurement("bearing_temp")],
        tags={"sim2real": CHECK},
    )
    interface_id = interface["assetModelId"]
    ctx.on_cleanup(
        _teardown(lambda: _delete_model(ctx, sw, interface_id), "ResourceNotFoundException")
    )
    assert _ID.match(interface_id), f"interface id {interface_id!r} is not a UUID"

    model = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-behav-pump-"),
        assetModelProperties=[_measurement("discharge_pressure"), _measurement("flow_rate")],
        tags={"sim2real": CHECK},
    )
    model_id = model["assetModelId"]
    ctx.on_cleanup(
        _teardown(lambda: _delete_model(ctx, sw, model_id), "ResourceNotFoundException")
    )
    assert _ID.match(model_id), f"asset model id {model_id!r} is not a UUID"

    iface_props = {p["name"]: p["id"] for p in _settled(ctx, sw, interface_id)["assetModelProperties"]}
    before = {p["name"]: p["id"] for p in _settled(ctx, sw, model_id)["assetModelProperties"]}

    put = sw.put_asset_model_interface_relationship(
        assetModelId=model_id,
        interfaceAssetModelId=interface_id,
        propertyMappingConfiguration={"matchByPropertyName": True, "createMissingProperty": True},
        clientToken=str(uuid.uuid4()),
    )
    ctx.on_cleanup(
        _teardown(lambda: _unlink(ctx, sw, model_id, interface_id), "ResourceNotFoundException")
    )
    assert (put["assetModelId"], put["interfaceAssetModelId"]) == (model_id, interface_id), (
        "PutAssetModelInterfaceRelationship echoed other model ids"
    )
    assert put["assetModelArn"] == (
        f"arn:aws:iotsitewise:{ctx.region}:{ctx.account}:asset-model/{model_id}"
    ), "PutAssetModelInterfaceRelationship returned an arn outside the asset-model form"

    after = {p["name"]: p["id"] for p in _settled(ctx, sw, model_id)["assetModelProperties"]}
    assert set(after) == {"discharge_pressure", "flow_rate", "bearing_temp"}, (
        f"asset model properties after applying the interface: {sorted(after)!r}"
    )
    assert after["discharge_pressure"] == before["discharge_pressure"], (
        "the property matched by name was replaced instead of mapped"
    )

    link = sw.describe_asset_model_interface_relationship(
        assetModelId=model_id, interfaceAssetModelId=interface_id
    )
    mappings = {
        (m["interfaceAssetModelPropertyId"], m["assetModelPropertyId"])
        for m in link["propertyMappings"]
    }
    assert mappings == {
        (iface_props["discharge_pressure"], after["discharge_pressure"]),
        (iface_props["bearing_temp"], after["bearing_temp"]),
    }, f"property mappings read back as {len(mappings)} pairs not matching the names applied"
    assert link["hierarchyMappings"] == [], f"hierarchy mappings {link['hierarchyMappings']!r}"

    listed = _poll(ctx, lambda: _linked(sw, interface_id), lambda ids: model_id in ids, "listing")
    assert listed == [model_id], f"ListInterfaceRelationships held {len(listed)} entries"

    gone = sw.delete_asset_model_interface_relationship(
        assetModelId=model_id, interfaceAssetModelId=interface_id, clientToken=str(uuid.uuid4())
    )
    assert (gone["assetModelId"], gone["interfaceAssetModelId"]) == (model_id, interface_id), (
        "DeleteAssetModelInterfaceRelationship echoed other model ids"
    )
    _settled(ctx, sw, model_id)
    refusal = _refusal(
        lambda: sw.describe_asset_model_interface_relationship(
            assetModelId=model_id, interfaceAssetModelId=interface_id
        )
    )
    assert refusal == ("ResourceNotFoundException", "Interface is not enforced to the asset model"), (
        f"describe of the removed link answered {refusal!r}"
    )
    left = _poll(ctx, lambda: _linked(sw, interface_id), lambda ids: ids == [], "listing after unlink")
    assert left == [], f"the unlinked model is still listed under the interface: {len(left)}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
