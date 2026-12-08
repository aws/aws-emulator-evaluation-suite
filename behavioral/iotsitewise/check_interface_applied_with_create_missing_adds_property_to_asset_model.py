"""interface-applied-with-create-missing-adds-property-to-asset-model."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "interface-applied-with-create-missing-adds-property-to-asset-model"
GROUP = "interfaces"
SERVICES = ["iotsitewise"]

_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def _measurement(name: str) -> dict:
    return {"name": name, "dataType": "DOUBLE", "type": {"measurement": {}}}


def _until_active(sw, model_id: str, ctx, cap_s: float = 240.0) -> dict:
    """The asset model once it reads ACTIVE; FAILED or running out of time raises."""
    deadline = time.monotonic() + max(20.0, min(cap_s, (ctx.time_left() or 300.0) - 60.0))
    while True:
        model = sw.describe_asset_model(assetModelId=model_id)
        state = model["assetModelStatus"]["state"]
        if state == "ACTIVE":
            return model
        assert state != "FAILED", f"asset model went FAILED: {model['assetModelStatus']!r}"
        assert time.monotonic() < deadline, f"asset model still {state!r} at the deadline"
        time.sleep(2)


def _until_gone(sw, model_id: str) -> None:
    """Delete the asset model and wait until a read answers not found."""
    try:
        sw.delete_asset_model(assetModelId=model_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + 25.0
    while time.monotonic() < deadline:
        try:
            sw.describe_asset_model(assetModelId=model_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("asset model still readable 25 s after its delete")


def _unlink(sw, model_id: str, iface_id: str, ctx) -> None:
    """Remove the relationship if it is still there, then let the asset model settle."""
    try:
        sw.delete_asset_model_interface_relationship(
            assetModelId=model_id, interfaceAssetModelId=iface_id
        )
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _until_active(sw, model_id, ctx, cap_s=25.0)


def _linked_models(sw, iface_id: str) -> set[str]:
    ids: set[str] = set()
    token = None
    while True:
        kwargs = {"interfaceAssetModelId": iface_id}
        if token:
            kwargs["nextToken"] = token
        page = sw.list_interface_relationships(**kwargs)
        ids.update(s["id"] for s in page["interfaceRelationshipSummaries"])
        token = page.get("nextToken")
        if not token:
            return ids


def _error(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Applying an interface with createMissingProperty adds the interface's unmatched property
    to the asset model and maps both properties; the interface lists the model until unlinked.

    Reference: https://docs.aws.amazon.com/iot-sitewise/latest/userguide/interfaces-link-asset-model.html
    """
    sw = ctx.client("iotsitewise")
    tag = {"sim2real": CHECK}

    iface = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-behav-iface-"),
        assetModelType="INTERFACE",
        assetModelProperties=[_measurement("Temperature"), _measurement("Pressure")],
        tags=tag,
    )
    iface_id = iface["assetModelId"]
    ctx.on_cleanup(lambda i=iface_id: _until_gone(sw, i))
    assert _UUID.match(iface_id), f"interface id {iface_id!r} is not a UUID"

    model = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-behav-model-"),
        assetModelProperties=[_measurement("Temperature")],
        tags=tag,
    )
    model_id = model["assetModelId"]
    ctx.on_cleanup(lambda m=model_id: _until_gone(sw, m))
    assert _UUID.match(model_id), f"asset model id {model_id!r} is not a UUID"
    assert model["assetModelArn"] == (
        f"arn:aws:iotsitewise:{ctx.region}:{ctx.account}:asset-model/{model_id}"
    ), "CreateAssetModel returned an ARN that does not name the new model"

    iface_props = {p["name"]: p["id"] for p in _until_active(sw, iface_id, ctx)["assetModelProperties"]}
    before = _until_active(sw, model_id, ctx)
    own_temp = {p["name"]: p["id"] for p in before["assetModelProperties"]}["Temperature"]

    put = sw.put_asset_model_interface_relationship(
        assetModelId=model_id,
        interfaceAssetModelId=iface_id,
        propertyMappingConfiguration={"matchByPropertyName": True, "createMissingProperty": True},
    )
    ctx.on_cleanup(lambda m=model_id, i=iface_id: _unlink(sw, m, i, ctx))
    assert (put["assetModelId"], put["interfaceAssetModelId"]) == (model_id, iface_id), (
        f"put answered ids {put['assetModelId']!r}/{put['interfaceAssetModelId']!r}"
    )
    assert put["assetModelArn"] == before["assetModelArn"], (
        f"put answered ARN {put['assetModelArn']!r}, not the asset model's"
    )

    after = _until_active(sw, model_id, ctx)
    props = {p["name"]: p for p in after["assetModelProperties"]}
    assert set(props) == {"Temperature", "Pressure"}, (
        f"asset model properties after the interface was applied: {sorted(props)!r}"
    )
    assert props["Temperature"]["id"] == own_temp, "the matched property was replaced, not kept"
    created = props["Pressure"]
    assert created["dataType"] == "DOUBLE" and "measurement" in created["type"], (
        f"the created property does not copy the interface definition: {created!r}"
    )
    assert _UUID.match(created["id"]), f"created property id {created['id']!r} is not a UUID"
    assert [d["id"] for d in after.get("interfaceDetails", [])] == [iface_id], (
        f"interfaceDetails after the put: {after.get('interfaceDetails')!r}"
    )
    assert int(after["assetModelVersion"]) > int(before["assetModelVersion"]), (
        f"version {before['assetModelVersion']!r} -> {after['assetModelVersion']!r} did not advance"
    )

    rel = sw.describe_asset_model_interface_relationship(
        assetModelId=model_id, interfaceAssetModelId=iface_id
    )
    pairs = {(m["assetModelPropertyId"], m["interfaceAssetModelPropertyId"]) for m in rel["propertyMappings"]}
    expected = {(own_temp, iface_props["Temperature"]), (created["id"], iface_props["Pressure"])}
    assert pairs == expected, f"relationship maps {len(pairs)} pair(s), not the two expected ones"
    assert rel["hierarchyMappings"] == [], f"hierarchy mappings: {rel['hierarchyMappings']!r}"
    assert model_id in _linked_models(sw, iface_id), "the interface does not list the linked model"

    sw.delete_asset_model_interface_relationship(assetModelId=model_id, interfaceAssetModelId=iface_id)
    unlinked = _until_active(sw, model_id, ctx)
    assert not unlinked.get("interfaceDetails"), (
        f"interfaceDetails after the delete: {unlinked.get('interfaceDetails')!r}"
    )
    got = _error(
        lambda: sw.describe_asset_model_interface_relationship(
            assetModelId=model_id, interfaceAssetModelId=iface_id
        )
    )
    assert got == ("ResourceNotFoundException", "Interface is not enforced to the asset model"), (
        f"reading the deleted relationship gave {got!r}"
    )
    assert model_id not in _linked_models(sw, iface_id), "the interface still lists the unlinked model"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
