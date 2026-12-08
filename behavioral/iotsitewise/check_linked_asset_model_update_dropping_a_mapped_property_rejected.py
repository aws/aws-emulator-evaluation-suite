"""linked-asset-model-update-dropping-a-mapped-property-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "linked-asset-model-update-dropping-a-mapped-property-rejected"
GROUP = "control-plane"
SERVICES = ["iotsitewise"]

_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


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


def _settled(sw, ctx, model_id: str) -> dict:
    """Poll DescribeAssetModel until the model leaves CREATING/UPDATING; return the description."""
    deadline = time.monotonic() + max(30.0, min(240.0, ctx.time_left() - 90))
    while True:
        desc = sw.describe_asset_model(assetModelId=model_id)
        state = desc["assetModelStatus"]["state"]
        if state not in ("CREATING", "UPDATING", "PROPAGATING"):
            assert state == "ACTIVE", f"asset model {model_id} settled in {state!r}: {desc['assetModelStatus']!r}"
            return desc
        assert time.monotonic() < deadline, f"asset model {model_id} still {state!r}"
        time.sleep(2)


def _delete_model(sw, ctx, model_id: str) -> None:
    """Wait out an in-flight update, delete the asset model, and poll until it reads not-found."""
    deadline = time.monotonic() + 40
    while sw.describe_asset_model(assetModelId=model_id)["assetModelStatus"]["state"] in (
        "CREATING", "UPDATING", "PROPAGATING"
    ):
        if time.monotonic() > deadline:
            raise AssertionError(f"asset model {model_id} never settled before its delete")
        time.sleep(2)
    sw.delete_asset_model(assetModelId=model_id)
    while True:
        try:
            sw.describe_asset_model(assetModelId=model_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"asset model {model_id} still readable 40 s into its delete")
        time.sleep(2)


def _measurement(name: str) -> dict:
    return {"name": name, "dataType": "DOUBLE", "unit": "Celsius", "type": {"measurement": {}}}


def _refusal(fn) -> tuple:
    """The (code, message) ``fn`` raises; an unexpected success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _update(sw, model_id: str, name: str, props: list) -> dict:
    return sw.update_asset_model(assetModelId=model_id, assetModelName=name, assetModelProperties=props)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """While an interface is applied, an asset model update that drops a property the interface maps
    is refused and the property survives; after unlinking, the same update succeeds.
    """
    sw = ctx.client("iotsitewise")
    model_name = ctx.unique_name("sim2real-behav-pump-")

    iface = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-behav-iface-"),
        assetModelType="INTERFACE",
        assetModelProperties=[_measurement("Temperature")],
    )
    iface_id = iface["assetModelId"]
    ctx.on_cleanup(_teardown(lambda i=iface_id: _delete_model(sw, ctx, i), "ResourceNotFoundException"))
    assert _UUID.match(iface_id), f"interface asset model id {iface_id!r} is not a UUID"

    model = sw.create_asset_model(
        assetModelName=model_name,
        assetModelProperties=[_measurement("Temperature"), _measurement("Humidity")],
    )
    model_id = model["assetModelId"]
    ctx.on_cleanup(_teardown(lambda m=model_id: _delete_model(sw, ctx, m), "ResourceNotFoundException"))
    assert _UUID.match(model_id), f"asset model id {model_id!r} is not a UUID"

    _settled(sw, ctx, iface_id)
    props = {p["name"]: p for p in _settled(sw, ctx, model_id)["assetModelProperties"]}

    sw.put_asset_model_interface_relationship(
        assetModelId=model_id,
        interfaceAssetModelId=iface_id,
        propertyMappingConfiguration={"matchByPropertyName": True, "createMissingProperty": False},
    )
    ctx.on_cleanup(_teardown(
        lambda m=model_id, i=iface_id: sw.delete_asset_model_interface_relationship(
            assetModelId=m, interfaceAssetModelId=i),
        "ResourceNotFoundException",
    ))
    _settled(sw, ctx, model_id)

    def keep(*names):
        return [{k: props[n][k] for k in ("id", "name", "dataType", "unit", "type")} for n in names]

    # Positive control: dropping the unmapped property is allowed while linked.
    _update(sw, model_id, model_name, keep("Temperature"))
    kept = {p["name"] for p in _settled(sw, ctx, model_id)["assetModelProperties"]}
    assert kept == {"Temperature"}, f"after dropping the unmapped property the model holds {sorted(kept)!r}"

    code, message = _refusal(lambda: _update(sw, model_id, model_name, []))
    # The message names both models by id; mask them so the wording is graded as a template.
    got = (code, message.replace(model_id, "<assetModelId>").replace(iface_id, "<interfaceAssetModelId>"))
    expected = (
        "InvalidRequestException",
        "Enforced AssetModel must implement all properties in the Interface, "
        "assetModelId : <assetModelId>, interfaceAssetModelId : <interfaceAssetModelId>",
    )
    assert got == expected, f"dropping the mapped property gave {got!r}"
    still = {p["name"]: p["id"] for p in _settled(sw, ctx, model_id)["assetModelProperties"]}
    assert still == {"Temperature": props["Temperature"]["id"]}, f"after the refusal the model holds {still!r}"

    sw.delete_asset_model_interface_relationship(assetModelId=model_id, interfaceAssetModelId=iface_id)
    _settled(sw, ctx, model_id)
    _update(sw, model_id, model_name, [])
    final = _settled(sw, ctx, model_id)["assetModelProperties"]
    assert final == [], f"after unlinking, the same update left properties {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
