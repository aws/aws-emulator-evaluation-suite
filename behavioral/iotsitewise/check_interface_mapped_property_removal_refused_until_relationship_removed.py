"""interface-mapped-property-removal-refused-until-relationship-removed."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'interface-mapped-property-removal-refused-until-relationship-removed'
GROUP = 'interfaces'
SERVICES = ['iotsitewise']

_MAPPED = "SpindleSpeed"
_SPARE = "CoolantFlow"
_REPLACEMENT = "FeedRate"
_REFUSAL = (
    "Enforced AssetModel must implement all properties in the Interface, "
    "assetModelId : <asset-model-id>, interfaceAssetModelId : <interface-id>"
)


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


def _error(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` raises; an unexpected success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _wait_model(sw, ctx, model_id: str) -> dict:
    """Poll DescribeAssetModel until the model settles in ACTIVE; FAILED stops at once."""
    deadline = time.monotonic() + max(30.0, min(240.0, ctx.time_left() - 90.0))
    while True:
        desc = sw.describe_asset_model(assetModelId=model_id)
        state = desc["assetModelStatus"]["state"]
        if state == "ACTIVE":
            return desc
        assert state != "FAILED", f"asset model went FAILED: {desc['assetModelStatus']!r}"
        assert time.monotonic() < deadline, f"asset model still {state!r} at the wait's end"
        time.sleep(2)


def _delete_model(sw, model_id: str) -> None:
    """Delete an asset model once it is no longer updating, then poll until it reads not found."""
    for _ in range(20):
        state = sw.describe_asset_model(assetModelId=model_id)["assetModelStatus"]["state"]
        if state not in ("UPDATING", "PROPAGATING", "CREATING"):
            break
        time.sleep(2)
    sw.delete_asset_model(assetModelId=model_id)
    for _ in range(30):
        try:
            sw.describe_asset_model(assetModelId=model_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("asset model still readable after its delete was accepted")


def _measurement(prop_id: str, name: str) -> dict:
    return {"id": prop_id, "name": name, "dataType": "DOUBLE", "type": {"measurement": {}}}


def _names(desc: dict) -> set[str]:
    return {p["name"] for p in desc["assetModelProperties"]}


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """While an interface is applied, an asset model update that drops the mapped property is refused
    and changes nothing, an update keeping it succeeds, and the refused update succeeds once the
    relationship is removed.
    """
    sw = ctx.client("iotsitewise")
    tag = {"sim2real": CHECK}

    iface_prop = str(uuid.uuid4())
    iface = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-behav-iface-"), assetModelType="INTERFACE",
        assetModelProperties=[_measurement(iface_prop, _MAPPED)], tags=tag,
    )
    iface_id = iface["assetModelId"]
    ctx.on_cleanup(_teardown(lambda: _delete_model(sw, iface_id), "ResourceNotFoundException"))

    model_name = ctx.unique_name("sim2real-behav-model-")
    mapped_prop, spare_prop, replacement_prop = (str(uuid.uuid4()) for _ in range(3))
    model = sw.create_asset_model(
        assetModelName=model_name,
        assetModelProperties=[_measurement(mapped_prop, _MAPPED), _measurement(spare_prop, _SPARE)],
        tags=tag,
    )
    model_id = model["assetModelId"]
    ctx.on_cleanup(_teardown(lambda: _delete_model(sw, model_id), "ResourceNotFoundException"))
    _wait_model(sw, ctx, iface_id)
    _wait_model(sw, ctx, model_id)

    sw.put_asset_model_interface_relationship(
        assetModelId=model_id, interfaceAssetModelId=iface_id,
        propertyMappingConfiguration={"matchByPropertyName": True, "createMissingProperty": False},
    )
    ctx.on_cleanup(_teardown(
        lambda: sw.delete_asset_model_interface_relationship(
            assetModelId=model_id, interfaceAssetModelId=iface_id),
        "ResourceNotFoundException",
    ))
    _wait_model(sw, ctx, model_id)

    sw.update_asset_model(
        assetModelId=model_id, assetModelName=model_name,
        assetModelProperties=[_measurement(mapped_prop, _MAPPED)],
    )
    kept = _wait_model(sw, ctx, model_id)
    assert _names(kept) == {_MAPPED}, (
        f"an update keeping only the mapped property left properties {sorted(_names(kept))!r}"
    )

    def drop_mapped():
        return sw.update_asset_model(
            assetModelId=model_id, assetModelName=model_name,
            assetModelProperties=[_measurement(replacement_prop, _REPLACEMENT)],
        )

    code, message = _error(drop_mapped)
    assert code == "InvalidRequestException", f"dropping the mapped property gave {code!r}"
    masked = message.replace(model_id, "<asset-model-id>").replace(iface_id, "<interface-id>")
    assert masked == _REFUSAL, f"refusal message, its ids masked, was {masked!r}, expected {_REFUSAL!r}"

    after_refusal = sw.describe_asset_model(assetModelId=model_id)
    assert after_refusal["assetModelVersion"] == kept["assetModelVersion"], (
        f"the refused update moved the version from {kept['assetModelVersion']!r} "
        f"to {after_refusal['assetModelVersion']!r}"
    )
    assert _names(after_refusal) == {_MAPPED}, (
        f"after the refusal the model holds {sorted(_names(after_refusal))!r}"
    )
    mapping = sw.describe_asset_model_interface_relationship(
        assetModelId=model_id, interfaceAssetModelId=iface_id)["propertyMappings"]
    assert mapping == [{"assetModelPropertyId": mapped_prop, "interfaceAssetModelPropertyId": iface_prop}], (
        f"the relationship maps {mapping!r} after the refusal"
    )

    sw.delete_asset_model_interface_relationship(assetModelId=model_id, interfaceAssetModelId=iface_id)
    _wait_model(sw, ctx, model_id)
    code, _ = _error(lambda: sw.describe_asset_model_interface_relationship(
        assetModelId=model_id, interfaceAssetModelId=iface_id))
    assert code == "ResourceNotFoundException", f"the removed relationship still reads: {code!r}"

    drop_mapped()
    final = _wait_model(sw, ctx, model_id)
    assert _names(final) == {_REPLACEMENT}, (
        f"once unlinked, the same update left properties {sorted(_names(final))!r}"
    )
    assert "interfaceDetails" not in final, (
        f"the unlinked model still names interfaces {final.get('interfaceDetails')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
