"""interface-relationship-rejects-non-interface-model."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "interface-relationship-rejects-non-interface-model"
GROUP = "interfaces"
SERVICES = ["iotsitewise"]

_TAGS = {"sim2real": "interface-type-refusal"}
_GONE = "ResourceNotFoundException"
_MAPPING = {"matchByPropertyName": True, "createMissingProperty": True}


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


def _poll(ctx, read, done, what: str, cap_s: float = 180.0):
    """Re-read until ``done(result)``, bounded by the check's remaining time."""
    left = ctx.time_left()
    end = time.monotonic() + (cap_s if left is None else max(10.0, min(cap_s, left - 20.0)))
    while True:
        result = read()
        if done(result):
            return result
        if time.monotonic() > end:
            raise AssertionError(f"{what}: not reached; last read {result!r}")
        time.sleep(2)


def _settled(ctx, sw, model_id: str) -> dict:
    model = _poll(ctx, lambda: sw.describe_asset_model(assetModelId=model_id),
                  lambda m: m["assetModelStatus"]["state"] in ("ACTIVE", "FAILED"),
                  f"model {model_id} to settle")
    assert model["assetModelStatus"]["state"] == "ACTIVE", (
        f"model settled as {model['assetModelStatus']!r}, expected ACTIVE"
    )
    return model


def _missing(read) -> bool:
    try:
        read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == _GONE:
            return True
        raise
    return False


def _remove_model(ctx, sw, model_id: str) -> None:
    sw.delete_asset_model(assetModelId=model_id)
    _poll(ctx, lambda: _missing(lambda: sw.describe_asset_model(assetModelId=model_id)),
          bool, f"model {model_id} to be deleted", cap_s=60.0)


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _new_model(ctx, sw, prefix: str, model_type: str, properties: list) -> str:
    created = sw.create_asset_model(assetModelName=ctx.unique_name(prefix),
                                    assetModelType=model_type,
                                    assetModelProperties=properties, tags=_TAGS)
    model_id = created["assetModelId"]
    ctx.on_cleanup(_teardown(lambda m=model_id: _remove_model(ctx, sw, m), _GONE))
    return model_id


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Only an INTERFACE model can be applied as an interface: naming an ordinary asset model is
    refused and changes nothing, while the same call naming a real interface succeeds.

    Reference: https://docs.aws.amazon.com/iot-sitewise/latest/APIReference/API_PutAssetModelInterfaceRelationship.html
    """
    sw = ctx.client("iotsitewise")
    level = [{"name": "Level", "dataType": "DOUBLE", "unit": "m", "type": {"measurement": {}}}]

    interface_id = _new_model(ctx, sw, "sim2real-behav-tankiface-", "INTERFACE", level)
    plain_id = _new_model(ctx, sw, "sim2real-behav-tankplain-", "ASSET_MODEL", level)
    target_id = _new_model(ctx, sw, "sim2real-behav-tank-", "ASSET_MODEL", [])
    for model_id in (interface_id, plain_id, target_id):
        _settled(ctx, sw, model_id)

    got = _refusal(lambda: sw.put_asset_model_interface_relationship(
        assetModelId=target_id, interfaceAssetModelId=plain_id,
        propertyMappingConfiguration=_MAPPING))
    assert got == ("InvalidRequestException", "Interface model must be type Interface"), (
        f"applying an ordinary asset model as an interface answered {got!r}"
    )

    after = _settled(ctx, sw, target_id)
    assert after["assetModelProperties"] == [] and not after.get("interfaceDetails"), (
        f"the refused call still changed the model: properties {after['assetModelProperties']!r}, "
        f"interfaceDetails {after.get('interfaceDetails')!r}"
    )
    assert after["assetModelVersion"] == "1", (
        f"model version moved to {after['assetModelVersion']!r} after a refused call"
    )

    ok = sw.put_asset_model_interface_relationship(
        assetModelId=target_id, interfaceAssetModelId=interface_id,
        propertyMappingConfiguration=_MAPPING)
    assert ok["interfaceAssetModelId"] == interface_id, f"accepted call answered {ok!r}"
    applied = _settled(ctx, sw, target_id)
    assert [d["id"] for d in applied.get("interfaceDetails", [])] == [interface_id], (
        f"after applying the interface, interfaceDetails were {applied.get('interfaceDetails')!r}"
    )
    assert [p["name"] for p in applied["assetModelProperties"]] == ["Level"], (
        f"applied model properties were {applied['assetModelProperties']!r}, expected Level"
    )
    sw.delete_asset_model_interface_relationship(
        assetModelId=target_id, interfaceAssetModelId=interface_id)
    _settled(ctx, sw, target_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
