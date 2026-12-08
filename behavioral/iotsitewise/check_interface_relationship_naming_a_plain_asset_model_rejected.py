"""interface-relationship-naming-a-plain-asset-model-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "interface-relationship-naming-a-plain-asset-model-rejected"
GROUP = "interfaces"
SERVICES = ["iotsitewise"]

_MAPPING = {"matchByPropertyName": True, "createMissingProperty": True}


def _flow_rate() -> list[dict]:
    return [{"name": "FlowRate", "dataType": "DOUBLE", "type": {"measurement": {}}}]


def _settled(sw, model_id: str, ctx, cap_s: float = 240.0) -> dict:
    """Describe the model until it reads ACTIVE, raising on FAILED or at the deadline."""
    deadline = time.monotonic() + max(20.0, min(cap_s, (ctx.time_left() or 300.0) - 60.0))
    while True:
        model = sw.describe_asset_model(assetModelId=model_id)
        state = model["assetModelStatus"]["state"]
        if state == "ACTIVE":
            return model
        assert state != "FAILED", f"asset model went FAILED: {model['assetModelStatus']!r}"
        assert time.monotonic() < deadline, f"asset model still {state!r} at the deadline"
        time.sleep(2)


def _drop_model(sw, model_id: str) -> None:
    """Delete one asset model and poll until it reads not found."""
    try:
        sw.delete_asset_model(assetModelId=model_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    for _ in range(12):
        try:
            sw.describe_asset_model(assetModelId=model_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("asset model still readable 24 s after its delete")


def _drop_link(sw, model_id: str, iface_id: str, ctx) -> None:
    """Unlink if a relationship exists, then wait for the model to settle."""
    try:
        sw.delete_asset_model_interface_relationship(
            assetModelId=model_id, interfaceAssetModelId=iface_id
        )
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _settled(sw, model_id, ctx, cap_s=25.0)


def _refusal(fn) -> tuple[str, str]:
    """(code, message) ``fn`` is refused with; raises when it succeeds instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted, expected a refusal: {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A relationship whose interface id names an ordinary asset model is refused and leaves the
    target model unlinked, while the same call naming an INTERFACE model is accepted.

    Reference: https://docs.aws.amazon.com/iot-sitewise/latest/APIReference/API_PutAssetModelInterfaceRelationship.html
    """
    sw = ctx.client("iotsitewise")
    label = {"sim2real": CHECK}

    created = {}
    for role, kind in (("interface", "INTERFACE"), ("plain", "ASSET_MODEL"), ("target", "ASSET_MODEL")):
        out = sw.create_asset_model(
            assetModelName=ctx.unique_name(f"sim2real-behav-{role}-"),
            assetModelType=kind,
            assetModelProperties=_flow_rate(),
            tags=label,
        )
        created[role] = out["assetModelId"]
        ctx.on_cleanup(lambda m=out["assetModelId"]: _drop_model(sw, m))
    target, plain, interface = created["target"], created["plain"], created["interface"]
    for model_id in created.values():
        _settled(sw, model_id, ctx)
    baseline = _settled(sw, target, ctx)

    ctx.on_cleanup(lambda: _drop_link(sw, target, plain, ctx))
    got = _refusal(
        lambda: sw.put_asset_model_interface_relationship(
            assetModelId=target, interfaceAssetModelId=plain, propertyMappingConfiguration=_MAPPING
        )
    )
    assert got == ("InvalidRequestException", "Interface model must be type Interface"), (
        f"refusal was {got!r}"
    )

    unchanged = _settled(sw, target, ctx)
    assert not unchanged.get("interfaceDetails"), (
        f"refused put still linked something: {unchanged.get('interfaceDetails')!r}"
    )
    assert unchanged["assetModelVersion"] == baseline["assetModelVersion"], (
        f"version moved {baseline['assetModelVersion']!r} -> {unchanged['assetModelVersion']!r}"
    )
    missing = _refusal(
        lambda: sw.describe_asset_model_interface_relationship(
            assetModelId=target, interfaceAssetModelId=plain
        )
    )
    assert missing == ("ResourceNotFoundException", "Interface is not enforced to the asset model"), (
        f"reading the refused relationship gave {missing!r}"
    )

    ctx.on_cleanup(lambda: _drop_link(sw, target, interface, ctx))
    ok = sw.put_asset_model_interface_relationship(
        assetModelId=target, interfaceAssetModelId=interface, propertyMappingConfiguration=_MAPPING
    )
    assert ok["interfaceAssetModelId"] == interface, "the control put answered another interface id"
    linked = _settled(sw, target, ctx)
    assert [d["id"] for d in linked.get("interfaceDetails", [])] == [interface], (
        f"the control put left interfaceDetails {linked.get('interfaceDetails')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
