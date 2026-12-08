"""interface-link-naming-a-plain-asset-model-as-interface-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "interface-link-naming-a-plain-asset-model-as-interface-rejected"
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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Only an INTERFACE-type asset model can be applied as an interface: naming a plain asset model
    is refused and links nothing, while the same call naming an interface model succeeds.
    """
    sw = ctx.client("iotsitewise")
    config = {"matchByPropertyName": True, "createMissingProperty": False}

    iface = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-behav-iface-"),
        assetModelType="INTERFACE",
        assetModelProperties=[_measurement("Temperature")],
    )
    iface_id = iface["assetModelId"]
    ctx.on_cleanup(_teardown(lambda i=iface_id: _delete_model(sw, ctx, i), "ResourceNotFoundException"))
    assert _UUID.match(iface_id), f"interface asset model id {iface_id!r} is not a UUID"

    plain = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-behav-plain-"),
        assetModelProperties=[_measurement("Temperature")],
    )
    plain_id = plain["assetModelId"]
    ctx.on_cleanup(_teardown(lambda p=plain_id: _delete_model(sw, ctx, p), "ResourceNotFoundException"))
    assert _UUID.match(plain_id), f"plain asset model id {plain_id!r} is not a UUID"

    target = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-behav-pump-"),
        assetModelProperties=[_measurement("Temperature")],
    )
    target_id = target["assetModelId"]
    ctx.on_cleanup(_teardown(lambda t=target_id: _delete_model(sw, ctx, t), "ResourceNotFoundException"))
    assert _UUID.match(target_id), f"asset model id {target_id!r} is not a UUID"

    for mid in (iface_id, plain_id, target_id):
        _settled(sw, ctx, mid)

    got = _refusal(lambda: sw.put_asset_model_interface_relationship(
        assetModelId=target_id, interfaceAssetModelId=plain_id, propertyMappingConfiguration=config))
    assert got == ("InvalidRequestException", "Interface model must be type Interface"), f"linking a plain asset model gave {got!r}"

    missing = _refusal(lambda: sw.describe_asset_model_interface_relationship(
        assetModelId=target_id, interfaceAssetModelId=plain_id))
    assert missing == ("ResourceNotFoundException", "Interface is not enforced to the asset model"), (
        f"after the refused link, describing it gave {missing!r}"
    )
    model_after = _settled(sw, ctx, target_id)
    assert model_after.get("interfaceDetails", []) == [], (
        f"the refused link left interface details {model_after.get('interfaceDetails')!r}"
    )

    sw.put_asset_model_interface_relationship(
        assetModelId=target_id, interfaceAssetModelId=iface_id, propertyMappingConfiguration=config)
    ctx.on_cleanup(_teardown(
        lambda t=target_id, i=iface_id: sw.delete_asset_model_interface_relationship(
            assetModelId=t, interfaceAssetModelId=i),
        "ResourceNotFoundException",
    ))
    linked = _settled(sw, ctx, target_id).get("interfaceDetails", [])
    assert [d["id"] for d in linked] == [iface_id], f"after the control link the model shows {linked!r}"
    listed = sw.list_interface_relationships(interfaceAssetModelId=iface_id)
    ids = [s["id"] for s in listed["interfaceRelationshipSummaries"]]
    assert ids == [target_id], f"the interface lists {ids!r} after the control link"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
