"""enforced-interface-rejects-dropping-a-mapped-property-until-unlinked."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "enforced-interface-rejects-dropping-a-mapped-property-until-unlinked"
GROUP = "interfaces"
SERVICES = ["iotsitewise"]

_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_ANY_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _prop(name: str) -> dict:
    return {"name": name, "dataType": "DOUBLE", "type": {"measurement": {}}}


def _ready(ctx, sw, model_id: str, until=lambda desc: True) -> dict:
    """The model as DescribeAssetModel reads it once it is ACTIVE and ``until`` holds."""
    deadline = time.monotonic() + max(30.0, min(240.0, ctx.time_left() - 90.0))
    while True:
        desc = sw.describe_asset_model(assetModelId=model_id)
        state = desc["assetModelStatus"]["state"]
        if state == "ACTIVE" and until(desc):
            return desc
        assert state != "FAILED", f"asset model went FAILED: {desc['assetModelStatus']!r}"
        assert time.monotonic() < deadline, (
            f"time ran out waiting on the model: {state!r}, "
            f"{sorted(p['name'] for p in desc['assetModelProperties'])!r}, "
            f"interfaceDetails {desc.get('interfaceDetails')!r}"
        )
        time.sleep(2)


def _drop_model(sw, model_id: str):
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
        raise AssertionError("asset model still readable two minutes after it was deleted")

    return undo


def _drop_link(sw, model_id: str, interface_id: str):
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
        raise AssertionError("asset model had not settled two minutes after the link was removed")

    return undo


def _without(desc: dict, name: str) -> list:
    """The model's property definitions minus ``name``, in the form UpdateAssetModel takes."""
    return [
        {k: p[k] for k in ("id", "name", "dataType", "type")}
        for p in desc["assetModelProperties"]
        if p["name"] != name
    ]


def _refused(fn) -> tuple:
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the update was expected to be refused but answered {answer!r}")


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """While an interface is enforced on a model, an update removing a mapped property is refused
    and the model keeps it, an unmapped property can still go, and after unlinking the removal works.

    Reference: https://docs.aws.amazon.com/iot-sitewise/latest/userguide/interface-asset-model-relationship.html
    """
    sw = ctx.client("iotsitewise")

    interface_id = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-behav-std-"),
        assetModelType="INTERFACE",
        assetModelProperties=[_prop("Temperature")],
        tags={"sim2real": CHECK},
    )["assetModelId"]
    ctx.on_cleanup(_drop_model(sw, interface_id))
    assert _UUID.match(interface_id), f"CreateAssetModel returned interface id {interface_id!r}"

    model_id = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-behav-mixer-"),
        assetModelProperties=[_prop("Temperature"), _prop("Humidity"), _prop("Speed")],
        tags={"sim2real": CHECK},
    )["assetModelId"]
    ctx.on_cleanup(_drop_model(sw, model_id))
    assert _UUID.match(model_id), f"CreateAssetModel returned model id {model_id!r}"

    _ready(ctx, sw, interface_id)
    _ready(ctx, sw, model_id)
    sw.put_asset_model_interface_relationship(
        assetModelId=model_id,
        interfaceAssetModelId=interface_id,
        propertyMappingConfiguration={"matchByPropertyName": True, "createMissingProperty": True},
    )
    ctx.on_cleanup(_drop_link(sw, model_id, interface_id))
    linked = _ready(ctx, sw, model_id, until=lambda d: bool(d.get("interfaceDetails")))
    temperature_id = {p["name"]: p["id"] for p in linked["assetModelProperties"]}["Temperature"]

    sw.update_asset_model(
        assetModelId=model_id,
        assetModelName=linked["assetModelName"],
        assetModelProperties=_without(linked, "Humidity"),
    )
    trimmed = _ready(ctx, sw, model_id, until=lambda d: len(d["assetModelProperties"]) < 3)
    names = sorted(p["name"] for p in trimmed["assetModelProperties"])
    assert names == ["Speed", "Temperature"], f"removing the unmapped property left {names!r}"

    got = _refused(
        lambda: sw.update_asset_model(
            assetModelId=model_id,
            assetModelName=trimmed["assetModelName"],
            assetModelProperties=_without(trimmed, "Temperature"),
        )
    )
    code, message = got
    assert code == "InvalidRequestException", f"removing the mapped property answered code {code!r}"
    template = _ANY_ID.sub("<id>", message or "")
    expected = "Enforced AssetModel must implement all properties in the Interface, assetModelId : <id>, interfaceAssetModelId : <id>"
    assert template == expected, f"removing the mapped property answered message template {template!r}"
    assert _ANY_ID.findall(message) == [model_id, interface_id], "the refusal does not name the model then the interface"

    unchanged = _ready(ctx, sw, model_id)
    held = {p["name"]: p["id"] for p in unchanged["assetModelProperties"]}
    assert sorted(held) == ["Speed", "Temperature"], f"after the refusal the model holds {sorted(held)!r}"
    assert held["Temperature"] == temperature_id, "the refused update still replaced the mapped property"

    sw.delete_asset_model_interface_relationship(assetModelId=model_id, interfaceAssetModelId=interface_id)
    free = _ready(ctx, sw, model_id, until=lambda d: not d.get("interfaceDetails"))
    sw.update_asset_model(
        assetModelId=model_id,
        assetModelName=free["assetModelName"],
        assetModelProperties=_without(free, "Temperature"),
    )
    final = sorted(
        p["name"]
        for p in _ready(ctx, sw, model_id, until=lambda d: len(d["assetModelProperties"]) < 2)[
            "assetModelProperties"
        ]
    )
    assert final == ["Speed"], f"once unlinked, removing Temperature left {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
