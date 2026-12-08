"""interface-model-delete-rejected-while-enforced-on-a-model."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "interface-model-delete-rejected-while-enforced-on-a-model"
GROUP = "interfaces"
SERVICES = ["iotsitewise"]

_UUID_SHAPE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_ANY_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _flow(name: str) -> dict:
    return {"name": name, "dataType": "DOUBLE", "type": {"measurement": {}}}


def _read_until_active(ctx, sw, model_id: str, until=lambda desc: True) -> dict:
    """DescribeAssetModel once the model is ACTIVE and ``until`` holds for the read."""
    deadline = time.monotonic() + max(30.0, min(240.0, ctx.time_left() - 90.0))
    while True:
        desc = sw.describe_asset_model(assetModelId=model_id)
        state = desc["assetModelStatus"]["state"]
        if state == "ACTIVE" and until(desc):
            return desc
        assert state != "FAILED", f"asset model is FAILED: {desc['assetModelStatus']!r}"
        assert time.monotonic() < deadline, (
            f"asset model stuck at {state!r}, interfaceDetails {desc.get('interfaceDetails')!r}"
        )
        time.sleep(2)


def _not_found_after(sw, model_id: str, attempts: int = 60) -> tuple:
    """(code, message) of the first DescribeAssetModel refusal once a delete has been accepted."""
    for _ in range(attempts):
        try:
            sw.describe_asset_model(assetModelId=model_id)
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
        time.sleep(2)
    raise AssertionError(f"asset model still readable after {attempts} reads following its delete")


def _model_cleanup(sw, model_id: str):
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


def _link_cleanup(sw, model_id: str, interface_id: str):
    def undo() -> None:
        try:
            sw.delete_asset_model_interface_relationship(assetModelId=model_id, interfaceAssetModelId=interface_id)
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


def _rejection(fn) -> tuple:
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the delete should have been refused, it answered {answer!r}")


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An interface model enforced on an asset model cannot be deleted, and both it and the link
    survive the attempt; once the link is removed the same delete succeeds.

    Reference: https://docs.aws.amazon.com/iot-sitewise/latest/userguide/model-interfaces.html
    """
    sw = ctx.client("iotsitewise")
    interface_id = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-behav-flowstd-"),
        assetModelType="INTERFACE",
        assetModelProperties=[_flow("FlowRate")],
        tags={"sim2real": CHECK},
    )["assetModelId"]
    ctx.on_cleanup(_model_cleanup(sw, interface_id))
    assert _UUID_SHAPE.match(interface_id), f"the interface was given id {interface_id!r}"

    model_id = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-behav-valve-"),
        assetModelProperties=[_flow("FlowRate")],
        tags={"sim2real": CHECK},
    )["assetModelId"]
    ctx.on_cleanup(_model_cleanup(sw, model_id))
    assert _UUID_SHAPE.match(model_id), f"the asset model was given id {model_id!r}"

    _read_until_active(ctx, sw, interface_id)
    _read_until_active(ctx, sw, model_id)
    sw.put_asset_model_interface_relationship(
        assetModelId=model_id,
        interfaceAssetModelId=interface_id,
        propertyMappingConfiguration={"matchByPropertyName": True, "createMissingProperty": False},
    )
    ctx.on_cleanup(_link_cleanup(sw, model_id, interface_id))
    _read_until_active(ctx, sw, model_id, until=lambda d: d.get("interfaceDetails") == [{"id": interface_id}])

    got = _rejection(lambda: sw.delete_asset_model(assetModelId=interface_id))
    code, message = got
    assert code == "InvalidRequestException", f"deleting the enforced interface answered code {code!r}"
    template = _ANY_ID.sub("<id>", message or "")
    assert template == "Can not delete interface model: <id>, there are enforced asset models", (
        f"deleting the enforced interface answered message template {template!r}"
    )
    assert _ANY_ID.findall(message) == [interface_id], "the refusal does not name the interface alone"

    survivor = _read_until_active(ctx, sw, interface_id)
    assert survivor["assetModelType"] == "INTERFACE", f"the interface now reads {survivor['assetModelType']!r}"
    rel = sw.describe_asset_model_interface_relationship(assetModelId=model_id, interfaceAssetModelId=interface_id)
    assert len(rel["propertyMappings"]) == 1, f"the link now maps {rel['propertyMappings']!r}"

    sw.delete_asset_model_interface_relationship(assetModelId=model_id, interfaceAssetModelId=interface_id)
    _read_until_active(ctx, sw, model_id, until=lambda d: not d.get("interfaceDetails"))
    sw.delete_asset_model(assetModelId=interface_id)
    gone = _not_found_after(sw, interface_id)
    gone_code, gone_message = gone
    assert gone_code == "ResourceNotFoundException", f"reading the deleted interface answered code {gone_code!r}"
    gone_template = _ANY_ID.sub("<id>", gone_message or "")
    assert gone_template == "Asset Model with ID <id> not found", (
        f"reading the deleted interface answered message template {gone_template!r}"
    )
    assert _ANY_ID.findall(gone_message) == [interface_id], "the not-found answer does not name the interface"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
