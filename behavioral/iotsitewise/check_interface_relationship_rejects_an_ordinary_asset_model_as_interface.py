"""interface-relationship-rejects-an-ordinary-asset-model-as-interface."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'interface-relationship-rejects-an-ordinary-asset-model-as-interface'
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


def _wait_active(ctx, sw, model_id: str) -> dict:
    """Poll the asset model until it leaves its transitional states; it must end ACTIVE."""
    deadline = time.monotonic() + max(30.0, min(240.0, ctx.time_left() - 60.0))
    delay = 1.0
    while True:
        model = sw.describe_asset_model(assetModelId=model_id)
        state = model["assetModelStatus"]["state"]
        if state in ("ACTIVE", "FAILED"):
            assert state == "ACTIVE", f"asset model settled at {model['assetModelStatus']!r}"
            return model
        if time.monotonic() > deadline:
            raise AssertionError(f"asset model still {state!r} when the wait ran out")
        time.sleep(delay)
        delay = min(delay * 1.5, 2.0)


def _until(ctx, done, what: str) -> None:
    """Re-read until ``done()``; the wait is sized from the run's remaining budget, with a floor."""
    deadline = time.monotonic() + max(30.0, min(240.0, ctx.time_left() - 30.0))
    delay = 1.0
    while not done():
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never settled within the run's budget")
        time.sleep(delay)
        delay = min(delay * 1.5, 2.0)


def _remove_model(ctx, sw, model_id: str) -> None:
    """Delete an asset model and read it until not found."""
    sw.delete_asset_model(assetModelId=model_id)

    def gone() -> bool:
        try:
            sw.describe_asset_model(assetModelId=model_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        return False

    _until(ctx, gone, f"deletion of asset model {model_id}")


def _remove_link(ctx, sw, model_id: str, interface_id: str) -> None:
    sw.delete_asset_model_interface_relationship(
        assetModelId=model_id, interfaceAssetModelId=interface_id, clientToken=str(uuid.uuid4())
    )
    _until(
        ctx,
        lambda: sw.describe_asset_model(assetModelId=model_id)["assetModelStatus"]["state"]
        == "ACTIVE",
        f"asset model {model_id} after its link was removed",
    )


def _code_and_message(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; an answer raises, naming what came back."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"expected a refusal, but the call answered {answer!r}")


def _model(sw, prefix_name: str, model_type: str) -> str:
    created = sw.create_asset_model(
        assetModelName=prefix_name,
        assetModelType=model_type,
        assetModelProperties=[
            {"name": "motor_current", "dataType": "DOUBLE", "type": {"measurement": {}}}
        ],
        tags={"sim2real": CHECK},
    )
    return created["assetModelId"]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Applying an ordinary asset model as the interface of another is refused and links nothing,
    while the same request naming an INTERFACE model links the two.

    Reference: https://docs.aws.amazon.com/iot-sitewise/latest/userguide/interfaces-link-asset-model.html
    """
    sw = ctx.client("iotsitewise")
    interface_id = _model(sw, ctx.unique_name("sim2real-behav-ifc-"), "INTERFACE")
    ctx.on_cleanup(_teardown(lambda: _remove_model(ctx, sw, interface_id), "ResourceNotFoundException"))
    ordinary_id = _model(sw, ctx.unique_name("sim2real-behav-plain-"), "ASSET_MODEL")
    ctx.on_cleanup(_teardown(lambda: _remove_model(ctx, sw, ordinary_id), "ResourceNotFoundException"))
    target_id = _model(sw, ctx.unique_name("sim2real-behav-motor-"), "ASSET_MODEL")
    ctx.on_cleanup(_teardown(lambda: _remove_model(ctx, sw, target_id), "ResourceNotFoundException"))
    for created in (interface_id, ordinary_id, target_id):
        assert _ID.match(created), f"CreateAssetModel returned id {created!r}, not a UUID"
    for created in (interface_id, ordinary_id, target_id):
        _wait_active(ctx, sw, created)

    config = {"matchByPropertyName": True, "createMissingProperty": True}
    refused = _code_and_message(
        lambda: sw.put_asset_model_interface_relationship(
            assetModelId=target_id,
            interfaceAssetModelId=ordinary_id,
            propertyMappingConfiguration=config,
            clientToken=str(uuid.uuid4()),
        )
    )
    assert refused == ("InvalidRequestException", "Interface model must be type Interface"), (
        f"applying an ordinary asset model as an interface answered {refused!r}"
    )

    absent = _code_and_message(
        lambda: sw.describe_asset_model_interface_relationship(
            assetModelId=target_id, interfaceAssetModelId=ordinary_id
        )
    )
    assert absent == ("ResourceNotFoundException", "Interface is not enforced to the asset model"), (
        f"after the refusal the link read {absent!r}"
    )
    target = _wait_active(ctx, sw, target_id)
    assert target.get("interfaceDetails", []) == [], (
        f"the refused request left interface details {target.get('interfaceDetails')!r}"
    )

    linked = sw.put_asset_model_interface_relationship(
        assetModelId=target_id,
        interfaceAssetModelId=interface_id,
        propertyMappingConfiguration=config,
        clientToken=str(uuid.uuid4()),
    )
    ctx.on_cleanup(
        _teardown(lambda: _remove_link(ctx, sw, target_id, interface_id), "ResourceNotFoundException")
    )
    assert linked["interfaceAssetModelId"] == interface_id, (
        "the control link echoed another interface id"
    )
    applied = _wait_active(ctx, sw, target_id).get("interfaceDetails", [])
    assert [d["id"] for d in applied] == [interface_id], (
        f"after the control link the model lists {len(applied)} interfaces, expected the one applied"
    )
    link = sw.describe_asset_model_interface_relationship(
        assetModelId=target_id, interfaceAssetModelId=interface_id
    )
    assert len(link["propertyMappings"]) == 1, (
        f"the control link mapped {len(link['propertyMappings'])} properties, expected 1"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
