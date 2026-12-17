"""batch-put-into-a-transform-property-rejected-beside-its-input."""
from __future__ import annotations

import math
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-put-into-a-transform-property-rejected-beside-its-input"
GROUP = "computed-properties"
SERVICES = ["iotsitewise"]


_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _uuid(value, what: str) -> str:
    """``value`` when it has the lowercase UUID form SiteWise gives its ids; otherwise a failure."""
    assert isinstance(value, str) and _UUID.fullmatch(value), (
        f"{what} does not have the UUID form: {type(value).__name__} of length "
        f"{len(value) if isinstance(value, str) else 0}"
    )
    return value

_EXPECTED_CODE = "InvalidRequestException"
_EXPECTED_MESSAGE = (
    "Property type 'transform' cannot be updated. "
    "The following property types can be updated: [attribute, measurement]"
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


def _stop_at(ctx, cap: float) -> float:
    left = ctx.time_left()
    left = 600.0 if left is None else left
    return time.monotonic() + max(5.0, min(cap, left - 30.0))


def _until_active(ctx, read, what: str) -> None:
    stop = _stop_at(ctx, 240.0)
    while True:
        state = read()["state"]
        if state == "ACTIVE":
            return
        if state == "FAILED":
            raise AssertionError(f"{what} settled FAILED")
        if time.monotonic() > stop:
            raise AssertionError(f"{what} still {state!r}, never ACTIVE")
        time.sleep(2)


def _until_gone(ctx, read, what: str) -> None:
    stop = _stop_at(ctx, 240.0)
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError(f"{what} was still readable after its delete")
        time.sleep(2)


def _points(sw, asset_id: str, prop_id: str) -> list:
    out: list = []
    kwargs = {"assetId": asset_id, "propertyId": prop_id, "maxResults": 100}
    while True:
        page = sw.get_asset_property_value_history(**kwargs)
        out.extend(page["assetPropertyValueHistory"])
        token = page.get("nextToken")
        if not token:
            return out
        kwargs["nextToken"] = token


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:data-plane",
    "concern:negative-classes",
    "plane:data",
    "dp:api",
)
def run(ctx) -> None:
    """A value written straight into a transform property is refused as an error entry while the
    input reading in the same request is stored, and the transform holds only its computed point.

    Reference: https://docs.aws.amazon.com/iot-sitewise/latest/userguide/transforms.html
    """
    sw = ctx.client("iotsitewise")
    tag = {"sim2real": CHECK}

    model_id = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-behav-xput-model-"),
        assetModelProperties=[
            {"name": "Pressure", "dataType": "DOUBLE", "type": {"measurement": {}}},
            {
                "name": "PressureDoubled",
                "dataType": "DOUBLE",
                "type": {
                    "transform": {
                        "expression": "p * 2",
                        "variables": [{"name": "p", "value": {"propertyId": "Pressure"}}],
                    }
                },
            },
        ],
        tags=tag,
    )["assetModelId"]
    _uuid(model_id, "the asset model id")

    def drop_model() -> None:
        sw.delete_asset_model(assetModelId=model_id)
        _until_gone(ctx, lambda: sw.describe_asset_model(assetModelId=model_id), "the asset model")

    ctx.on_cleanup(_teardown(drop_model, "ResourceNotFoundException"))
    _until_active(
        ctx,
        lambda: sw.describe_asset_model(assetModelId=model_id)["assetModelStatus"],
        "the asset model",
    )

    asset_id = sw.create_asset(
        assetName=ctx.unique_name("sim2real-behav-xput-asset-"), assetModelId=model_id, tags=tag
    )["assetId"]
    _uuid(asset_id, "the asset id")

    def drop_asset() -> None:
        sw.delete_asset(assetId=asset_id)
        _until_gone(ctx, lambda: sw.describe_asset(assetId=asset_id), "the asset")

    ctx.on_cleanup(_teardown(drop_asset, "ResourceNotFoundException"))
    _until_active(ctx, lambda: sw.describe_asset(assetId=asset_id)["assetStatus"], "the asset")
    props = {
        p["name"]: _uuid(p["id"], f"the id of property {p['name']}")
        for p in sw.describe_asset(assetId=asset_id)["assetProperties"]
    }
    assert set(props) == {"Pressure", "PressureDoubled"}, f"asset properties were {sorted(props)!r}"
    assert props["Pressure"] != props["PressureDoubled"], "both properties carry one id"

    ts = int(time.time()) - 60
    stamp = {"timeInSeconds": ts, "offsetInNanos": 0}
    reading, planted = 7.25, 999.0
    answer = sw.batch_put_asset_property_value(
        entries=[
            {
                "entryId": "input",
                "assetId": asset_id,
                "propertyId": props["Pressure"],
                "propertyValues": [
                    {"value": {"doubleValue": reading}, "timestamp": stamp, "quality": "GOOD"}
                ],
            },
            {
                "entryId": "computed",
                "assetId": asset_id,
                "propertyId": props["PressureDoubled"],
                "propertyValues": [
                    {"value": {"doubleValue": planted}, "timestamp": stamp, "quality": "GOOD"}
                ],
            },
        ]
    )
    errors = answer["errorEntries"]
    assert [e["entryId"] for e in errors] == ["computed"], (
        f"expected only the transform entry refused, got error entries {errors!r}"
    )
    refusal = errors[0]["errors"]
    assert len(refusal) == 1, f"expected one error for the transform entry, got {refusal!r}"
    got = (refusal[0]["errorCode"], refusal[0]["errorMessage"])
    assert got == (_EXPECTED_CODE, _EXPECTED_MESSAGE), f"the transform entry was refused with {got!r}"
    assert refusal[0]["timestamps"] == [stamp], (
        f"the refusal names timestamps {refusal[0]['timestamps']!r}, expected {[stamp]!r}"
    )

    stop = _stop_at(ctx, 180.0)
    computed = _points(sw, asset_id, props["PressureDoubled"])
    while not computed:
        if time.monotonic() > stop:
            raise AssertionError("the transform never computed a point from the stored reading")
        time.sleep(2)
        computed = _points(sw, asset_id, props["PressureDoubled"])
    values = [(p["timestamp"]["timeInSeconds"], p["value"].get("doubleValue")) for p in computed]
    assert len(values) == 1 and values[0][0] == ts and math.isclose(values[0][1], reading * 2), (
        f"the transform holds {values!r}, expected only ({ts}, {reading * 2!r})"
    )
    stored = _points(sw, asset_id, props["Pressure"])
    assert [p["value"].get("doubleValue") for p in stored] == [reading], (
        f"the input property holds {[p['value'] for p in stored]!r}, expected only {reading!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
