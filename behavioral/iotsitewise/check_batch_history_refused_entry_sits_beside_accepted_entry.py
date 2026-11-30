"""batch-history-refused-entry-sits-beside-accepted-entry."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-history-refused-entry-sits-beside-accepted-entry"
GROUP = "partial-batch"
SERVICES = ["iotsitewise"]

_READINGS = (21.5, 22.25, 23.0)
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _uuid_shaped(value: str, field: str) -> str:
    """Return ``value`` after asserting the model's lowercase 36-character uuid ID pattern."""
    assert isinstance(value, str) and _UUID.fullmatch(value), (
        f"{field} should be a lowercase 36-character uuid, got {value!r}"
    )
    return value


def _gone_on(undo, *codes: str):
    """Cleanup that runs ``undo`` and treats only ``codes`` as already deleted."""

    def runner() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return runner


def _await_state(read, want: str, what: str, budget_s: float = 240.0) -> None:
    """Poll ``read()`` for a status state until it is ``want``; FAILED or timeout raises."""
    deadline = time.monotonic() + budget_s
    state = None
    while time.monotonic() < deadline:
        state = read()
        if state == want:
            return
        if state == "FAILED":
            raise AssertionError(f"{what} reached FAILED while waiting for {want}")
        time.sleep(2)
    raise AssertionError(f"{what} stayed {state!r}, never {want!r}, within {budget_s}s")


def _drop_asset(sw, asset_id: str) -> None:
    """Delete the asset and wait until it reads not-found, so its model can then go."""
    try:
        sw.delete_asset(assetId=asset_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        try:
            sw.describe_asset(assetId=asset_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("asset still readable 180s after its delete")


def _sensor_asset(ctx, sw):
    """An ACTIVE asset with one DOUBLE measurement; returns (asset_id, property_id)."""
    model = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-bhr-model-"),
        assetModelProperties=[
            {"name": "temperature", "dataType": "DOUBLE", "unit": "Celsius",
             "type": {"measurement": {}}}
        ],
        tags={"sim2real": CHECK},
    )
    model_id = _uuid_shaped(model["assetModelId"], "assetModelId")
    ctx.on_cleanup(_gone_on(lambda m=model_id: sw.delete_asset_model(assetModelId=m),
                            "ResourceNotFoundException"))
    _await_state(lambda: sw.describe_asset_model(assetModelId=model_id)
                 ["assetModelStatus"]["state"], "ACTIVE", "asset model")
    asset = sw.create_asset(assetName=ctx.unique_name("sim2real-bhr-asset-"),
                            assetModelId=model_id, tags={"sim2real": CHECK})
    asset_id = _uuid_shaped(asset["assetId"], "assetId")
    ctx.on_cleanup(lambda a=asset_id: _drop_asset(sw, a))
    _await_state(lambda: sw.describe_asset(assetId=asset_id)["assetStatus"]["state"],
                 "ACTIVE", "asset")
    props = sw.describe_asset(assetId=asset_id)["assetProperties"]
    assert [p["name"] for p in props] == ["temperature"], f"asset properties: {props!r}"
    return asset_id, _uuid_shaped(props[0]["id"], "assetProperties[0].id")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A history batch naming a missing asset refuses only that entry, by its entryId, and
    still returns the readings of the valid entry sent in the same request.
    """
    sw = ctx.client("iotsitewise")
    asset_id, prop_id = _sensor_asset(ctx, sw)
    base = int(time.time()) - 600
    put = sw.batch_put_asset_property_value(entries=[{
        "entryId": "write",
        "assetId": asset_id,
        "propertyId": prop_id,
        "propertyValues": [
            {"value": {"doubleValue": v}, "timestamp": {"timeInSeconds": base + 60 * i},
             "quality": "GOOD"}
            for i, v in enumerate(_READINGS)
        ],
    }])
    assert put["errorEntries"] == [], f"the write was refused: {put['errorEntries']!r}"

    missing = str(uuid.uuid4())
    window = {"startDate": base - 60, "endDate": base + 600, "timeOrdering": "ASCENDING"}
    entries = [
        {"entryId": "real", "assetId": asset_id, "propertyId": prop_id, **window},
        {"entryId": "ghost", "assetId": missing, "propertyId": prop_id, **window},
    ]
    deadline = time.monotonic() + 120
    while True:
        got = sw.batch_get_asset_property_value_history(entries=entries)
        ok = {e["entryId"]: e for e in got["successEntries"]}
        if len(ok.get("real", {}).get("assetPropertyValueHistory", [])) == len(_READINGS):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the valid entry never returned all readings: {got!r}")
        time.sleep(2)

    values = [p["value"]["doubleValue"] for p in ok["real"]["assetPropertyValueHistory"]]
    assert values == list(_READINGS), f"valid entry returned {values!r}, wrote {_READINGS!r}"
    assert set(ok) == {"real"}, f"success entries were {sorted(ok)!r}, expected only 'real'"
    assert got["skippedEntries"] == [], f"skipped entries: {got['skippedEntries']!r}"
    refused = [(e["entryId"], e["errorCode"]) for e in got["errorEntries"]]
    assert refused == [("ghost", "ResourceNotFoundException")], f"error entries were {refused!r}"
    message = got["errorEntries"][0]["errorMessage"]
    expected = f"Property not found (Property Id = {prop_id}, Asset Id = {missing})"
    assert message == expected, f"the refused entry answered {message!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
