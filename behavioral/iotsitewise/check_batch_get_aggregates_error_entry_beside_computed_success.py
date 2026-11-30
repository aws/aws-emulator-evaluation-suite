"""batch-get-aggregates-error-entry-beside-computed-success."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-aggregates-error-entry-beside-computed-success"
GROUP = "partial-batch"
SERVICES = ["iotsitewise"]

_READINGS = (2.0, 4.0, 9.0)
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _delete_quietly(op):
    try:
        op()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _poll_state(fetch, label, budget_s=240.0):
    stop = time.monotonic() + budget_s
    while True:
        state = fetch()
        if state["state"] == "ACTIVE":
            return
        if state["state"] == "FAILED":
            raise AssertionError(f"{label} is FAILED: {state!r}")
        if time.monotonic() > stop:
            raise AssertionError(f"{label} stayed {state['state']!r} for {budget_s}s")
        time.sleep(2.0)


def _purge_asset(sw, asset_id):
    """DeleteAsset, then wait for not-found so the model delete that follows can succeed."""
    _delete_quietly(lambda: sw.delete_asset(assetId=asset_id))
    stop = time.monotonic() + 50.0
    while True:
        try:
            sw.describe_asset(assetId=asset_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError("asset is still present 50s after DeleteAsset")
        time.sleep(2.0)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An aggregates batch refuses the entry naming an unknown asset in errorEntries while the
    sibling entry in the same request returns the count, sum and extremes of the stored readings.
    """
    sw = ctx.client("iotsitewise")
    model_id = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-aggmix-model-"),
        assetModelProperties=[{"name": "Torque", "dataType": "DOUBLE",
                               "type": {"measurement": {}}}],
        tags={"sim2real": CHECK},
    )["assetModelId"]
    ctx.on_cleanup(lambda: _delete_quietly(lambda: sw.delete_asset_model(assetModelId=model_id)))
    assert _UUID.fullmatch(model_id), f"assetModelId is not a UUID ({len(model_id)} chars)"
    _poll_state(lambda: sw.describe_asset_model(assetModelId=model_id)["assetModelStatus"],
                "asset model")
    prop_id = sw.describe_asset_model(assetModelId=model_id)["assetModelProperties"][0]["id"]
    assert _UUID.fullmatch(prop_id), f"property id is not a UUID ({len(prop_id)} chars)"

    asset_id = sw.create_asset(assetName=ctx.unique_name("sim2real-aggmix-asset-"),
                               assetModelId=model_id, tags={"sim2real": CHECK})["assetId"]
    ctx.on_cleanup(lambda: _purge_asset(sw, asset_id))
    assert _UUID.fullmatch(asset_id), f"assetId is not a UUID ({len(asset_id)} chars)"
    _poll_state(lambda: sw.describe_asset(assetId=asset_id)["assetStatus"], "asset")

    # Three readings inside one whole minute, a few minutes back, so one 1m bucket holds them all.
    minute = (int(time.time()) - 300) // 60 * 60
    put = sw.batch_put_asset_property_value(entries=[{
        "entryId": "readings", "assetId": asset_id, "propertyId": prop_id,
        "propertyValues": [
            {"value": {"doubleValue": v}, "quality": "GOOD",
             "timestamp": {"timeInSeconds": minute + 10 * (i + 1), "offsetInNanos": 0}}
            for i, v in enumerate(_READINGS)
        ],
    }])
    assert put["errorEntries"] == [], f"the readings were refused: {put['errorEntries']!r}"

    unknown_asset = str(uuid.uuid4())
    query = {"aggregateTypes": ["COUNT", "SUM", "MINIMUM", "MAXIMUM"], "resolution": "1m",
             "startDate": minute, "endDate": minute + 60, "propertyId": prop_id}
    stop = time.monotonic() + 120.0
    while True:
        resp = sw.batch_get_asset_property_aggregates(entries=[
            {"entryId": "live", "assetId": asset_id, **query},
            {"entryId": "unknown", "assetId": unknown_asset, **query},
        ])
        live = [s for s in resp["successEntries"] if s["entryId"] == "live"]
        values = [a["value"] for s in live for a in s["aggregatedValues"]]
        if values and values[0].get("count") == len(_READINGS):
            break
        if time.monotonic() > stop:
            raise AssertionError(f"the live entry never aggregated all readings: {resp!r}")
        time.sleep(2.0)

    assert values == [{"count": 3.0, "sum": 15.0, "minimum": 2.0, "maximum": 9.0}], (
        f"the live entry aggregated to {values!r}")
    assert [s["entryId"] for s in resp["successEntries"]] == ["live"], (
        f"successEntries named {[s['entryId'] for s in resp['successEntries']]!r}")
    assert resp["skippedEntries"] == [], f"skippedEntries were {resp['skippedEntries']!r}"
    errors = [(e["entryId"], e["errorCode"], e["errorMessage"]) for e in resp["errorEntries"]]
    assert errors == [("unknown", "ResourceNotFoundException", f"Property not found (Property Id = {prop_id}, Asset Id = {unknown_asset})")], (
        f"errorEntries were {errors!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
