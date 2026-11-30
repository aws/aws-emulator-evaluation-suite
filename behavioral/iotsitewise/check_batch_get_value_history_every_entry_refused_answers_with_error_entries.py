"""batch-get-value-history-every-entry-refused-answers-with-error-entries."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-value-history-every-entry-refused-answers-with-error-entries"
GROUP = "partial-batch"
SERVICES = ["iotsitewise"]

_ID_SHAPE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _swallow_not_found(call):
    """Undo one create; a not-found answer means it is already gone, anything else raises."""
    try:
        call()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _until_active(describe, key, label, limit_s=240.0):
    end = time.monotonic() + limit_s
    while True:
        status = describe()[key]
        if status["state"] == "ACTIVE":
            return
        if status["state"] == "FAILED":
            raise AssertionError(f"{label} failed to provision: {status!r}")
        if time.monotonic() > end:
            raise AssertionError(f"{label} not ACTIVE after {limit_s}s: {status!r}")
        time.sleep(2.0)


def _remove_asset(sw, asset_id):
    """Delete the asset and wait until a describe reports it gone, so its model can go next."""
    _swallow_not_found(lambda: sw.delete_asset(assetId=asset_id))
    end = time.monotonic() + 50.0
    while time.monotonic() < end:
        try:
            sw.describe_asset(assetId=asset_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2.0)
    raise AssertionError("asset still describable 50s after DeleteAsset")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A history batch that accepts none of its entries still answers, listing every entry
    with its own code and message in errorEntries and returning no success or skipped entry.
    """
    sw = ctx.client("iotsitewise")
    model_id = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-histref-model-"),
        assetModelProperties=[{"name": "Vibration", "dataType": "DOUBLE",
                               "type": {"measurement": {}}}],
        tags={"sim2real": CHECK},
    )["assetModelId"]
    ctx.on_cleanup(lambda: _swallow_not_found(
        lambda: sw.delete_asset_model(assetModelId=model_id)))
    assert _ID_SHAPE.fullmatch(model_id), "CreateAssetModel returned an assetModelId that is not a UUID"
    _until_active(lambda: sw.describe_asset_model(assetModelId=model_id), "assetModelStatus",
                  "asset model")
    prop_id = sw.describe_asset_model(assetModelId=model_id)["assetModelProperties"][0]["id"]
    assert _ID_SHAPE.fullmatch(prop_id), "DescribeAssetModel returned a property id that is not a UUID"

    asset_id = sw.create_asset(assetName=ctx.unique_name("sim2real-histref-asset-"),
                               assetModelId=model_id, tags={"sim2real": CHECK})["assetId"]
    ctx.on_cleanup(lambda: _remove_asset(sw, asset_id))
    assert _ID_SHAPE.fullmatch(asset_id), "CreateAsset returned an assetId that is not a UUID"
    _until_active(lambda: sw.describe_asset(assetId=asset_id), "assetStatus", "asset")

    ts = int(time.time()) - 90
    put = sw.batch_put_asset_property_value(entries=[{
        "entryId": "seed", "assetId": asset_id, "propertyId": prop_id,
        "propertyValues": [{"value": {"doubleValue": 0.75}, "quality": "GOOD",
                            "timestamp": {"timeInSeconds": ts, "offsetInNanos": 0}}],
    }])
    assert put["errorEntries"] == [], f"seeding the history was refused: {put['errorEntries']!r}"

    window = {"startDate": ts - 300, "endDate": ts + 300}
    end = time.monotonic() + 90.0
    while True:
        control = sw.batch_get_asset_property_value_history(entries=[
            {"entryId": "known", "assetId": asset_id, "propertyId": prop_id, **window},
        ])
        hits = [s for s in control["successEntries"] if s["assetPropertyValueHistory"]]
        if hits:
            break
        assert control["errorEntries"] == [], (
            f"the entry naming the live property was refused: {control['errorEntries']!r}")
        if time.monotonic() > end:
            raise AssertionError(f"the seeded value never came back: {control!r}")
        time.sleep(2.0)
    got = [(s["entryId"], [(p["timestamp"]["timeInSeconds"], p["value"]["doubleValue"])
                           for p in s["assetPropertyValueHistory"]]) for s in hits]
    assert got == [("known", [(ts, 0.75)])], f"the control returned {got!r}"

    ghost_asset = str(uuid.uuid4())
    ghost_prop = str(uuid.uuid4())
    refused = sw.batch_get_asset_property_value_history(entries=[
        {"entryId": "noAsset", "assetId": ghost_asset, "propertyId": prop_id, **window},
        {"entryId": "noProperty", "assetId": asset_id, "propertyId": ghost_prop, **window},
    ])
    assert refused["successEntries"] == [], (
        f"refused entries came back as successes: {refused['successEntries']!r}")
    assert refused["skippedEntries"] == [], (
        f"refused entries came back as skipped: {refused['skippedEntries']!r}")
    errors = sorted((e["entryId"], e["errorCode"], e["errorMessage"])
                    for e in refused["errorEntries"])
    assert errors == [
        ("noAsset", "ResourceNotFoundException", f"Property not found (Property Id = {prop_id}, Asset Id = {ghost_asset})"),
        ("noProperty", "ResourceNotFoundException", f"Property not found (Property Id = {ghost_prop}, Asset Id = {asset_id})"),
    ], f"errorEntries were {errors!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
