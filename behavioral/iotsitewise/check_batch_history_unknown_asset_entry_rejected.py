"""batch-history-unknown-asset-entry-rejected."""
from __future__ import annotations

import time
import uuid
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-history-unknown-asset-entry-rejected"
GROUP = "data-plane"
SERVICES = ["iotsitewise"]

_READINGS = (10.5, 20.5, 30.5)
_STEP_S = 10


def _at(seconds: int) -> datetime:
    return datetime.fromtimestamp(seconds, tz=timezone.utc)


def _until_active(describe, status_key: str, label: str, budget_s: float = 180.0) -> None:
    """Poll ``describe()`` until its status is ACTIVE; FAILED or the budget ends the wait."""
    deadline = time.monotonic() + budget_s
    while True:
        status = describe()[status_key]
        if status["state"] == "ACTIVE":
            return
        assert status["state"] != "FAILED", f"{label} failed: {status!r}"
        assert time.monotonic() < deadline, f"{label} still {status['state']!r} after {budget_s}s"
        time.sleep(2)


def _remove_asset(sw, asset_id: str, budget_s: float = 45.0) -> None:
    """Delete the asset and wait until reads report it gone, so its model can go next."""
    try:
        sw.delete_asset(assetId=asset_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            sw.describe_asset(assetId=asset_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"asset still readable {budget_s}s after its delete")
        time.sleep(2)


def _remove_model(sw, model_id: str) -> None:
    try:
        sw.delete_asset_model(assetModelId=model_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """An entry naming an absent asset fails alone in errorEntries while its sibling entries
    return the stored readings, windowed with an exclusive start and an inclusive end.

    Reference: https://docs.aws.amazon.com/iot-sitewise/latest/APIReference/API_BatchGetAssetPropertyValueHistoryEntry.html
    """
    sw = ctx.client("iotsitewise")

    model_id = sw.create_asset_model(
        assetModelName=ctx.unique_name("hist-model-"),
        assetModelDescription="batch history reads",
        assetModelProperties=[{"name": "Pressure", "dataType": "DOUBLE", "type": {"measurement": {}}}],
        tags={"check": CHECK},
    )["assetModelId"]
    ctx.on_cleanup(lambda mid=model_id: _remove_model(sw, mid))
    _until_active(lambda: sw.describe_asset_model(assetModelId=model_id), "assetModelStatus", "asset model")
    props = sw.describe_asset_model(assetModelId=model_id)["assetModelProperties"]
    property_id = next(p["id"] for p in props if p["name"] == "Pressure")

    asset_id = sw.create_asset(
        assetName=ctx.unique_name("hist-asset-"),
        assetModelId=model_id,
        tags={"check": CHECK},
    )["assetId"]
    ctx.on_cleanup(lambda aid=asset_id: _remove_asset(sw, aid))
    _until_active(lambda: sw.describe_asset(assetId=asset_id), "assetStatus", "asset")

    first = int(time.time()) - 600
    stamps = [first + i * _STEP_S for i in range(len(_READINGS))]
    put = sw.batch_put_asset_property_value(entries=[{
        "entryId": "readings",
        "assetId": asset_id,
        "propertyId": property_id,
        "propertyValues": [
            {"value": {"doubleValue": v}, "timestamp": {"timeInSeconds": t}, "quality": "GOOD"}
            for t, v in zip(stamps, _READINGS)
        ],
    }])
    assert put["errorEntries"] == [], f"ingesting the readings was refused: {put['errorEntries']!r}"

    wide = {"assetId": asset_id, "propertyId": property_id,
            "startDate": _at(first - 60), "endDate": _at(stamps[-1] + 60)}
    deadline = time.monotonic() + 90
    while True:
        seen = sw.batch_get_asset_property_value_history(entries=[{"entryId": "all", **wide}])
        got = [h["timestamp"]["timeInSeconds"]
               for e in seen["successEntries"] for h in e["assetPropertyValueHistory"]]
        if got == stamps:
            break
        assert time.monotonic() < deadline, f"stored readings never all appeared: {got!r} vs {stamps!r}"
        time.sleep(2)

    absent_asset = str(uuid.uuid4())
    resp = sw.batch_get_asset_property_value_history(entries=[
        {"entryId": "bounded", "assetId": asset_id, "propertyId": property_id,
         "startDate": _at(stamps[0]), "endDate": _at(stamps[-1]), "timeOrdering": "ASCENDING"},
        {"entryId": "newest-first", **wide, "timeOrdering": "DESCENDING"},
        {"entryId": "ghost", "assetId": absent_asset, "propertyId": property_id,
         "startDate": wide["startDate"], "endDate": wide["endDate"]},
    ])

    errors = {e["entryId"]: e for e in resp["errorEntries"]}
    assert set(errors) == {"ghost"}, f"error entries were {resp['errorEntries']!r}, expected only 'ghost'"
    assert errors["ghost"]["errorCode"] == "ResourceNotFoundException", (
        f"the absent asset's entry carried {errors['ghost']['errorCode']!r}"
    )
    assert absent_asset in errors["ghost"]["errorMessage"], (
        f"the absent asset's entry said {errors['ghost']['errorMessage']!r}, which does not name the absent asset"
    )
    skipped = [e["entryId"] for e in resp["skippedEntries"]]
    assert skipped == [], f"entries were skipped on a first page: {skipped!r}"

    success = {e["entryId"]: e["assetPropertyValueHistory"] for e in resp["successEntries"]}
    assert set(success) == {"bounded", "newest-first"}, (
        f"success entries were {sorted(success)!r}, expected the two entries on the real asset"
    )
    bounded = [(h["timestamp"]["timeInSeconds"], h["value"]["doubleValue"]) for h in success["bounded"]]
    assert bounded == list(zip(stamps, _READINGS))[1:], (
        f"a window from the first reading to the last returned {bounded!r}; the start is exclusive"
    )
    newest = [(h["timestamp"]["timeInSeconds"], h["value"]["doubleValue"]) for h in success["newest-first"]]
    assert newest == list(zip(stamps, _READINGS))[::-1], f"DESCENDING ordering returned {newest!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
