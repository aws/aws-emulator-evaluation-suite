"""batch-history-unknown-asset-entry-rejected-beside-served-entry."""
from __future__ import annotations

import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-history-unknown-asset-entry-rejected-beside-served-entry"
GROUP = "data-plane"
SERVICES = ["iotsitewise"]

# Well-formed ids that no account can own: SiteWise mints version-4 UUIDs, these are version 0.
_ABSENT_ASSET = "0badc0de-0000-0000-0000-00000000a55e"
_ABSENT_PROPERTY = "0badc0de-0000-0000-0000-0000000090b0"
_READINGS = [12.5, 13.75, 15.0]


def _gone_after(read, label: str, budget_s: float = 240.0) -> None:
    """Poll ``read`` until it raises ResourceNotFoundException; raise when it never does."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"{label} still readable {budget_s}s after its delete")
        time.sleep(2)


def _drop_model(sw, model_id: str) -> None:
    try:
        sw.delete_asset_model(assetModelId=model_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    _gone_after(lambda: sw.describe_asset_model(assetModelId=model_id), "asset model")


def _drop_asset(sw, asset_id: str) -> None:
    try:
        sw.delete_asset(assetId=asset_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    _gone_after(lambda: sw.describe_asset(assetId=asset_id), "asset")


def _settled(describe, status_key: str, label: str, budget_s: float = 240.0) -> dict:
    """Poll ``describe`` until its status is ACTIVE; a FAILED status or the budget raises."""
    deadline = time.monotonic() + budget_s
    while True:
        body = describe()
        state = body[status_key]["state"]
        if state == "ACTIVE":
            return body
        if state == "FAILED":
            raise AssertionError(f"{label} settled FAILED: {body[status_key]!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"{label} still {state!r} after {budget_s}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A history batch naming an asset that does not exist reports that entry alone in errorEntries
    with ResourceNotFoundException, while the entry for a real property still returns its readings.
    """
    sw = ctx.client("iotsitewise")
    tag = {"sim2real": CHECK}

    model = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-hist-err-model-"),
        assetModelDescription="sim2real batch history error entry",
        assetModelProperties=[{"name": "Pressure", "dataType": "DOUBLE", "type": {"measurement": {}}}],
        tags=tag,
    )
    model_id = model["assetModelId"]
    ctx.on_cleanup(lambda mid=model_id: _drop_model(sw, mid))
    described = _settled(lambda: sw.describe_asset_model(assetModelId=model_id), "assetModelStatus", "asset model")
    prop_id = next(p["id"] for p in described["assetModelProperties"] if p["name"] == "Pressure")

    asset = sw.create_asset(
        assetName=ctx.unique_name("sim2real-hist-err-asset-"),
        assetModelId=model_id,
        assetDescription="sim2real batch history error entry",
        tags=tag,
    )
    asset_id = asset["assetId"]
    ctx.on_cleanup(lambda aid=asset_id: _drop_asset(sw, aid))
    _settled(lambda: sw.describe_asset(assetId=asset_id), "assetStatus", "asset")

    base = int(time.time()) - 300
    put = sw.batch_put_asset_property_value(entries=[{
        "entryId": "seed",
        "assetId": asset_id,
        "propertyId": prop_id,
        "propertyValues": [
            {"value": {"doubleValue": v}, "timestamp": {"timeInSeconds": base + 10 * i}, "quality": "GOOD"}
            for i, v in enumerate(_READINGS)
        ],
    }])
    assert put["errorEntries"] == [], f"seeding the readings failed: {put['errorEntries']!r}"

    start = datetime.fromtimestamp(base - 60, tz=timezone.utc)
    end = datetime.fromtimestamp(base + 60, tz=timezone.utc)
    entries = [
        {"entryId": "served", "assetId": asset_id, "propertyId": prop_id, "startDate": start, "endDate": end},
        {"entryId": "absent", "assetId": _ABSENT_ASSET, "propertyId": _ABSENT_PROPERTY,
         "startDate": start, "endDate": end},
    ]

    deadline = time.monotonic() + 120
    while True:
        resp = sw.batch_get_asset_property_value_history(entries=entries)
        served = {s["entryId"]: s for s in resp["successEntries"]}
        got = [h["value"]["doubleValue"] for h in served["served"]["assetPropertyValueHistory"]] \
            if "served" in served else []
        if len(got) >= len(_READINGS) or time.monotonic() > deadline:
            break
        time.sleep(2)

    assert got == _READINGS, f"served entry returned {got!r}, expected {_READINGS!r}"
    assert set(served) == {"served"}, f"successEntries ids were {sorted(served)!r}, expected only 'served'"
    errors = [(e["entryId"], e["errorCode"], e["errorMessage"]) for e in resp["errorEntries"]]
    assert errors == [("absent", "ResourceNotFoundException",
                       f"Property not found (Property Id = {_ABSENT_PROPERTY}, Asset Id = {_ABSENT_ASSET})")], (
        f"errorEntries were {errors!r}, expected the absent entry alone with ResourceNotFoundException"
    )
    skipped = [s["entryId"] for s in resp["skippedEntries"]]
    assert skipped == [], f"a single-page batch skipped entries {skipped!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
