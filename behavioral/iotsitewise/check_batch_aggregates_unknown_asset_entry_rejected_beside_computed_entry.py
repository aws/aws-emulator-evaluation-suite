"""batch-aggregates-unknown-asset-entry-rejected-beside-computed-entry."""
from __future__ import annotations

import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-aggregates-unknown-asset-entry-rejected-beside-computed-entry"
GROUP = "data-plane"
SERVICES = ["iotsitewise"]

# Well-formed ids that no account can own: SiteWise mints version-4 UUIDs, these are version 0.
_ABSENT_ASSET = "0badc0de-0000-0000-0000-0000000a66e5"
_ABSENT_PROPERTY = "0badc0de-0000-0000-0000-00000000c0de"
_READINGS = [4.0, 7.0, 13.0]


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
    """An aggregates batch naming an asset that does not exist reports that entry alone in
    errorEntries with ResourceNotFoundException, while the real property's minute bucket is computed.
    """
    sw = ctx.client("iotsitewise")
    tag = {"sim2real": CHECK}

    model = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-agg-err-model-"),
        assetModelDescription="sim2real batch aggregates error entry",
        assetModelProperties=[{"name": "Torque", "dataType": "DOUBLE", "type": {"measurement": {}}}],
        tags=tag,
    )
    model_id = model["assetModelId"]
    ctx.on_cleanup(lambda mid=model_id: _drop_model(sw, mid))
    described = _settled(lambda: sw.describe_asset_model(assetModelId=model_id), "assetModelStatus", "asset model")
    prop_id = next(p["id"] for p in described["assetModelProperties"] if p["name"] == "Torque")

    asset = sw.create_asset(
        assetName=ctx.unique_name("sim2real-agg-err-asset-"),
        assetModelId=model_id,
        assetDescription="sim2real batch aggregates error entry",
        tags=tag,
    )
    asset_id = asset["assetId"]
    ctx.on_cleanup(lambda aid=asset_id: _drop_asset(sw, aid))
    _settled(lambda: sw.describe_asset(assetId=asset_id), "assetStatus", "asset")

    # One whole minute, well in the past, holds every reading.
    minute = (int(time.time()) - 600) // 60 * 60
    put = sw.batch_put_asset_property_value(entries=[{
        "entryId": "seed",
        "assetId": asset_id,
        "propertyId": prop_id,
        "propertyValues": [
            {"value": {"doubleValue": v}, "timestamp": {"timeInSeconds": minute + 5 + 20 * i}, "quality": "GOOD"}
            for i, v in enumerate(_READINGS)
        ],
    }])
    assert put["errorEntries"] == [], f"seeding the readings failed: {put['errorEntries']!r}"

    start = datetime.fromtimestamp(minute - 60, tz=timezone.utc)
    end = datetime.fromtimestamp(minute + 120, tz=timezone.utc)
    common = {"aggregateTypes": ["COUNT", "AVERAGE", "MAXIMUM", "MINIMUM", "SUM"], "resolution": "1m",
              "startDate": start, "endDate": end}
    entries = [
        {"entryId": "torque", "assetId": asset_id, "propertyId": prop_id, **common},
        {"entryId": "nowhere", "assetId": _ABSENT_ASSET, "propertyId": _ABSENT_PROPERTY, **common},
    ]

    # Aggregates are computed from stored readings; poll until the bucket counts all of them.
    deadline = time.monotonic() + 300
    while True:
        resp = sw.batch_get_asset_property_aggregates(entries=entries)
        computed = {s["entryId"]: s for s in resp["successEntries"]}
        buckets = computed["torque"]["aggregatedValues"] if "torque" in computed else []
        counted = sum(b["value"].get("count", 0) for b in buckets)
        if counted >= len(_READINGS) or time.monotonic() > deadline:
            break
        time.sleep(2)

    assert set(computed) == {"torque"}, f"successEntries ids were {sorted(computed)!r}, expected only 'torque'"
    assert len(buckets) == 1, f"expected one 1m bucket, got {buckets!r}"
    bucket = buckets[0]
    # The guide does not say whether a bucket is stamped at its start or its end; accept either edge.
    stamped = int(bucket["timestamp"].timestamp())
    assert stamped in (minute, minute + 60), (
        f"bucket stamped {stamped}, expected an edge of the minute holding the readings ({minute}..{minute + 60})"
    )
    want = {"count": 3.0, "average": 8.0, "maximum": 13.0, "minimum": 4.0, "sum": 24.0}
    assert bucket["value"] == want, f"bucket aggregates were {bucket['value']!r}, expected {want!r}"
    errors = [(e["entryId"], e["errorCode"], e["errorMessage"]) for e in resp["errorEntries"]]
    assert errors == [("nowhere", "ResourceNotFoundException",
                       f"Property not found (Property Id = {_ABSENT_PROPERTY}, Asset Id = {_ABSENT_ASSET})")], (
        f"errorEntries were {errors!r}, expected the absent entry alone with ResourceNotFoundException"
    )
    assert resp["skippedEntries"] == [], f"a single-page batch skipped {resp['skippedEntries']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
