"""batch-get-asset-property-value-history-reports-bad-entries-beside-good-ones."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-asset-property-value-history-reports-bad-entries-beside-good-ones"
GROUP = "data-plane"
SERVICES = ["iotsitewise"]


def _until_state(read, attr, goal, budget_s=120.0):
    """Wait for ``read()[attr]['state']`` to reach ``goal``; raise if it does not in time."""
    deadline = time.monotonic() + budget_s
    while True:
        now = read()[attr]["state"]
        if now == goal:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{attr} still {now!r}; expected {goal!r}")
        time.sleep(2)


def _drop(delete, read, budget_s=50.0):
    """Delete, then confirm with reads that the resource reports ResourceNotFoundException."""
    try:
        delete()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("resource did not disappear after delete")
        time.sleep(2)


def _series(history):
    return [(p["timestamp"]["timeInSeconds"], p["value"]["doubleValue"]) for p in history]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """One batch history read answers each entry on its own: good entries carry their values while
    a missing asset, a reversed window and a missing identifier each get their own error entry.
    """
    sw = ctx.client("iotsitewise")
    model_id = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-bmix-model-"),
        assetModelProperties=[
            {"name": "Voltage", "dataType": "DOUBLE", "type": {"measurement": {}}}
        ],
        tags={"sim2real": CHECK},
    )["assetModelId"]
    ctx.on_cleanup(lambda m=model_id: _drop(
        lambda: sw.delete_asset_model(assetModelId=m),
        lambda: sw.describe_asset_model(assetModelId=m)))
    _until_state(lambda: sw.describe_asset_model(assetModelId=model_id),
                 "assetModelStatus", "ACTIVE")
    prop_id = sw.describe_asset_model(assetModelId=model_id)["assetModelProperties"][0]["id"]

    asset_id = sw.create_asset(
        assetName=ctx.unique_name("sim2real-bmix-asset-"), assetModelId=model_id,
        tags={"sim2real": CHECK},
    )["assetId"]
    ctx.on_cleanup(lambda a=asset_id: _drop(
        lambda: sw.delete_asset(assetId=a), lambda: sw.describe_asset(assetId=a)))
    _until_state(lambda: sw.describe_asset(assetId=asset_id), "assetStatus", "ACTIVE")

    origin = int(time.time()) - 1200
    samples = [(origin, 230.0), (origin + 15, 231.0), (origin + 30, 229.0), (origin + 45, 232.0)]
    put = sw.batch_put_asset_property_value(entries=[{
        "entryId": "voltage",
        "assetId": asset_id,
        "propertyId": prop_id,
        "propertyValues": [
            {"value": {"doubleValue": v}, "timestamp": {"timeInSeconds": t}, "quality": "GOOD"}
            for t, v in samples
        ],
    }])
    assert put["errorEntries"] == [], f"ingest reported errors: {put['errorEntries']!r}"

    full = {"startDate": origin - 5, "endDate": origin + 60}
    # Ingested values become queryable asynchronously.
    deadline = time.monotonic() + 90
    while True:
        single = sw.get_asset_property_value_history(
            assetId=asset_id, propertyId=prop_id, **full)["assetPropertyValueHistory"]
        if len(single) == len(samples) or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert _series(single) == samples, f"single-property read gave {_series(single)!r}"

    absent_asset = str(uuid.uuid4())
    batch = sw.batch_get_asset_property_value_history(entries=[
        {"entryId": "whole", "assetId": asset_id, "propertyId": prop_id, **full},
        {"entryId": "tail", "assetId": asset_id, "propertyId": prop_id,
         "startDate": origin + 20, "endDate": origin + 60, "timeOrdering": "DESCENDING"},
        {"entryId": "ghost", "assetId": absent_asset, "propertyId": prop_id, **full},
        {"entryId": "backwards", "assetId": asset_id, "propertyId": prop_id,
         "startDate": origin + 60, "endDate": origin - 5},
        {"entryId": "anonymous", **full},
    ])

    ok = {e["entryId"]: _series(e["assetPropertyValueHistory"]) for e in batch["successEntries"]}
    assert ok == {"whole": samples, "tail": [samples[3], samples[2]]}, (
        f"success entries were {ok!r}")

    errors = {e["entryId"]: (e["errorCode"], e["errorMessage"]) for e in batch["errorEntries"]}
    expected = {
        "ghost": ("ResourceNotFoundException",
                  f"Property not found (Property Id = {prop_id}, Asset Id = {absent_asset})"),
        "backwards": ("InvalidRequestException", "[Start date must be before end date.]"),
        "anonymous": ("InvalidRequestException",
                      "[Both property ID and asset ID are required. Alternatively, an alias "
                      "must be provided if the IDs are absent.]"),
    }
    assert errors == expected, f"error entries were {errors!r}, expected {expected!r}"
    assert batch["skippedEntries"] == [], f"skipped entries: {batch['skippedEntries']!r}"
    assert "nextToken" not in batch, "a batch that fit in one page returned a nextToken"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
