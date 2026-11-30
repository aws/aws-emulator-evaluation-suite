"""batch-get-asset-property-value-history-rejects-duplicate-entry-ids."""
from __future__ import annotations

import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-asset-property-value-history-rejects-duplicate-entry-ids"
GROUP = "history"
SERVICES = ["iotsitewise"]

_GONE = "ResourceNotFoundException"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    got.pop("ResponseMetadata", None)
    raise AssertionError(f"the request was accepted, answering {got!r}")


def _utc(seconds: int) -> datetime:
    return datetime.fromtimestamp(seconds, timezone.utc)


def _history(entry) -> list:
    return [(p["timestamp"]["timeInSeconds"], p["value"]["doubleValue"])
            for p in entry["assetPropertyValueHistory"]]


def _sensor_asset(ctx, sw) -> tuple[str, str]:
    """An ACTIVE asset with one DOUBLE measurement, deleted (asset first) at cleanup."""
    model_id = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-bdup-model-"),
        assetModelProperties=[
            {"name": "speed", "dataType": "DOUBLE", "unit": "rpm", "type": {"measurement": {}}}
        ],
        tags={"sim2real": CHECK},
    )["assetModelId"]
    ctx.on_cleanup(_teardown(lambda: sw.delete_asset_model(assetModelId=model_id), _GONE))
    sw.get_waiter("asset_model_active").wait(
        assetModelId=model_id, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )
    asset_id = sw.create_asset(
        assetName=ctx.unique_name("sim2real-bdup-asset-"),
        assetModelId=model_id,
        tags={"sim2real": CHECK},
    )["assetId"]

    def _drop_asset() -> None:
        _teardown(lambda: sw.delete_asset(assetId=asset_id), _GONE)()
        sw.get_waiter("asset_not_exists").wait(
            assetId=asset_id, WaiterConfig={"Delay": 2, "MaxAttempts": 20}
        )

    ctx.on_cleanup(_drop_asset)
    sw.get_waiter("asset_active").wait(
        assetId=asset_id, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )
    prop_id = sw.describe_asset(assetId=asset_id)["assetProperties"][0]["id"]
    return asset_id, prop_id


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """BatchGetAssetPropertyValueHistory refuses a batch that repeats an entry ID or holds no
    entry at all, while two distinct IDs over the same property each return its readings.

    Reference: https://docs.aws.amazon.com/iot-sitewise/latest/APIReference/API_BatchGetAssetPropertyValueHistory.html
    """
    sw = ctx.client("iotsitewise")
    asset_id, prop_id = _sensor_asset(ctx, sw)

    now = int(time.time())
    start = now - now % 60 - 600
    readings = [(start + 10, 1200.0), (start + 40, 1350.0)]
    put = sw.batch_put_asset_property_value(entries=[{
        "entryId": "speed",
        "assetId": asset_id,
        "propertyId": prop_id,
        "propertyValues": [
            {"value": {"doubleValue": v}, "timestamp": {"timeInSeconds": t, "offsetInNanos": 0},
             "quality": "GOOD"}
            for t, v in readings
        ],
    }])
    assert put["errorEntries"] == [], f"the readings were not stored: {put['errorEntries']!r}"
    span = {"assetId": asset_id, "propertyId": prop_id,
            "startDate": _utc(start), "endDate": _utc(start + 60)}

    def batch(*ids):
        return sw.batch_get_asset_property_value_history(
            entries=[{"entryId": i, **span} for i in ids]
        )

    deadline = time.monotonic() + 90
    while True:
        distinct = batch("first", "second")
        got = {e["entryId"]: _history(e) for e in distinct["successEntries"]}
        if got == {"first": readings, "second": readings} or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert got == {"first": readings, "second": readings}, (
        f"two distinct entry IDs returned {got!r}, expected both to hold {readings!r}"
    )
    assert distinct["errorEntries"] == [], f"distinct IDs raised {distinct['errorEntries']!r}"

    repeated = _refusal(lambda: batch("twin", "twin"))
    assert repeated == ("InvalidRequestException", "Entry Id is not unique"), (
        f"a batch repeating one entry ID answered {repeated!r}"
    )
    empty = _refusal(lambda: batch())
    assert empty == (
        "InvalidRequestException",
        "Entries size failed to satisfy constraint: Must be at least 1 entry per request.",
    ), f"a batch with no entries answered {empty!r}"

    single = batch("twin")
    assert [(e["entryId"], _history(e)) for e in single["successEntries"]] == [("twin", readings)], (
        f"the refused ID alone returned {single['successEntries']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
