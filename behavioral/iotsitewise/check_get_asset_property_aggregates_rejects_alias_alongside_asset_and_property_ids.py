"""get-asset-property-aggregates-rejects-alias-alongside-asset-and-property-ids."""
from __future__ import annotations

import time
import uuid
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-asset-property-aggregates-rejects-alias-alongside-asset-and-property-ids"
GROUP = "aggregates"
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


def _buckets(answer) -> list:
    return [
        (int(v["timestamp"].timestamp()), v["value"].get("average"), v["value"].get("count"))
        for v in answer["aggregatedValues"]
    ]


def _sensor_asset(ctx, sw) -> tuple[str, str]:
    """An ACTIVE asset with one DOUBLE measurement, deleted (asset first) at cleanup."""
    model_id = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-aggalias-model-"),
        assetModelProperties=[
            {"name": "flow", "dataType": "DOUBLE", "unit": "L/min", "type": {"measurement": {}}}
        ],
        tags={"sim2real": CHECK},
    )["assetModelId"]
    ctx.on_cleanup(_teardown(lambda: sw.delete_asset_model(assetModelId=model_id), _GONE))
    sw.get_waiter("asset_model_active").wait(
        assetModelId=model_id, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )
    asset_id = sw.create_asset(
        assetName=ctx.unique_name("sim2real-aggalias-asset-"),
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
    """GetAssetPropertyAggregates takes a property alias or the asset and property IDs, never
    both and never an asset ID alone; the alias alone reads the same buckets the IDs read.

    Reference: https://docs.aws.amazon.com/iot-sitewise/latest/APIReference/API_GetAssetPropertyAggregates.html
    """
    sw = ctx.client("iotsitewise")
    asset_id, prop_id = _sensor_asset(ctx, sw)
    alias = f"/sim2real/plant/{uuid.uuid4().hex}/flow"
    sw.update_asset_property(assetId=asset_id, propertyId=prop_id, propertyAlias=alias)

    now = int(time.time())
    minute = now - now % 60 - 600
    readings = [(minute + 12, 3.0), (minute + 44, 5.0), (minute + 61, 11.0), (minute + 98, 13.0)]
    put = sw.batch_put_asset_property_value(entries=[{
        "entryId": "flow",
        "assetId": asset_id,
        "propertyId": prop_id,
        "propertyValues": [
            {"value": {"doubleValue": v}, "timestamp": {"timeInSeconds": t, "offsetInNanos": 0},
             "quality": "GOOD"}
            for t, v in readings
        ],
    }])
    assert put["errorEntries"] == [], f"the readings were not stored: {put['errorEntries']!r}"

    span = {"aggregateTypes": ["AVERAGE", "COUNT"], "resolution": "1m",
            "startDate": _utc(minute), "endDate": _utc(minute + 120)}
    # A one-minute bucket is stamped with the minute that closes it.
    expected = [(minute + 60, 4.0, 2.0), (minute + 120, 12.0, 2.0)]

    def settled(**ident):
        deadline = time.monotonic() + 90
        while True:
            seen = _buckets(sw.get_asset_property_aggregates(**ident, **span))
            if seen == expected or time.monotonic() > deadline:
                return seen
            time.sleep(2)

    by_ids = settled(assetId=asset_id, propertyId=prop_id)
    assert by_ids == expected, f"reading by IDs aggregated to {by_ids!r}, expected {expected!r}"
    by_alias = settled(propertyAlias=alias)
    assert by_alias == expected, f"reading by alias aggregated to {by_alias!r}, expected {expected!r}"

    all_three = _refusal(lambda: sw.get_asset_property_aggregates(
        assetId=asset_id, propertyId=prop_id, propertyAlias=alias, **span))
    assert all_three == (
        "InvalidRequestException",
        "Either an alias can be provided OR both property ID and asset ID. "
        "All three cannot be provided.",
    ), f"an alias sent with both IDs answered {all_three!r}"

    asset_only = _refusal(lambda: sw.get_asset_property_aggregates(assetId=asset_id, **span))
    assert asset_only == (
        "InvalidRequestException",
        "Both property ID and asset ID are required. "
        "Alternatively, an alias must be provided if the IDs are absent.",
    ), f"an asset ID with no property ID or alias answered {asset_only!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
