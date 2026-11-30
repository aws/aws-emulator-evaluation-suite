"""get-asset-property-aggregates-rejects-start-date-not-before-end-date."""
from __future__ import annotations

import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-asset-property-aggregates-rejects-start-date-not-before-end-date"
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
        assetModelName=ctx.unique_name("sim2real-aggwin-model-"),
        assetModelProperties=[
            {"name": "pressure", "dataType": "DOUBLE", "unit": "kPa", "type": {"measurement": {}}}
        ],
        tags={"sim2real": CHECK},
    )["assetModelId"]
    ctx.on_cleanup(_teardown(lambda: sw.delete_asset_model(assetModelId=model_id), _GONE))
    sw.get_waiter("asset_model_active").wait(
        assetModelId=model_id, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )
    asset_id = sw.create_asset(
        assetName=ctx.unique_name("sim2real-aggwin-asset-"),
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
    """GetAssetPropertyAggregates refuses a window whose start is not before its end, equal or
    reversed, while the same property's forward window still aggregates the stored readings.

    Reference: https://docs.aws.amazon.com/iot-sitewise/latest/APIReference/API_GetAssetPropertyAggregates.html
    """
    sw = ctx.client("iotsitewise")
    asset_id, prop_id = _sensor_asset(ctx, sw)

    now = int(time.time())
    minute = now - now % 60 - 600
    readings = [(minute + 7, 4.0), (minute + 31, 8.0), (minute + 72, 9.0)]
    put = sw.batch_put_asset_property_value(entries=[{
        "entryId": "readings",
        "assetId": asset_id,
        "propertyId": prop_id,
        "propertyValues": [
            {"value": {"doubleValue": v}, "timestamp": {"timeInSeconds": t, "offsetInNanos": 0},
             "quality": "GOOD"}
            for t, v in readings
        ],
    }])
    assert put["errorEntries"] == [], f"the readings were not stored: {put['errorEntries']!r}"

    def window(start: int, end: int):
        return sw.get_asset_property_aggregates(
            assetId=asset_id, propertyId=prop_id, aggregateTypes=["AVERAGE", "COUNT"],
            resolution="1m", startDate=_utc(start), endDate=_utc(end),
        )

    # A one-minute bucket is stamped with the minute that closes it.
    expected = [(minute + 60, 6.0, 2.0), (minute + 120, 9.0, 1.0)]
    deadline = time.monotonic() + 90
    while True:
        seen = _buckets(window(minute, minute + 120))
        if seen == expected or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert seen == expected, f"the forward window aggregated to {seen!r}, expected {expected!r}"

    same = _refusal(lambda: window(minute + 60, minute + 60))
    assert same == ("InvalidRequestException", "Start date must be before end date."), (
        f"a window whose start equals its end answered {same!r}"
    )
    reversed_window = _refusal(lambda: window(minute + 120, minute))
    assert reversed_window == ("InvalidRequestException", "Start date must be before end date."), (
        f"a window whose start follows its end answered {reversed_window!r}"
    )

    again = _buckets(window(minute, minute + 120))
    assert again == expected, (
        f"after the refusals the forward window aggregated to {again!r}, expected {expected!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
