"""get-asset-property-aggregates-rejects-max-results-above-2500."""
from __future__ import annotations

import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-asset-property-aggregates-rejects-max-results-above-2500"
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
        assetModelName=ctx.unique_name("sim2real-aggpage-model-"),
        assetModelProperties=[
            {"name": "vibration", "dataType": "DOUBLE", "unit": "mm/s", "type": {"measurement": {}}}
        ],
        tags={"sim2real": CHECK},
    )["assetModelId"]
    ctx.on_cleanup(_teardown(lambda: sw.delete_asset_model(assetModelId=model_id), _GONE))
    sw.get_waiter("asset_model_active").wait(
        assetModelId=model_id, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )
    asset_id = sw.create_asset(
        assetName=ctx.unique_name("sim2real-aggpage-asset-"),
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
    """GetAssetPropertyAggregates accepts maxResults up to 2500 and refuses 2501; a page size of
    one hands back one bucket per page and the token walks to every bucket in order.

    Reference: https://docs.aws.amazon.com/iot-sitewise/latest/APIReference/API_GetAssetPropertyAggregates.html
    """
    sw = ctx.client("iotsitewise")
    asset_id, prop_id = _sensor_asset(ctx, sw)

    now = int(time.time())
    minute = now - now % 60 - 900
    readings = [(minute + 9, 2.0), (minute + 70, 6.0), (minute + 75, 8.0), (minute + 150, 1.0)]
    put = sw.batch_put_asset_property_value(entries=[{
        "entryId": "vibration",
        "assetId": asset_id,
        "propertyId": prop_id,
        "propertyValues": [
            {"value": {"doubleValue": v}, "timestamp": {"timeInSeconds": t, "offsetInNanos": 0},
             "quality": "GOOD"}
            for t, v in readings
        ],
    }])
    assert put["errorEntries"] == [], f"the readings were not stored: {put['errorEntries']!r}"

    def page(**extra):
        return sw.get_asset_property_aggregates(
            assetId=asset_id, propertyId=prop_id, aggregateTypes=["AVERAGE", "COUNT"],
            resolution="1m", startDate=_utc(minute), endDate=_utc(minute + 180), **extra,
        )

    # A one-minute bucket is stamped with the minute that closes it.
    expected = [(minute + 60, 2.0, 1.0), (minute + 120, 7.0, 2.0), (minute + 180, 1.0, 1.0)]
    deadline = time.monotonic() + 90
    while True:
        at_limit = _buckets(page(maxResults=2500))
        if at_limit == expected or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert at_limit == expected, f"maxResults=2500 returned {at_limit!r}, expected {expected!r}"

    over = _refusal(lambda: page(maxResults=2501))
    assert over == (
        "InvalidRequestException",
        "1 validation error detected: Value '2501' at 'maxResults' failed to satisfy constraint: "
        "Member must have value less than or equal to 2500",
    ), f"maxResults=2501 answered {over!r}"

    walked, sizes, token = [], [], None
    for _ in range(len(expected) + 2):
        answer = page(maxResults=1, **({"nextToken": token} if token else {}))
        sizes.append(len(answer["aggregatedValues"]))
        walked.extend(_buckets(answer))
        token = answer.get("nextToken")
        if not token:
            break
    assert token is None, f"the token walk had not ended after {len(sizes)} pages"
    assert all(n <= 1 for n in sizes), f"maxResults=1 pages held {sizes!r} buckets"
    assert walked == expected, f"the token walk visited {walked!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
