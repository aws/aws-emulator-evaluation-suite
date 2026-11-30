"""batch-get-asset-property-value-history-reports-unknown-property-beside-success."""
from __future__ import annotations

import time
import uuid
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-asset-property-value-history-reports-unknown-property-beside-success"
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
        assetModelName=ctx.unique_name("sim2real-bhist-model-"),
        assetModelProperties=[
            {"name": "humidity", "dataType": "DOUBLE", "unit": "%", "type": {"measurement": {}}}
        ],
        tags={"sim2real": CHECK},
    )["assetModelId"]
    ctx.on_cleanup(_teardown(lambda: sw.delete_asset_model(assetModelId=model_id), _GONE))
    sw.get_waiter("asset_model_active").wait(
        assetModelId=model_id, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )
    asset_id = sw.create_asset(
        assetName=ctx.unique_name("sim2real-bhist-asset-"),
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


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """BatchGetAssetPropertyValueHistory answers each entry on its own: a stored property returns
    its readings oldest first, an unknown property one error entry, and maxResults pages each entry.

    Reference: https://docs.aws.amazon.com/iot-sitewise/latest/APIReference/API_BatchGetAssetPropertyValueHistory.html
    """
    sw = ctx.client("iotsitewise")
    asset_id, prop_id = _sensor_asset(ctx, sw)

    now = int(time.time())
    start = now - now % 60 - 600
    readings = [(start + 15, 41.5), (start + 3, 40.0), (start + 52, 43.25)]
    put = sw.batch_put_asset_property_value(entries=[{
        "entryId": "humidity",
        "assetId": asset_id,
        "propertyId": prop_id,
        "propertyValues": [
            {"value": {"doubleValue": v}, "timestamp": {"timeInSeconds": t, "offsetInNanos": 0},
             "quality": "GOOD"}
            for t, v in readings
        ],
    }])
    assert put["errorEntries"] == [], f"the readings were not stored: {put['errorEntries']!r}"
    oldest_first = sorted(readings)
    stored = {"assetId": asset_id, "propertyId": prop_id,
              "startDate": _utc(start), "endDate": _utc(start + 120)}
    unknown_prop = str(uuid.uuid4())

    deadline = time.monotonic() + 90
    while True:
        both = sw.batch_get_asset_property_value_history(entries=[
            {"entryId": "known", **stored},
            {"entryId": "unknown", **stored, "propertyId": unknown_prop},
        ])
        ok = [e for e in both["successEntries"] if e["entryId"] == "known"]
        if (ok and _history(ok[0]) == oldest_first) or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert [e["entryId"] for e in both["successEntries"]] == ["known"], (
        f"success entries were {both['successEntries']!r}"
    )
    assert _history(ok[0]) == oldest_first, (
        f"the stored property returned {_history(ok[0])!r}, expected {oldest_first!r}"
    )
    assert both["errorEntries"] == [{
        "entryId": "unknown",
        "errorCode": "ResourceNotFoundException",
        "errorMessage": f"Property not found (Property Id = {unknown_prop}, Asset Id = {asset_id})",
    }], f"the unknown property was reported as {both['errorEntries']!r}"
    assert both["skippedEntries"] == [], f"entries were skipped: {both['skippedEntries']!r}"

    walked, token = [], None
    for _ in range(len(readings) + 2):
        answer = sw.batch_get_asset_property_value_history(
            entries=[{"entryId": "known", **stored}], maxResults=1,
            **({"nextToken": token} if token else {}),
        )
        for entry in answer["successEntries"]:
            got = _history(entry)
            assert len(got) <= 1, f"a page of maxResults=1 held {got!r}"
            walked.extend(got)
        token = answer.get("nextToken")
        if not token:
            break
    assert token is None, "the token walk had not ended after the expected pages"
    assert walked == oldest_first, f"the token walk visited {walked!r}, expected {oldest_first!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
