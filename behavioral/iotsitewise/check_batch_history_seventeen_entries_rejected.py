"""batch-history-seventeen-entries-rejected."""
from __future__ import annotations

import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-history-seventeen-entries-rejected"
GROUP = "data-plane"
SERVICES = ["iotsitewise"]

ENTRY_LIMIT = 16


def _refused(call) -> tuple[str, str]:
    try:
        resp = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the request to be refused, it returned {resp!r}")


def _delete_until_gone(delete, describe, *, budget_s: float = 40.0) -> None:
    try:
        delete()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            describe()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"not gone {budget_s}s after delete")
        time.sleep(2)


def _await_active(read, label: str, *, budget_s: float = 180.0) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        s = read()
        if s["state"] == "ACTIVE":
            return
        if s["state"] == "FAILED":
            raise AssertionError(f"{label} went FAILED: {s!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"{label} not ACTIVE after {budget_s}s: {s['state']!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """BatchGetAssetPropertyValueHistory answers 16 entries, each with the stored point, and
    refuses the same request with a 17th entry added.

    Reference: https://docs.aws.amazon.com/iot-sitewise/latest/APIReference/API_BatchGetAssetPropertyValueHistory.html
    """
    sw = ctx.client("iotsitewise")

    model_id = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-batchcap-model-"),
        assetModelProperties=[
            {"name": "motorTemp", "dataType": "DOUBLE", "type": {"measurement": {}}}],
        tags={"sim2real": CHECK},
    )["assetModelId"]
    ctx.on_cleanup(lambda mid=model_id: _delete_until_gone(
        lambda: sw.delete_asset_model(assetModelId=mid),
        lambda: sw.describe_asset_model(assetModelId=mid)))
    _await_active(lambda: sw.describe_asset_model(assetModelId=model_id)["assetModelStatus"],
                  "asset model")
    prop_id = sw.describe_asset_model(assetModelId=model_id)["assetModelProperties"][0]["id"]

    asset_id = sw.create_asset(
        assetName=ctx.unique_name("sim2real-batchcap-asset-"), assetModelId=model_id,
        tags={"sim2real": CHECK},
    )["assetId"]
    ctx.on_cleanup(lambda aid=asset_id: _delete_until_gone(
        lambda: sw.delete_asset(assetId=aid), lambda: sw.describe_asset(assetId=aid)))
    _await_active(lambda: sw.describe_asset(assetId=asset_id)["assetStatus"], "asset")

    stamp = int(time.time()) - 400
    put = sw.batch_put_asset_property_value(entries=[{
        "entryId": "temp", "assetId": asset_id, "propertyId": prop_id,
        "propertyValues": [{"value": {"doubleValue": 71.25},
                            "timestamp": {"timeInSeconds": stamp}, "quality": "GOOD"}],
    }])
    assert put["errorEntries"] == [], f"ingest refused: {put['errorEntries']!r}"

    def entries(n: int) -> list[dict]:
        return [{"entryId": f"probe{i}", "assetId": asset_id, "propertyId": prop_id,
                 "startDate": datetime.fromtimestamp(stamp - 60, tz=timezone.utc),
                 "endDate": datetime.fromtimestamp(stamp + 60, tz=timezone.utc)}
                for i in range(n)]

    deadline = time.monotonic() + 90
    while True:
        at_limit = sw.batch_get_asset_property_value_history(entries=entries(ENTRY_LIMIT))
        answered = {e["entryId"]: [p["value"]["doubleValue"] for p in e["assetPropertyValueHistory"]]
                    for e in at_limit["successEntries"]}
        if all(answered.get(f"probe{i}") == [71.25] for i in range(ENTRY_LIMIT)):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"16-entry read never returned the point everywhere: {answered!r}")
        time.sleep(2)
    assert at_limit["errorEntries"] == [], f"16 entries gave errors: {at_limit['errorEntries']!r}"

    got = _refused(lambda: sw.batch_get_asset_property_value_history(
        entries=entries(ENTRY_LIMIT + 1)))
    assert got == (
        "InvalidRequestException",
        f"Limit has been reached. Maximum allowed limit is {ENTRY_LIMIT} entries per request."), (
        f"17 entries were answered {got!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
