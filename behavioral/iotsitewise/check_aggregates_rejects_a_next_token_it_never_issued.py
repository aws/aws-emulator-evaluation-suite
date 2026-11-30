"""aggregates-rejects-a-next-token-it-never-issued."""
from __future__ import annotations

import base64
import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "aggregates-rejects-a-next-token-it-never-issued"
GROUP = "pagination"
SERVICES = ["iotsitewise"]

# Matches the token pattern [A-Za-z0-9+/=]+ but was never handed out by the service.
FORGED_TOKEN = base64.b64encode(b'{"page":2,"origin":"client"}').decode()
EXPECTED_MESSAGE = "Invalid next token provided"


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _tolerate(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _until_active(read, what: str, budget_s: float = 180.0) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        status = read()
        if status["state"] == "ACTIVE":
            return
        if status["state"] == "FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"{what} did not become ACTIVE: {status!r}")
        time.sleep(2)


def _delete_asset_and_wait(sw, asset_id: str) -> None:
    sw.delete_asset(assetId=asset_id)
    deadline = time.monotonic() + 40.0
    while time.monotonic() < deadline:
        try:
            sw.describe_asset(assetId=asset_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("asset was still describable 40 s after DeleteAsset")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """GetAssetPropertyAggregates refuses a well-formed nextToken it never issued, while the token
    it did issue for the same query returns the following bucket.
    """
    sw = ctx.client("iotsitewise")
    model_id = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-aggtok-model-"),
        assetModelProperties=[
            {"name": "Pressure", "dataType": "DOUBLE", "type": {"measurement": {}}}
        ],
        tags={"sim2real": CHECK},
    )["assetModelId"]
    ctx.on_cleanup(_tolerate(lambda: sw.delete_asset_model(assetModelId=model_id),
                             "ResourceNotFoundException"))
    _until_active(lambda: sw.describe_asset_model(assetModelId=model_id)["assetModelStatus"],
                  "asset model")
    prop_id = sw.describe_asset_model(assetModelId=model_id)["assetModelProperties"][0]["id"]

    asset_id = sw.create_asset(assetName=ctx.unique_name("sim2real-aggtok-asset-"),
                               assetModelId=model_id, tags={"sim2real": CHECK})["assetId"]
    ctx.on_cleanup(_tolerate(lambda: _delete_asset_and_wait(sw, asset_id),
                             "ResourceNotFoundException"))
    _until_active(lambda: sw.describe_asset(assetId=asset_id)["assetStatus"], "asset")

    # Two closed minute buckets, one reading each.
    m0 = (int(time.time()) // 60) * 60 - 240
    m1 = m0 + 60
    put = sw.batch_put_asset_property_value(entries=[
        {"entryId": f"r{i}", "assetId": asset_id, "propertyId": prop_id,
         "propertyValues": [{"value": {"doubleValue": v},
                             "timestamp": {"timeInSeconds": m + 20, "offsetInNanos": 0},
                             "quality": "GOOD"}]}
        for i, (m, v) in enumerate([(m0, 4.5), (m1, 9.5)])
    ])
    assert put["errorEntries"] == [], f"ingest refused entries: {put['errorEntries']!r}"

    query = {
        "assetId": asset_id, "propertyId": prop_id, "aggregateTypes": ["MAXIMUM"],
        "resolution": "1m",
        "startDate": datetime.fromtimestamp(m0 - 60, tz=timezone.utc),
        "endDate": datetime.fromtimestamp(m1 + 60, tz=timezone.utc),
        "maxResults": 1,
    }

    # Aggregates follow ingest asynchronously: poll an unpaged read until both buckets exist.
    deadline = time.monotonic() + 180.0
    while True:
        whole = sw.get_asset_property_aggregates(**{**query, "maxResults": 10})
        if len(whole["aggregatedValues"]) == 2:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"two minute buckets never appeared in 180 s: {whole!r}")
        time.sleep(2)

    first = sw.get_asset_property_aggregates(**query)
    assert first.get("nextToken"), f"a 1-result page of 2 buckets carried no nextToken: {first!r}"
    # A bucket is stamped with the end of its minute.
    assert int(first["aggregatedValues"][0]["timestamp"].timestamp()) == m0 + 60, (
        f"first page bucket {first['aggregatedValues']!r}, expected the minute ending {m0 + 60}"
    )

    issued = first["nextToken"]
    assert issued != FORGED_TOKEN, "the service issued the forged token itself"
    got = _refusal(lambda: sw.get_asset_property_aggregates(**query, nextToken=FORGED_TOKEN))
    assert got == ("InvalidRequestException", EXPECTED_MESSAGE), (
        f"a forged nextToken was answered with {got!r}"
    )

    second = sw.get_asset_property_aggregates(**query, nextToken=issued)
    buckets = [(int(a["timestamp"].timestamp()), a["value"]["maximum"])
               for a in second["aggregatedValues"]]
    assert buckets == [(m1 + 60, 9.5)], (
        f"the issued token's page held {buckets!r}, expected [({m1 + 60}, 9.5)]"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
