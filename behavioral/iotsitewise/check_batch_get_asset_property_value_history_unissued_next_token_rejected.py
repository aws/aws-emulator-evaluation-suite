"""batch-get-asset-property-value-history-unissued-next-token-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-asset-property-value-history-unissued-next-token-rejected"
GROUP = "data-plane"
SERVICES = ["iotsitewise"]

_UNISSUED = "bm90LWEtdG9rZW4tZnJvbS1zaXRld2lzZQ=="


def _poll(read, accept, what, budget_s=180.0):
    """Read until ``accept`` passes; raise naming ``what`` with the last read."""
    stop = time.monotonic() + budget_s
    while True:
        value = read()
        if accept(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{what} not reached in {budget_s}s; last {value!r}")
        time.sleep(2)


def _rejection(call):
    """The (code, message) of a refused ``call``; an accepted call raises."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, got a response {reply!r}")


def _retire_asset(sw, asset_id):
    """Delete the asset and wait for not-found before its model is deleted."""
    try:
        sw.delete_asset(assetId=asset_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    stop = time.monotonic() + 50
    while time.monotonic() < stop:
        try:
            sw.describe_asset(assetId=asset_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(1)
    raise AssertionError("asset remained 50s after DeleteAsset")


def _retire_model(sw, model_id):
    try:
        sw.delete_asset_model(assetModelId=model_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _points(page):
    return [p["value"]["integerValue"] for e in page["successEntries"] for p in e["assetPropertyValueHistory"]]


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """BatchGetAssetPropertyValueHistory refuses a nextToken it never issued, while the token
    it issued for the same entry resumes the history at the next point.

    Reference: https://docs.aws.amazon.com/iot-sitewise/latest/APIReference/API_BatchGetAssetPropertyValueHistory.html
    """
    sw = ctx.client("iotsitewise")
    model_id = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-htok-model-"),
        assetModelProperties=[{"name": "Count", "dataType": "INTEGER", "type": {"measurement": {}}}],
        tags={"sim2real": CHECK},
    )["assetModelId"]
    ctx.on_cleanup(lambda mid=model_id: _retire_model(sw, mid))
    state = _poll(
        lambda: sw.describe_asset_model(assetModelId=model_id)["assetModelStatus"]["state"],
        lambda s: s in ("ACTIVE", "FAILED"),
        "asset model terminal state",
    )
    assert state == "ACTIVE", f"asset model settled {state!r}, expected 'ACTIVE'"
    asset_id = sw.create_asset(
        assetName=ctx.unique_name("sim2real-htok-asset-"), assetModelId=model_id, tags={"sim2real": CHECK}
    )["assetId"]
    ctx.on_cleanup(lambda aid=asset_id: _retire_asset(sw, aid))
    asset = _poll(
        lambda: sw.describe_asset(assetId=asset_id),
        lambda a: a["assetStatus"]["state"] in ("ACTIVE", "FAILED"),
        "asset terminal state",
    )
    assert asset["assetStatus"]["state"] == "ACTIVE", f"asset settled {asset['assetStatus']!r}"
    prop_id = asset["assetProperties"][0]["id"]

    start = int(time.time()) - 90
    counts = [7, 8, 9]
    put = sw.batch_put_asset_property_value(entries=[{
        "entryId": "counts", "assetId": asset_id, "propertyId": prop_id,
        "propertyValues": [
            {"value": {"integerValue": c}, "timestamp": {"timeInSeconds": start + i}, "quality": "GOOD"}
            for i, c in enumerate(counts)
        ],
    }])
    assert put["errorEntries"] == [], f"BatchPutAssetPropertyValue refused entries {put['errorEntries']!r}"

    entry = {"entryId": "count", "assetId": asset_id, "propertyId": prop_id,
             "startDate": start - 10, "endDate": start + 60}
    _poll(
        lambda: _points(sw.batch_get_asset_property_value_history(entries=[entry])),
        lambda pts: pts == counts,
        "the three counts in the history",
    )
    first = sw.batch_get_asset_property_value_history(entries=[entry], maxResults=1)
    issued = first.get("nextToken")
    assert _points(first) == [7] and issued, (
        f"first one-point page was {_points(first)!r} with nextToken present={bool(issued)}; expected [7], True"
    )

    got = _rejection(
        lambda: sw.batch_get_asset_property_value_history(entries=[entry], maxResults=1, nextToken=_UNISSUED)
    )
    assert got == ("InvalidRequestException", "Invalid next token provided"), (
        f"an unissued nextToken was answered {got!r}"
    )

    resumed = sw.batch_get_asset_property_value_history(entries=[entry], maxResults=1, nextToken=issued)
    assert _points(resumed) == [8], f"the issued token resumed at {_points(resumed)!r}, expected [8]"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
