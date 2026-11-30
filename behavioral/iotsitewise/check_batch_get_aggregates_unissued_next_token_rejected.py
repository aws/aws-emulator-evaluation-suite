"""batch-get-aggregates-unissued-next-token-rejected."""
from __future__ import annotations

import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-aggregates-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["iotsitewise"]


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _settle(read, done, budget_s: float, what: str):
    """Re-read until ``done(value)`` holds; fail naming ``what`` and the last value."""
    deadline = time.monotonic() + budget_s
    value = read()
    while not done(value):
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s}s; last read {value!r}")
        time.sleep(2)
        value = read()
    return value


def _gone(read, not_found: str, budget_s: float, what: str) -> None:
    """Poll ``read`` until it raises ``not_found``."""
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == not_found:
                return
            raise
        time.sleep(2)
    raise AssertionError(f"{what} still readable {budget_s}s after its delete")


def _delete_asset(sw, asset_id: str) -> None:
    try:
        sw.delete_asset(assetId=asset_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    _gone(lambda: sw.describe_asset(assetId=asset_id), "ResourceNotFoundException", 25, "asset")


def _delete_model(sw, model_id: str) -> None:
    # DeleteAssetModel needs ACTIVE or FAILED, so wait out any propagation first.
    _settle(lambda: sw.describe_asset_model(assetModelId=model_id)["assetModelStatus"]["state"],
            lambda s: s in ("ACTIVE", "FAILED"), 20, "model settled before delete")
    try:
        sw.delete_asset_model(assetModelId=model_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    _gone(lambda: sw.describe_asset_model(assetModelId=model_id), "ResourceNotFoundException",
          25, "asset model")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """BatchGetAssetPropertyAggregates refuses a nextToken it never issued for the request, while the
    same entries without it return the minute's average of the ingested readings.
    """
    sw = ctx.client("iotsitewise")

    model = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-agg-model-"),
        assetModelProperties=[{"name": "Pressure", "dataType": "DOUBLE", "type": {"measurement": {}}}],
        tags={"sim2real": CHECK},
    )
    model_id = model["assetModelId"]
    ctx.on_cleanup(lambda mid=model_id: _delete_model(sw, mid))
    described = _settle(lambda: sw.describe_asset_model(assetModelId=model_id),
                        lambda d: d["assetModelStatus"]["state"] in ("ACTIVE", "FAILED"), 180,
                        "model ACTIVE")
    assert described["assetModelStatus"]["state"] == "ACTIVE", (
        f"asset model settled in {described['assetModelStatus']!r}"
    )
    prop_id = described["assetModelProperties"][0]["id"]

    asset = sw.create_asset(assetName=ctx.unique_name("sim2real-agg-asset-"), assetModelId=model_id,
                            tags={"sim2real": CHECK})
    asset_id = asset["assetId"]
    ctx.on_cleanup(lambda aid=asset_id: _delete_asset(sw, aid))
    state = _settle(lambda: sw.describe_asset(assetId=asset_id)["assetStatus"]["state"],
                    lambda s: s in ("ACTIVE", "FAILED"), 180, "asset ACTIVE")
    assert state == "ACTIVE", f"asset settled in {state!r}"

    minute = (int(time.time()) // 60 - 10) * 60
    readings = [(minute + 5, 2.0), (minute + 25, 4.0), (minute + 45, 9.0)]
    put = sw.batch_put_asset_property_value(entries=[{
        "entryId": "pressure",
        "assetId": asset_id,
        "propertyId": prop_id,
        "propertyValues": [
            {"value": {"doubleValue": v}, "timestamp": {"timeInSeconds": t}, "quality": "GOOD"}
            for t, v in readings
        ],
    }])
    assert put["errorEntries"] == [], f"ingest refused entries: {put['errorEntries']!r}"

    entry = {
        "entryId": "avg",
        "assetId": asset_id,
        "propertyId": prop_id,
        "aggregateTypes": ["AVERAGE", "COUNT"],
        "resolution": "1m",
        "startDate": datetime.fromtimestamp(minute, tz=timezone.utc),
        "endDate": datetime.fromtimestamp(minute + 60, tz=timezone.utc),
        "qualities": ["GOOD"],
    }

    def _aggregates():
        out = sw.batch_get_asset_property_aggregates(entries=[entry], maxResults=10)
        assert out["errorEntries"] == [], f"aggregate entry failed: {out['errorEntries']!r}"
        return out

    control = _settle(
        _aggregates,
        lambda o: o["successEntries"] and o["successEntries"][0]["aggregatedValues"]
        and o["successEntries"][0]["aggregatedValues"][0]["value"].get("count") == 3.0,
        240, "a computed one-minute aggregate over the three readings")
    bucket = control["successEntries"][0]["aggregatedValues"][0]
    assert abs(bucket["value"]["average"] - 5.0) < 1e-9, (
        f"average of 2, 4 and 9 came back {bucket['value']!r}"
    )

    forged = "c3RhcnQtYWZ0ZXItYnVja2V0LTA="
    code, message = _refusal(
        lambda: sw.batch_get_asset_property_aggregates(entries=[entry], maxResults=10,
                                                       nextToken=forged)
    )
    assert (code, message) == ("InvalidRequestException", "Invalid next token provided"), (
        f"an unissued nextToken was answered {code!r} with message {message!r}"
    )

    again = _aggregates()
    values = again["successEntries"][0]["aggregatedValues"]
    assert [v["value"] for v in values] == [bucket["value"]], (
        f"the request without a token no longer returns the same bucket: {values!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
