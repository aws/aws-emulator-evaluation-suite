"""execute-query-raw-time-series-returns-ingested-points-in-timestamp-order."""
from __future__ import annotations

import datetime
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "execute-query-raw-time-series-returns-ingested-points-in-timestamp-order"
GROUP = "data-plane"
SERVICES = ["iotsitewise"]

_SAMPLES = [3.5, -1.25, 8.0, 0.5]


def _wait_for(read, accept, what, budget_s=180.0):
    """Poll ``read`` until ``accept``; on timeout raise naming ``what`` and the last value."""
    stop = time.monotonic() + budget_s
    while True:
        value = read()
        if accept(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{what} not seen in {budget_s}s; last {value!r}")
        time.sleep(2)


def _purge_asset(sw, asset_id):
    """DeleteAsset and wait until DescribeAsset answers not-found."""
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
    raise AssertionError("asset still present 50s after DeleteAsset")


def _purge_model(sw, model_id):
    try:
        sw.delete_asset_model(assetModelId=model_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _stamp(epoch_s):
    return datetime.datetime.fromtimestamp(epoch_s, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S.000")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Points written with BatchPutAssetPropertyValue are returned by an ExecuteQuery over
    raw_time_series with their timestamps and values, ordered by ORDER BY event_timestamp.

    Reference: https://docs.aws.amazon.com/iot-sitewise/latest/userguide/sql.html
    """
    sw = ctx.client("iotsitewise")
    model_id = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-rts-model-"),
        assetModelProperties=[{"name": "Torque", "dataType": "DOUBLE", "type": {"measurement": {}}}],
        tags={"sim2real": CHECK},
    )["assetModelId"]
    ctx.on_cleanup(lambda mid=model_id: _purge_model(sw, mid))
    state = _wait_for(
        lambda: sw.describe_asset_model(assetModelId=model_id)["assetModelStatus"]["state"],
        lambda s: s in ("ACTIVE", "FAILED"),
        "asset model terminal state",
    )
    assert state == "ACTIVE", f"asset model settled {state!r}, expected 'ACTIVE'"
    asset_id = sw.create_asset(
        assetName=ctx.unique_name("sim2real-rts-asset-"), assetModelId=model_id, tags={"sim2real": CHECK}
    )["assetId"]
    ctx.on_cleanup(lambda aid=asset_id: _purge_asset(sw, aid))
    asset = _wait_for(
        lambda: sw.describe_asset(assetId=asset_id),
        lambda a: a["assetStatus"]["state"] in ("ACTIVE", "FAILED"),
        "asset terminal state",
    )
    assert asset["assetStatus"]["state"] == "ACTIVE", f"asset settled {asset['assetStatus']!r}"
    prop_id = asset["assetProperties"][0]["id"]

    # Written newest-first so the asserted order comes from ORDER BY, not from write order.
    first_s = int(time.time()) - 300
    points = [(first_s + 7 * i, v) for i, v in enumerate(_SAMPLES)]
    put = sw.batch_put_asset_property_value(entries=[{
        "entryId": "torque", "assetId": asset_id, "propertyId": prop_id,
        "propertyValues": [
            {"value": {"doubleValue": v}, "timestamp": {"timeInSeconds": t}, "quality": "GOOD"}
            for t, v in reversed(points)
        ],
    }])
    assert put["errorEntries"] == [], f"BatchPutAssetPropertyValue refused entries {put['errorEntries']!r}"

    statement = (
        "SELECT r.event_timestamp, r.double_value FROM raw_time_series r "
        f"WHERE r.asset_id = '{asset_id}' AND r.property_id = '{prop_id}' "
        "ORDER BY r.event_timestamp ASC"
    )
    result = _wait_for(
        lambda: sw.execute_query(queryStatement=statement),
        lambda r: len(r["rows"]) >= len(points),
        "all ingested points in raw_time_series",
    )
    got = [(r["data"][0]["scalarValue"], float(r["data"][1]["scalarValue"])) for r in result["rows"]]
    want = [(_stamp(t), v) for t, v in points]
    assert got == want, f"raw_time_series returned {got!r}, expected {want!r}"
    columns = [(c["name"], c["type"]["scalarType"]) for c in result["columns"]]
    assert columns == [("event_timestamp", "TIMESTAMP"), ("double_value", "DOUBLE")], (
        f"result columns were {columns!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
