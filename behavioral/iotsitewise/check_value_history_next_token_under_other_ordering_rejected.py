"""value-history-next-token-under-other-ordering-rejected."""
from __future__ import annotations

import re
import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "value-history-next-token-under-other-ordering-rejected"
GROUP = "pagination"
SERVICES = ["iotsitewise"]
_UUID_RE = re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _denial(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; returning normally is itself a failure."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but answered {out!r}")


def _until(probe, ok, about: str, limit_s: float = 240.0):
    stop = time.monotonic() + limit_s
    while True:
        got = probe()
        if ok(got):
            return got
        if time.monotonic() > stop:
            raise AssertionError(f"waited {limit_s:.0f}s for {about}; last answer {got!r}")
        time.sleep(2)


def _remove_asset(sw, asset_id: str) -> None:
    sw.delete_asset(assetId=asset_id)

    def gone():
        try:
            sw.describe_asset(assetId=asset_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        return False

    _until(gone, bool, "the asset to be deleted")


def _points(resp) -> list[tuple[int, float]]:
    return [(v["timestamp"]["timeInSeconds"], v["value"]["doubleValue"])
            for v in resp["assetPropertyValueHistory"]]


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A GetAssetPropertyValueHistory nextToken is bound to the read that issued it: replayed with
    the opposite timeOrdering it is refused, and the same token under its own ordering resumes.
    """
    sw = ctx.client("iotsitewise")
    model_id = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-order-model-"),
        assetModelProperties=[
            {"name": "Humidity", "dataType": "DOUBLE", "type": {"measurement": {}}}
        ],
        tags={"sim2real": CHECK},
    )["assetModelId"]
    ctx.on_cleanup(_teardown(lambda: sw.delete_asset_model(assetModelId=model_id),
                             "ResourceNotFoundException"))
    assert _UUID_RE.fullmatch(model_id), f"CreateAssetModel answered id {model_id!r}, not a UUID"
    described = _until(lambda: sw.describe_asset_model(assetModelId=model_id),
                       lambda m: m["assetModelStatus"]["state"] == "ACTIVE",
                       "the asset model to become ACTIVE")
    prop_id = described["assetModelProperties"][0]["id"]
    assert _UUID_RE.fullmatch(prop_id), f"the Humidity property id {prop_id!r} is not a UUID"

    asset_id = sw.create_asset(
        assetName=ctx.unique_name("sim2real-order-asset-"), assetModelId=model_id,
        tags={"sim2real": CHECK},
    )["assetId"]
    ctx.on_cleanup(_teardown(lambda: _remove_asset(sw, asset_id), "ResourceNotFoundException"))
    assert _UUID_RE.fullmatch(asset_id), f"CreateAsset answered id {asset_id!r}, not a UUID"
    _until(lambda: sw.describe_asset(assetId=asset_id)["assetStatus"],
           lambda st: st["state"] == "ACTIVE", "the asset to become ACTIVE")

    origin = int(time.time()) - 1200
    series = [(origin + 15 * i, 55.5 + 2 * i) for i in range(3)]
    put = sw.batch_put_asset_property_value(entries=[{
        "entryId": "humidity",
        "assetId": asset_id,
        "propertyId": prop_id,
        "propertyValues": [
            {"value": {"doubleValue": v}, "timestamp": {"timeInSeconds": t, "offsetInNanos": 0},
             "quality": "GOOD"}
            for t, v in series
        ],
    }])
    assert put["errorEntries"] == [], f"ingestion refused entries: {put['errorEntries']!r}"

    span = {
        "assetId": asset_id,
        "propertyId": prop_id,
        "startDate": datetime.fromtimestamp(origin - 60, tz=timezone.utc),
        "endDate": datetime.fromtimestamp(origin + 120, tz=timezone.utc),
        "maxResults": 1,
    }
    _until(lambda: _points(sw.get_asset_property_value_history(**dict(span, maxResults=10))),
           lambda pts: len(pts) == len(series), "every ingested point to be readable")

    first = sw.get_asset_property_value_history(**span, timeOrdering="ASCENDING")
    assert _points(first) == [series[0]], (
        f"the first ascending page held {_points(first)!r}, expected {[series[0]]!r}"
    )
    token = first.get("nextToken")
    assert token, f"a one-point page of three carried no nextToken: {first!r}"

    got = _denial(lambda: sw.get_asset_property_value_history(
        **span, timeOrdering="DESCENDING", nextToken=token))
    assert got == ("InvalidRequestException",
                   "The provided next token does not match query filtering parameters"), (
        f"an ascending-read token replayed under DESCENDING was answered with {got!r}"
    )

    resumed = sw.get_asset_property_value_history(**span, timeOrdering="ASCENDING",
                                                 nextToken=token)
    assert _points(resumed) == [series[1]], (
        f"the token under its own ordering resumed at {_points(resumed)!r}, "
        f"expected {[series[1]]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
