"""value-history-unissued-next-token-rejected."""
from __future__ import annotations

import base64
import re
import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "value-history-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["iotsitewise"]
_UUID = re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")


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


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises with what it returned."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call returned {result!r}")


def _settle(read, ready, label: str, budget_s: float = 240.0):
    deadline = time.monotonic() + budget_s
    while True:
        seen = read()
        if ready(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{label}: not reached in {budget_s:.0f}s, last saw {seen!r}")
        time.sleep(2)


def _drop_asset(sw, asset_id: str) -> None:
    sw.delete_asset(assetId=asset_id)

    def absent():
        try:
            sw.describe_asset(assetId=asset_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        return False

    _settle(absent, bool, "asset removal")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """GetAssetPropertyValueHistory refuses a well-formed nextToken it never issued, while the
    token it did issue for the same read keeps resuming at the next point.
    """
    sw = ctx.client("iotsitewise")
    model_id = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-tok-model-"),
        assetModelProperties=[
            {"name": "Pressure", "dataType": "DOUBLE", "type": {"measurement": {}}}
        ],
        tags={"sim2real": CHECK},
    )["assetModelId"]
    ctx.on_cleanup(_teardown(lambda: sw.delete_asset_model(assetModelId=model_id),
                             "ResourceNotFoundException"))
    assert _UUID.fullmatch(model_id), f"the new asset model id {model_id!r} is not a UUID"
    model = _settle(lambda: sw.describe_asset_model(assetModelId=model_id),
                    lambda m: m["assetModelStatus"]["state"] == "ACTIVE", "model ACTIVE")
    prop_id = model["assetModelProperties"][0]["id"]
    assert _UUID.fullmatch(prop_id), f"the measurement id {prop_id!r} is not a UUID"

    asset_id = sw.create_asset(
        assetName=ctx.unique_name("sim2real-tok-asset-"), assetModelId=model_id,
        tags={"sim2real": CHECK},
    )["assetId"]
    ctx.on_cleanup(_teardown(lambda: _drop_asset(sw, asset_id), "ResourceNotFoundException"))
    assert _UUID.fullmatch(asset_id), f"the new asset id {asset_id!r} is not a UUID"
    _settle(lambda: sw.describe_asset(assetId=asset_id)["assetStatus"],
            lambda st: st["state"] == "ACTIVE", "asset ACTIVE")

    t0 = int(time.time()) - 900
    points = [(t0 + 10 * i, 40.0 + i) for i in range(3)]
    put = sw.batch_put_asset_property_value(entries=[{
        "entryId": "pressure",
        "assetId": asset_id,
        "propertyId": prop_id,
        "propertyValues": [
            {"value": {"doubleValue": v}, "timestamp": {"timeInSeconds": t, "offsetInNanos": 0},
             "quality": "GOOD"}
            for t, v in points
        ],
    }])
    assert put["errorEntries"] == [], f"ingestion refused entries: {put['errorEntries']!r}"

    window = {
        "assetId": asset_id,
        "propertyId": prop_id,
        "startDate": datetime.fromtimestamp(t0 - 60, tz=timezone.utc),
        "endDate": datetime.fromtimestamp(t0 + 60, tz=timezone.utc),
        "maxResults": 1,
    }
    _settle(lambda: sw.get_asset_property_value_history(**dict(window, maxResults=10)),
            lambda r: len(r["assetPropertyValueHistory"]) == len(points), "all points readable")

    head = sw.get_asset_property_value_history(**window)
    issued = head.get("nextToken")
    assert issued, f"a first page of 1 out of 3 points carried no nextToken: {head!r}"

    forged = base64.b64encode(f"resume-after-{t0}".encode()).decode()
    assert forged != issued, "the fabricated token collided with the issued one"
    got = _refusal(lambda: sw.get_asset_property_value_history(**window, nextToken=forged))
    assert got == ("InvalidRequestException", "Invalid next token provided"), (
        f"an unissued nextToken was answered with {got!r}"
    )

    resumed = sw.get_asset_property_value_history(**window, nextToken=issued)
    after = [(v["timestamp"]["timeInSeconds"], v["value"]["doubleValue"])
             for v in resumed["assetPropertyValueHistory"]]
    assert after == [points[1]], (
        f"the issued token resumed at {after!r} after the refusal, expected {[points[1]]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
