"""get-asset-property-aggregates-rejects-an-unissued-next-token."""
from __future__ import annotations

import re
import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-asset-property-aggregates-rejects-an-unissued-next-token"
GROUP = "pagination"
SERVICES = ["iotsitewise"]
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

_UNISSUED = "bm90LWEtcGFnZS10b2tlbi1mcm9tLXNpdGV3aXNl"
_TOTALS = (12.0, 34.0)


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises AssertionError instead."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _until(read, done, what: str, ctx, cap_s: float = 240.0):
    """Poll ``read()`` until ``done(value)``; raise naming ``what`` once the time is spent."""
    left = ctx.time_left()
    budget = cap_s if left is None else max(5.0, min(cap_s, left - 60.0))
    deadline = time.monotonic() + budget
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget:.0f}s; last read {value!r}")
        time.sleep(2)


def _remove(delete, describe, wait_s: float):
    """Delete, then poll ``describe`` until ResourceNotFoundException; other errors raise.

    ``wait_s`` keeps the asset's and the model's waits together inside the cleanup budget.
    """

    def undo() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        deadline = time.monotonic() + wait_s
        while True:
            try:
                describe()
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            if time.monotonic() > deadline:
                raise AssertionError(f"resource still describable {wait_s:.0f}s after its delete")
            time.sleep(2)

    return undo


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetAssetPropertyAggregates resumes only from a nextToken it issued: its own token reaches
    the second bucket, while a token it never issued is refused with InvalidRequestException.
    """
    sw = ctx.client("iotsitewise")

    model_id = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-aggtok-model-"),
        assetModelDescription="sim2real aggregate token",
        assetModelProperties=[
            {"name": "Energy", "dataType": "DOUBLE", "unit": "kWh", "type": {"measurement": {}}}
        ],
        tags={"sim2real": CHECK},
    )["assetModelId"]
    ctx.on_cleanup(_remove(
        lambda: sw.delete_asset_model(assetModelId=model_id),
        lambda: sw.describe_asset_model(assetModelId=model_id),
        wait_s=20,
    ))
    assert _UUID.match(model_id), f"CreateAssetModel returned assetModelId {model_id!r}, not a UUID"
    state = _until(
        lambda: sw.describe_asset_model(assetModelId=model_id)["assetModelStatus"]["state"],
        lambda s: s in ("ACTIVE", "FAILED"), "asset model settled", ctx,
    )
    assert state == "ACTIVE", f"asset model settled in {state!r}, expected ACTIVE"

    asset_id = sw.create_asset(
        assetName=ctx.unique_name("sim2real-aggtok-asset-"),
        assetModelId=model_id,
        tags={"sim2real": CHECK},
    )["assetId"]
    ctx.on_cleanup(_remove(
        lambda: sw.delete_asset(assetId=asset_id),
        lambda: sw.describe_asset(assetId=asset_id),
        wait_s=30,
    ))
    assert _UUID.match(asset_id), f"CreateAsset returned assetId {asset_id!r}, not a UUID"
    asset = _until(
        lambda: sw.describe_asset(assetId=asset_id),
        lambda a: a["assetStatus"]["state"] in ("ACTIVE", "FAILED"), "asset settled", ctx,
    )
    assert asset["assetStatus"]["state"] == "ACTIVE", f"asset settled in {asset['assetStatus']!r}"
    prop_id = asset["assetProperties"][0]["id"]
    assert _UUID.match(prop_id), f"DescribeAsset returned property id {prop_id!r}, not a UUID"

    minute = (int(time.time()) // 60) * 60 - 240
    put = sw.batch_put_asset_property_value(entries=[{
        "entryId": "energy", "assetId": asset_id, "propertyId": prop_id,
        "propertyValues": [
            {
                "value": {"doubleValue": total},
                "timestamp": {"timeInSeconds": minute + 60 * i + 20, "offsetInNanos": 0},
                "quality": "GOOD",
            }
            for i, total in enumerate(_TOTALS)
        ],
    }])
    assert put["errorEntries"] == [], f"the write was refused: {put['errorEntries']!r}"

    query = {
        "assetId": asset_id,
        "propertyId": prop_id,
        "aggregateTypes": ["SUM"],
        "resolution": "1m",
        "startDate": datetime.fromtimestamp(minute - 60, tz=timezone.utc),
        "endDate": datetime.fromtimestamp(minute + 180, tz=timezone.utc),
    }
    _until(
        lambda: sw.get_asset_property_aggregates(**query)["aggregatedValues"],
        lambda a: [x["value"].get("sum") for x in a] == list(_TOTALS),
        "both minute buckets aggregated", ctx,
    )

    first = sw.get_asset_property_aggregates(**query, maxResults=1)
    assert [x["value"]["sum"] for x in first["aggregatedValues"]] == [_TOTALS[0]], (
        f"the first one-result page held {first['aggregatedValues']!r}"
    )
    issued = first.get("nextToken")
    assert isinstance(issued, str) and issued and issued != _UNISSUED, (
        f"a one-result page of two buckets handed back nextToken {issued!r}"
    )

    got = _refusal(lambda: sw.get_asset_property_aggregates(
        **query, maxResults=1, nextToken=_UNISSUED))
    assert got == ("InvalidRequestException", "Invalid next token provided"), f"an unissued nextToken gave {got!r}"

    second = sw.get_asset_property_aggregates(**query, maxResults=1, nextToken=issued)
    assert [x["value"]["sum"] for x in second["aggregatedValues"]] == [_TOTALS[1]], (
        f"the issued token's page held {second['aggregatedValues']!r}, expected the second bucket"
    )
    assert not second.get("nextToken"), "the last page still handed back a nextToken"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
