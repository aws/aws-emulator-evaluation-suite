"""get-asset-property-aggregates-pages-minute-buckets-in-requested-time-order."""
from __future__ import annotations

import re
import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-asset-property-aggregates-pages-minute-buckets-in-requested-time-order"
GROUP = "pagination"
SERVICES = ["iotsitewise"]
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

# Two readings per minute bucket, so each bucket's average is known in advance.
_READINGS = {0: (1.0, 3.0), 1: (10.0, 20.0), 2: (100.0, 300.0)}
_AVERAGES = {0: 2.0, 1: 15.0, 2: 200.0}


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


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetAssetPropertyAggregates returns the minute buckets of values just written in the
    requested timeOrdering, ascending by default, and one-result pages walked by nextToken
    yield exactly those buckets in that order.
    """
    sw = ctx.client("iotsitewise")

    model_id = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-agg-model-"),
        assetModelDescription="sim2real aggregate ordering",
        assetModelProperties=[
            {"name": "Pressure", "dataType": "DOUBLE", "unit": "kPa", "type": {"measurement": {}}}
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
        assetName=ctx.unique_name("sim2real-agg-asset-"),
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

    first_minute = (int(time.time()) // 60) * 60 - 300
    bucket_start = {i: first_minute + 60 * i for i in _READINGS}
    # Latest bucket first, so the stored order cannot simply mirror the submission order.
    values = [
        {
            "value": {"doubleValue": v},
            "timestamp": {"timeInSeconds": bucket_start[i] + 10 + 20 * n, "offsetInNanos": 0},
            "quality": "GOOD",
        }
        for i in sorted(_READINGS, reverse=True)
        for n, v in enumerate(_READINGS[i])
    ]
    put = sw.batch_put_asset_property_value(entries=[{
        "entryId": "pressure", "assetId": asset_id, "propertyId": prop_id,
        "propertyValues": values,
    }])
    assert put["errorEntries"] == [], f"the write was refused: {put['errorEntries']!r}"

    window = {
        "assetId": asset_id,
        "propertyId": prop_id,
        "aggregateTypes": ["AVERAGE", "COUNT"],
        "resolution": "1m",
        "startDate": datetime.fromtimestamp(first_minute - 60, tz=timezone.utc),
        "endDate": datetime.fromtimestamp(first_minute + 240, tz=timezone.utc),
    }

    def counted(resp) -> bool:
        got = resp["aggregatedValues"]
        return len(got) == 3 and all(a["value"].get("count") == 2.0 for a in got)

    default = _until(lambda: sw.get_asset_property_aggregates(**window), counted,
                     "three minute buckets each counting two readings", ctx)

    def bucket_of(agg) -> int:
        """The written bucket an aggregate stands for; a minute bucket is stamped at its end."""
        ts = int(agg["timestamp"].timestamp())
        hits = [i for i, s in bucket_start.items() if ts == s + 60]
        assert len(hits) == 1, (
            f"aggregate stamped {ts} is no written bucket's end "
            f"{sorted(s + 60 for s in bucket_start.values())!r}"
        )
        return hits[0]

    ascending = [bucket_of(a) for a in default["aggregatedValues"]]
    assert ascending == [0, 1, 2], f"default ordering gave buckets {ascending!r}, expected [0, 1, 2]"
    averages = [a["value"]["average"] for a in default["aggregatedValues"]]
    assert averages == [_AVERAGES[i] for i in (0, 1, 2)], f"bucket averages were {averages!r}"

    pages, token = [], None
    while True:
        extra = {"nextToken": token} if token else {}
        page = sw.get_asset_property_aggregates(
            **window, timeOrdering="DESCENDING", maxResults=1, **extra)
        pages.append(page["aggregatedValues"])
        token = page.get("nextToken")
        if not token:
            break
        assert len(pages) <= 6, f"paging did not end after {len(pages)} pages: {pages!r}"
    assert all(len(p) <= 1 for p in pages), f"a maxResults=1 page held more: {pages!r}"
    walked = [a for p in pages for a in p]
    descending = [bucket_of(a) for a in walked]
    assert descending == [2, 1, 0], f"DESCENDING pages gave buckets {descending!r}, expected [2, 1, 0]"
    paged_avgs = [a["value"]["average"] for a in walked]
    assert paged_avgs == [_AVERAGES[i] for i in (2, 1, 0)], f"paged averages were {paged_avgs!r}"
    assert [a["timestamp"] for a in walked] == [
        a["timestamp"] for a in reversed(default["aggregatedValues"])
    ], "DESCENDING pages do not carry the ascending buckets' timestamps in reverse"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
