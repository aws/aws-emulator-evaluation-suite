"""batch-get-asset-property-aggregates-pages-each-entry-in-its-own-time-order."""
from __future__ import annotations

import re
import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-asset-property-aggregates-pages-each-entry-in-its-own-time-order"
GROUP = "pagination"
SERVICES = ["iotsitewise"]
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

# Per minute bucket: the readings written and the maximum they must aggregate to.
_BUCKETS = {0: (4.0, 8.0), 1: (40.0, 80.0), 2: (400.0, 800.0)}
_MAXIMA = {0: 8.0, 1: 80.0, 2: 800.0}
_PAGE = 2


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


def _walk(sw, entries, max_results: int):
    """Every page of one batch query: a list of (successEntries, skippedEntries) per page."""
    pages, token = [], None
    while True:
        extra = {"nextToken": token} if token else {}
        resp = sw.batch_get_asset_property_aggregates(
            entries=entries, maxResults=max_results, **extra)
        assert resp["errorEntries"] == [], f"entries were refused: {resp['errorEntries']!r}"
        pages.append((resp["successEntries"], resp["skippedEntries"]))
        token = resp.get("nextToken")
        if not token:
            return pages
        assert len(pages) <= 10, f"paging did not end after {len(pages)} pages"


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """BatchGetAssetPropertyAggregates walks small pages by nextToken, serving every bucket once
    in each entry's own timeOrdering, ASCENDING and DESCENDING over one window; an entry finished
    on an earlier page is then reported skipped with completionStatus SUCCESS, never served again.
    """
    sw = ctx.client("iotsitewise")

    model_id = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-bagg-model-"),
        assetModelDescription="sim2real batch aggregate paging",
        assetModelProperties=[
            {"name": "Vibration", "dataType": "DOUBLE", "unit": "mm/s",
             "type": {"measurement": {}}}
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
        assetName=ctx.unique_name("sim2real-bagg-asset-"),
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

    first_minute = (int(time.time()) // 60) * 60 - 360
    starts = {i: first_minute + 60 * i for i in _BUCKETS}
    readings = [
        {
            "value": {"doubleValue": v},
            "timestamp": {"timeInSeconds": starts[i] + 15 + 25 * n, "offsetInNanos": 0},
            "quality": "GOOD",
        }
        for i in (1, 2, 0)
        for n, v in enumerate(_BUCKETS[i])
    ]
    put = sw.batch_put_asset_property_value(entries=[{
        "entryId": "vibration", "assetId": asset_id, "propertyId": prop_id,
        "propertyValues": readings,
    }])
    assert put["errorEntries"] == [], f"the write was refused: {put['errorEntries']!r}"

    span = {
        "assetId": asset_id,
        "propertyId": prop_id,
        "aggregateTypes": ["MAXIMUM", "COUNT"],
        "resolution": "1m",
        "startDate": datetime.fromtimestamp(first_minute - 60, tz=timezone.utc),
        "endDate": datetime.fromtimestamp(first_minute + 240, tz=timezone.utc),
    }
    entries = [
        {"entryId": "rising", **span, "timeOrdering": "ASCENDING"},
        {"entryId": "falling", **span, "timeOrdering": "DESCENDING"},
        # Only the latest bucket: this entry finishes before the two full-window entries do.
        {"entryId": "latest", **span, "timeOrdering": "DESCENDING",
         "startDate": datetime.fromtimestamp(starts[2], tz=timezone.utc)},
    ]

    def complete(pages) -> bool:
        got = [a for ok, _ in pages for e in ok if e["entryId"] == "rising"
               for a in e["aggregatedValues"]]
        return len(got) == 3 and all(a["value"].get("count") == 2.0 for a in got)

    _until(lambda: _walk(sw, entries[:1], 100), complete,
           "three minute buckets each counting two readings", ctx)

    pages = _walk(sw, entries, _PAGE)
    served: dict[str, list] = {"rising": [], "falling": [], "latest": []}
    finished: set[str] = set()
    for n, (ok, skipped) in enumerate(pages):
        on_page = sum(len(e["aggregatedValues"]) for e in ok)
        assert on_page <= _PAGE, f"page {n} held {on_page} buckets, above maxResults={_PAGE}"
        for e in ok:
            assert e["entryId"] not in finished, (
                f"entry {e['entryId']!r} was served on page {n} after being reported skipped"
            )
            served[e["entryId"]].extend(e["aggregatedValues"])
        for s in skipped:
            assert s["completionStatus"] == "SUCCESS", f"page {n} skipped {s!r}"
            finished.add(s["entryId"])

    def maxima(aggs) -> list:
        return [a["value"]["maximum"] for a in aggs]

    def stamps(aggs) -> list:
        return [int(a["timestamp"].timestamp()) for a in aggs]

    assert maxima(served["rising"]) == [_MAXIMA[i] for i in (0, 1, 2)], (
        f"ASCENDING entry maxima across pages were {maxima(served['rising'])!r}"
    )
    assert maxima(served["falling"]) == [_MAXIMA[i] for i in (2, 1, 0)], (
        f"DESCENDING entry maxima across pages were {maxima(served['falling'])!r}"
    )
    assert stamps(served["falling"]) == stamps(served["rising"])[::-1], (
        f"DESCENDING entry timestamps {stamps(served['falling'])!r} are not the ASCENDING "
        f"entry's {stamps(served['rising'])!r} newest first"
    )
    assert maxima(served["latest"]) == [_MAXIMA[2]], (
        f"the one-bucket entry served maxima {maxima(served['latest'])!r}"
    )
    assert stamps(served["latest"]) == stamps(served["rising"])[-1:], (
        f"the one-bucket entry was stamped {stamps(served['latest'])!r}, not as the latest "
        f"bucket of {stamps(served['rising'])!r}"
    )
    assert "latest" in finished, (
        f"entries reported skipped were {sorted(finished)!r}; the one-bucket entry, finished "
        "before the full-window entries, was never reported skipped"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
