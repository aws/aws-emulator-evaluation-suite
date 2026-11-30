"""batch-history-later-pages-list-a-failed-entry-as-skipped-with-its-error."""
from __future__ import annotations

import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-history-later-pages-list-a-failed-entry-as-skipped-with-its-error"
GROUP = "data-plane"
SERVICES = ["iotsitewise"]

# Well-formed ids that no account can own: SiteWise mints version-4 UUIDs, these are version 0.
_ABSENT_ASSET = "0badc0de-0000-0000-0000-00000000b17e"
_ABSENT_PROPERTY = "0badc0de-0000-0000-0000-00000000f00d"
_READINGS = [101.0, 102.5, 104.0, 105.5]


def _gone_after(read, label: str, budget_s: float = 240.0) -> None:
    """Poll ``read`` until it raises ResourceNotFoundException; raise when it never does."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"{label} still readable {budget_s}s after its delete")
        time.sleep(2)


def _drop_model(sw, model_id: str) -> None:
    try:
        sw.delete_asset_model(assetModelId=model_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    _gone_after(lambda: sw.describe_asset_model(assetModelId=model_id), "asset model")


def _drop_asset(sw, asset_id: str) -> None:
    try:
        sw.delete_asset(assetId=asset_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    _gone_after(lambda: sw.describe_asset(assetId=asset_id), "asset")


def _settled(describe, status_key: str, label: str, budget_s: float = 240.0) -> dict:
    """Poll ``describe`` until its status is ACTIVE; a FAILED status or the budget raises."""
    deadline = time.monotonic() + budget_s
    while True:
        body = describe()
        state = body[status_key]["state"]
        if state == "ACTIVE":
            return body
        if state == "FAILED":
            raise AssertionError(f"{label} settled FAILED: {body[status_key]!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"{label} still {state!r} after {budget_s}s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Paging a history batch one point at a time: the entry that failed on the first page is listed
    in skippedEntries with completionStatus ERROR and its error code on every later page, while the
    served entry's readings arrive page by page, each once and in time order.
    """
    sw = ctx.client("iotsitewise")
    tag = {"sim2real": CHECK}

    model = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-hist-skip-model-"),
        assetModelDescription="sim2real batch history skipped entry",
        assetModelProperties=[{"name": "FlowRate", "dataType": "DOUBLE", "type": {"measurement": {}}}],
        tags=tag,
    )
    model_id = model["assetModelId"]
    ctx.on_cleanup(lambda mid=model_id: _drop_model(sw, mid))
    described = _settled(lambda: sw.describe_asset_model(assetModelId=model_id), "assetModelStatus", "asset model")
    prop_id = next(p["id"] for p in described["assetModelProperties"] if p["name"] == "FlowRate")

    asset = sw.create_asset(
        assetName=ctx.unique_name("sim2real-hist-skip-asset-"),
        assetModelId=model_id,
        assetDescription="sim2real batch history skipped entry",
        tags=tag,
    )
    asset_id = asset["assetId"]
    ctx.on_cleanup(lambda aid=asset_id: _drop_asset(sw, aid))
    _settled(lambda: sw.describe_asset(assetId=asset_id), "assetStatus", "asset")

    base = int(time.time()) - 400
    stamps = [base + 15 * i for i in range(len(_READINGS))]
    put = sw.batch_put_asset_property_value(entries=[{
        "entryId": "seed",
        "assetId": asset_id,
        "propertyId": prop_id,
        "propertyValues": [
            {"value": {"doubleValue": v}, "timestamp": {"timeInSeconds": t}, "quality": "GOOD"}
            for v, t in zip(_READINGS, stamps)
        ],
    }])
    assert put["errorEntries"] == [], f"seeding the readings failed: {put['errorEntries']!r}"

    start = datetime.fromtimestamp(base - 60, tz=timezone.utc)
    end = datetime.fromtimestamp(base + 120, tz=timezone.utc)
    entries = [
        {"entryId": "flow", "assetId": asset_id, "propertyId": prop_id, "startDate": start, "endDate": end},
        {"entryId": "ghost", "assetId": _ABSENT_ASSET, "propertyId": _ABSENT_PROPERTY,
         "startDate": start, "endDate": end},
    ]

    # Wait until every seeded reading is readable before paging through them.
    deadline = time.monotonic() + 120
    while True:
        whole = sw.batch_get_asset_property_value_history(entries=entries[:1])
        seen = [h["value"]["doubleValue"] for s in whole["successEntries"] for h in s["assetPropertyValueHistory"]]
        if len(seen) >= len(_READINGS):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"only {seen!r} of {_READINGS!r} became readable")
        time.sleep(2)

    pages = []
    token = None
    while len(pages) <= len(_READINGS) + 1:
        kwargs = {"entries": entries, "maxResults": 1}
        if token:
            kwargs["nextToken"] = token
        resp = sw.batch_get_asset_property_value_history(**kwargs)
        pages.append(resp)
        token = resp.get("nextToken")
        if not token:
            break
    assert not token, f"paging did not end after {len(pages)} pages of one point each"

    first, later = pages[0], pages[1:]
    first_errors = [(e["entryId"], e["errorCode"], e["errorMessage"]) for e in first["errorEntries"]]
    assert first_errors == [("ghost", "ResourceNotFoundException",
                             f"Property not found (Property Id = {_ABSENT_PROPERTY}, Asset Id = {_ABSENT_ASSET})")], (
        f"first page errorEntries were {first_errors!r}"
    )
    assert first["skippedEntries"] == [], f"first page skipped {first['skippedEntries']!r}"
    assert later, f"one point per page over {len(_READINGS)} readings gave a single page: {first!r}"
    for n, page in enumerate(later, start=2):
        assert page["errorEntries"] == [], f"page {n} repeated errorEntries {page['errorEntries']!r}"
        skipped = [(s["entryId"], s["completionStatus"], s.get("errorInfo", {}).get("errorCode"))
                   for s in page["skippedEntries"]]
        assert skipped == [("ghost", "ERROR", "ResourceNotFoundException")], (
            f"page {n} skippedEntries were {skipped!r}, expected the failed entry with ERROR"
        )
        stamp = page["skippedEntries"][0]["errorInfo"].get("errorTimestamp")
        assert isinstance(stamp, datetime), f"page {n} errorInfo carried no errorTimestamp: {stamp!r}"

    readings = [h["value"]["doubleValue"] for p in pages for s in p["successEntries"]
                if s["entryId"] == "flow" for h in s["assetPropertyValueHistory"]]
    times = [h["timestamp"]["timeInSeconds"] for p in pages for s in p["successEntries"]
             if s["entryId"] == "flow" for h in s["assetPropertyValueHistory"]]
    assert readings == _READINGS, f"readings across pages were {readings!r}, expected {_READINGS!r}"
    assert times == stamps, f"timestamps across pages were {times!r}, expected {stamps!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
