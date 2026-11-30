"""batch-value-history-pages-cover-every-entry."""
from __future__ import annotations

import re
import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-value-history-pages-cover-every-entry"
GROUP = "pagination"
SERVICES = ["iotsitewise"]
_ID_PATTERN = re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")

_PER_PAGE = 2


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


def _poll(fetch, accept, label: str, within_s: float = 240.0):
    limit = time.monotonic() + within_s
    while True:
        current = fetch()
        if accept(current):
            return current
        if time.monotonic() > limit:
            raise AssertionError(f"{label} not seen within {within_s:.0f}s; last {current!r}")
        time.sleep(2)


def _delete_asset_fully(sw, asset_id: str) -> None:
    sw.delete_asset(assetId=asset_id)

    def not_there():
        try:
            sw.describe_asset(assetId=asset_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        return False

    _poll(not_there, bool, "asset deletion")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """BatchGetAssetPropertyValueHistory pages hold at most maxResults points across all entries,
    and following nextToken to the page without one returns each entry's points once, in order.
    """
    sw = ctx.client("iotsitewise")
    model_id = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-batchpg-model-"),
        assetModelProperties=[
            {"name": "Voltage", "dataType": "DOUBLE", "type": {"measurement": {}}},
            {"name": "Current", "dataType": "DOUBLE", "type": {"measurement": {}}},
        ],
        tags={"sim2real": CHECK},
    )["assetModelId"]
    ctx.on_cleanup(_teardown(lambda: sw.delete_asset_model(assetModelId=model_id),
                             "ResourceNotFoundException"))
    assert _ID_PATTERN.fullmatch(model_id), f"the asset model came back with id {model_id!r}"
    model = _poll(lambda: sw.describe_asset_model(assetModelId=model_id),
                  lambda m: m["assetModelStatus"]["state"] == "ACTIVE", "model ACTIVE")
    prop = {p["name"]: p["id"] for p in model["assetModelProperties"]}
    for name, pid in prop.items():
        assert _ID_PATTERN.fullmatch(pid), f"property {name} came back with id {pid!r}"

    asset_id = sw.create_asset(
        assetName=ctx.unique_name("sim2real-batchpg-asset-"), assetModelId=model_id,
        tags={"sim2real": CHECK},
    )["assetId"]
    ctx.on_cleanup(_teardown(lambda: _delete_asset_fully(sw, asset_id),
                             "ResourceNotFoundException"))
    assert _ID_PATTERN.fullmatch(asset_id), f"the asset came back with id {asset_id!r}"
    _poll(lambda: sw.describe_asset(assetId=asset_id)["assetStatus"],
          lambda st: st["state"] == "ACTIVE", "asset ACTIVE")

    t = int(time.time()) - 1800
    series = {
        "volts": (prop["Voltage"], [(t + 9 * i, 230.0 + i) for i in range(3)]),
        "amps": (prop["Current"], [(t + 9 * i, 4.5 + i) for i in range(3)]),
    }
    put = sw.batch_put_asset_property_value(entries=[
        {"entryId": eid, "assetId": asset_id, "propertyId": pid,
         "propertyValues": [
             {"value": {"doubleValue": v}, "timestamp": {"timeInSeconds": ts, "offsetInNanos": 0},
              "quality": "GOOD"}
             for ts, v in pts
         ]}
        for eid, (pid, pts) in series.items()
    ])
    assert put["errorEntries"] == [], f"ingestion refused entries: {put['errorEntries']!r}"

    lo = datetime.fromtimestamp(t - 60, tz=timezone.utc)
    hi = datetime.fromtimestamp(t + 120, tz=timezone.utc)
    entries = [
        {"entryId": eid, "assetId": asset_id, "propertyId": pid, "startDate": lo, "endDate": hi}
        for eid, (pid, _) in series.items()
    ]
    for eid, (pid, pts) in series.items():
        _poll(lambda pid=pid: len(sw.get_asset_property_value_history(
                  assetId=asset_id, propertyId=pid, startDate=lo, endDate=hi
              )["assetPropertyValueHistory"]),
              lambda n, pts=pts: n == len(pts), f"{eid} points readable")

    collected: dict[str, list[tuple[int, float]]] = {eid: [] for eid in series}
    page_sizes: list[int] = []
    token = None
    while True:
        args = {"entries": entries, "maxResults": _PER_PAGE}
        if token is not None:
            args["nextToken"] = token
        page = sw.batch_get_asset_property_value_history(**args)
        assert page["errorEntries"] == [], f"a page reported entry errors: {page['errorEntries']!r}"
        size = 0
        for hit in page["successEntries"]:
            assert hit["entryId"] in collected, f"a page returned unknown entry {hit['entryId']!r}"
            got = [(v["timestamp"]["timeInSeconds"], v["value"]["doubleValue"])
                   for v in hit["assetPropertyValueHistory"]]
            collected[hit["entryId"]].extend(got)
            size += len(got)
        page_sizes.append(size)
        token = page.get("nextToken")
        if token is None:
            break
        assert len(page_sizes) <= 6, f"pagination did not end; page sizes so far {page_sizes!r}"

    assert page_sizes == [2, 2, 2], (
        f"pages of maxResults={_PER_PAGE} over 6 points held {page_sizes!r}, expected [2, 2, 2]"
    )
    for eid, (_, pts) in series.items():
        assert collected[eid] == pts, (
            f"entry {eid!r} gathered {collected[eid]!r} across pages, expected each point once "
            f"in ascending order {pts!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
