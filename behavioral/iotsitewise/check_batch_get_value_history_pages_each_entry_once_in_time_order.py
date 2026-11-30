"""batch-get-value-history-pages-each-entry-once-in-time-order."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-value-history-pages-each-entry-once-in-time-order"
GROUP = "pagination"
SERVICES = ["iotsitewise"]


_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _uuid(value: str, label: str) -> str:
    """Return ``value`` once it has the lowercase UUID shape IoT SiteWise issues for ids."""
    assert isinstance(value, str) and _UUID.fullmatch(value), f"{label} id was not a UUID: {value!r}"
    return value


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _settle(read, field: str, label: str, budget_s: float = 240.0):
    """Poll ``read()`` until ``[field]['state']`` is ACTIVE; FAILED or the budget raises."""
    deadline = time.monotonic() + budget_s
    while True:
        body = read()
        state = body[field]["state"]
        if state == "ACTIVE":
            return body
        if state == "FAILED":
            raise AssertionError(f"{label} settled FAILED: {body[field].get('error')!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"{label} still {state!r} after {budget_s}s")
        time.sleep(2)


def _gone(read, label: str, budget_s: float = 180.0) -> None:
    """Poll ``read()`` until it raises ResourceNotFoundException."""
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


def _write(sw, asset_id: str, pid: str, entry_id: str, series: list) -> None:
    resp = sw.batch_put_asset_property_value(entries=[{
        "entryId": entry_id,
        "assetId": asset_id,
        "propertyId": pid,
        "propertyValues": [
            {
                "value": {"doubleValue": value},
                "timestamp": {"timeInSeconds": seconds, "offsetInNanos": 0},
                "quality": "GOOD",
            }
            for seconds, value in series
        ],
    }])
    assert resp["errorEntries"] == [], f"history write refused: {resp['errorEntries']!r}"


def _walk(sw, entries: list, page_size: int) -> tuple:
    """Every page of BatchGetAssetPropertyValueHistory: points per entry and points per page."""
    points = {e["entryId"]: [] for e in entries}
    pages, token = [], None
    for _ in range(20):
        kwargs = {"entries": entries, "maxResults": page_size}
        if token:
            kwargs["nextToken"] = token
        page = sw.batch_get_asset_property_value_history(**kwargs)
        assert page["errorEntries"] == [], f"history page refused entries: {page['errorEntries']!r}"
        count = 0
        for entry in page["successEntries"]:
            got = [
                (p["timestamp"]["timeInSeconds"], p["value"].get("doubleValue"))
                for p in entry["assetPropertyValueHistory"]
            ]
            points[entry["entryId"]].extend(got)
            count += len(got)
        pages.append(count)
        token = page.get("nextToken")
        if not token:
            return points, pages
    raise AssertionError(f"history still issued a nextToken after {len(pages)} pages")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """BatchGetAssetPropertyValueHistory pages across entries at most maxResults points per page
    until no nextToken remains, returning each written point once, oldest first, per entry.
    """
    sw = ctx.client("iotsitewise")
    model = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-hist-model-"),
        assetModelDescription="sim2real history paging",
        assetModelProperties=[
            {"name": "FlowRate", "dataType": "DOUBLE", "unit": "L/s", "type": {"measurement": {}}},
            {"name": "Humidity", "dataType": "DOUBLE", "unit": "%", "type": {"measurement": {}}},
        ],
        tags={"sim2real": CHECK},
    )
    model_id = _uuid(model["assetModelId"], "asset model")
    ctx.on_cleanup(_teardown(
        lambda mid=model_id: (
            sw.delete_asset_model(assetModelId=mid),
            _gone(lambda: sw.describe_asset_model(assetModelId=mid), "asset model"),
        ),
        "ResourceNotFoundException",
    ))
    described = _settle(
        lambda: sw.describe_asset_model(assetModelId=model_id), "assetModelStatus", "asset model"
    )
    prop_ids = {p["name"]: _uuid(p["id"], "property") for p in described["assetModelProperties"]}
    asset = sw.create_asset(
        assetName=ctx.unique_name("sim2real-hist-asset-"),
        assetModelId=model_id,
        tags={"sim2real": CHECK},
    )
    asset_id = _uuid(asset["assetId"], "asset")
    ctx.on_cleanup(_teardown(
        lambda aid=asset_id: (
            sw.delete_asset(assetId=aid),
            _gone(lambda: sw.describe_asset(assetId=aid), "asset"),
        ),
        "ResourceNotFoundException",
    ))
    _settle(lambda: sw.describe_asset(assetId=asset_id), "assetStatus", "asset")

    base = int(time.time()) - 900
    flow = [(base + 60 * i, 10.0 + i) for i in range(5)]
    humid = [(base + 90 * i, 40.5 + i) for i in range(2)]
    # Written newest first, so a time-ordered answer cannot be the write order echoed.
    _write(sw, asset_id, prop_ids["FlowRate"], "flow", list(reversed(flow)))
    _write(sw, asset_id, prop_ids["Humidity"], "humid", list(reversed(humid)))

    window = {"startDate": base - 60, "endDate": base + 600}
    entries = [
        {"entryId": "flow", "assetId": asset_id, "propertyId": prop_ids["FlowRate"], **window},
        {"entryId": "humid", "assetId": asset_id, "propertyId": prop_ids["Humidity"], **window},
    ]
    deadline = time.monotonic() + 180
    while True:
        whole, _ = _walk(sw, entries, 100)
        if len(whole["flow"]) == len(flow) and len(whole["humid"]) == len(humid):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"written history never became readable in full: {whole!r}")
        time.sleep(2)
    assert whole == {"flow": flow, "humid": humid}, f"one-page history was {whole!r}"

    paged, pages = _walk(sw, entries, 2)
    assert paged["flow"] == flow, f"paged flow history {paged['flow']!r}, expected {flow!r}"
    assert paged["humid"] == humid, f"paged humidity history {paged['humid']!r}, expected {humid!r}"
    counts = pages
    assert all(c <= 2 for c in counts), f"points per page {counts!r} exceed maxResults 2"
    assert len(pages) >= 4, f"7 points at 2 per page came back in {len(pages)} page(s): {counts!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
