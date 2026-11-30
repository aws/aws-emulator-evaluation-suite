"""execute-query-orders-raw-values-just-written-by-event-timestamp."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "execute-query-orders-raw-values-just-written-by-event-timestamp"
GROUP = "pagination"
SERVICES = ["iotsitewise"]
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

# Seconds before the newest reading, and the reading stamped there; submitted out of time order.
_SERIES = {90: 6.5, 0: 9.75, 60: 7.5, 30: 8.25}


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


def _scalars(rows) -> list:
    """Each row's scalar cells, in column order."""
    return [[cell.get("scalarValue") for cell in row["data"]] for row in rows]


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """ExecuteQuery over raw_time_series lists readings written just before, newest first under
    ORDER BY event_timestamp DESC whatever order they were sent in, and one-row pages walked by
    nextToken return the same rows in the same order.
    """
    sw = ctx.client("iotsitewise")

    model_id = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-sql-model-"),
        assetModelDescription="sim2real query ordering",
        assetModelProperties=[
            {"name": "Torque", "dataType": "DOUBLE", "unit": "Nm", "type": {"measurement": {}}}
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
        assetName=ctx.unique_name("sim2real-sql-asset-"),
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

    newest = int(time.time()) - 20
    put = sw.batch_put_asset_property_value(entries=[{
        "entryId": "torque", "assetId": asset_id, "propertyId": prop_id,
        "propertyValues": [
            {
                "value": {"doubleValue": v},
                "timestamp": {"timeInSeconds": newest - back, "offsetInNanos": 0},
                "quality": "GOOD",
            }
            for back, v in _SERIES.items()
        ],
    }])
    assert put["errorEntries"] == [], f"the write was refused: {put['errorEntries']!r}"

    statement = (
        "SELECT r.double_value FROM raw_time_series r "
        f"WHERE r.asset_id = '{asset_id}' AND r.property_id = '{prop_id}' "
        "ORDER BY r.event_timestamp DESC"
    )
    expected = [[str(_SERIES[back])] for back in sorted(_SERIES)]

    whole = _until(
        lambda: sw.execute_query(queryStatement=statement),
        lambda r: len(r.get("rows", [])) >= len(_SERIES),
        f"{len(_SERIES)} rows for the readings just written", ctx,
    )
    got = [[float(c) for c in row] for row in _scalars(whole["rows"])]
    assert got == [[float(c) for c in row] for row in expected], (
        f"ORDER BY event_timestamp DESC returned {got!r}, expected newest first {expected!r}"
    )

    def walk() -> list:
        """Every one-row page of the statement, following nextToken to the end."""
        pages, token = [], None
        while True:
            extra = {"nextToken": token} if token else {}
            page = sw.execute_query(queryStatement=statement, maxResults=1, **extra)
            pages.append(page.get("rows", []))
            token = page.get("nextToken")
            if not token:
                return pages
            assert len(pages) <= 8, f"paging did not end after {len(pages)} pages"

    # Each read of freshly written data converges on its own, so the paged walk is polled too.
    pages = _until(walk, lambda ps: sum(len(p) for p in ps) >= len(_SERIES),
                   f"one-row pages covering all {len(_SERIES)} readings", ctx)
    assert all(len(p) <= 1 for p in pages), f"a maxResults=1 page held more: {pages!r}"
    walked = [[float(c) for c in row] for p in pages for row in _scalars(p)]
    assert walked == got, f"one-row pages returned {walked!r}, the whole query {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
