"""batch-get-value-history-descending-lists-fresh-write-first."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-value-history-descending-lists-fresh-write-first"
GROUP = "pagination"
SERVICES = ["iotsitewise"]


def _until(read, ok, *, what: str, budget_s: float = 240.0):
    """Re-read until ``ok(value)``; the wait backs off from 2 s and raises when the budget ends."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 12.0)


def _swallow_missing(sw, undo):
    """Run ``undo`` and treat ResourceNotFoundException as already deleted."""
    try:
        undo()
    except sw.exceptions.ResourceNotFoundException:
        return False
    return True


def _asset_state(sw, asset_id):
    try:
        return sw.describe_asset(assetId=asset_id)["assetStatus"]["state"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "ABSENT"
        raise


def _one_property_asset(ctx, sw, prop: str) -> tuple[str, str]:
    """An ACTIVE asset whose model has one DOUBLE measurement ``prop``: (asset id, property id)."""
    model_id = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-flowmodel-"),
        assetModelProperties=[{"name": prop, "dataType": "DOUBLE", "type": {"measurement": {}}}],
        tags={"sim2real": CHECK},
    )["assetModelId"]
    ctx.on_cleanup(lambda m=model_id: _swallow_missing(
        sw, lambda: sw.delete_asset_model(assetModelId=m)))
    model_state = _until(
        lambda: sw.describe_asset_model(assetModelId=model_id)["assetModelStatus"]["state"],
        lambda s: s in ("ACTIVE", "FAILED"), what="asset model terminal state")
    assert model_state == "ACTIVE", f"asset model settled in {model_state!r}, expected ACTIVE"

    asset_id = sw.create_asset(
        assetName=ctx.unique_name("sim2real-flowasset-"), assetModelId=model_id,
        tags={"sim2real": CHECK},
    )["assetId"]

    def _drop(a=asset_id):
        if _swallow_missing(sw, lambda: sw.delete_asset(assetId=a)):
            # the model refuses deletion while one of its assets still exists
            _until(lambda: _asset_state(sw, a), lambda s: s == "ABSENT", what="asset deletion")

    ctx.on_cleanup(_drop)
    state = _until(lambda: _asset_state(sw, asset_id), lambda s: s in ("ACTIVE", "FAILED"),
                   what="asset terminal state")
    assert state == "ACTIVE", f"asset settled in {state!r}, expected ACTIVE"
    props = sw.describe_asset(assetId=asset_id)["assetProperties"]
    return asset_id, next(p["id"] for p in props if p["name"] == prop)


def _put(sw, asset_id, prop_id, points):
    resp = sw.batch_put_asset_property_value(entries=[{
        "entryId": "flow", "assetId": asset_id, "propertyId": prop_id,
        "propertyValues": [
            {"value": {"doubleValue": v}, "timestamp": {"timeInSeconds": t, "offsetInNanos": 0},
             "quality": "GOOD"}
            for t, v in points
        ],
    }])
    assert resp["errorEntries"] == [], f"the write reported per-entry errors: {resp['errorEntries']!r}"


def _history(sw, asset_id, prop_id, start, end, order):
    resp = sw.batch_get_asset_property_value_history(
        entries=[{"entryId": "flow", "assetId": asset_id, "propertyId": prop_id,
                  "startDate": start, "endDate": end, "timeOrdering": order}],
        maxResults=50,
    )
    assert resp["errorEntries"] == [], f"history read reported errors: {resp['errorEntries']!r}"
    assert "nextToken" not in resp, f"a 50-point page over few points carried a token: {resp!r}"
    hits = [e for e in resp["successEntries"] if e["entryId"] == "flow"]
    assert len(hits) == 1, f"expected one success entry 'flow', got {resp['successEntries']!r}"
    return [(p["timestamp"]["timeInSeconds"], p["value"]["doubleValue"])
            for p in hits[0]["assetPropertyValueHistory"]]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A DESCENDING history read lists a just-written newest point first and the rest newest to
    oldest, and the ASCENDING read of the same range is its exact reverse.
    """
    sw = ctx.client("iotsitewise")
    asset_id, prop_id = _one_property_asset(ctx, sw, "Flow")

    minute = (int(time.time()) - 720) // 60 * 60
    start, end = minute, minute + 120
    older = [(minute + 8, 41.5), (minute + 19, 40.25), (minute + 33, 43.0)]
    _put(sw, asset_id, prop_id, older)

    seen = _until(lambda: _history(sw, asset_id, prop_id, start, end, "DESCENDING"),
                  lambda pts: len(pts) >= len(older), what="first write visible in history")
    assert seen == sorted(older, reverse=True), (
        f"DESCENDING history of the first write was {seen!r}, expected {sorted(older, reverse=True)!r}"
    )

    newest = (minute + 51, 39.75)
    _put(sw, asset_id, prop_id, [newest])
    desc = _until(lambda: _history(sw, asset_id, prop_id, start, end, "DESCENDING"),
                  lambda pts: len(pts) > len(older), what="second write visible in history")
    expected = sorted(older + [newest], reverse=True)
    assert desc[0] == newest, f"DESCENDING history led with {desc[0]!r}, not the newest {newest!r}"
    assert desc == expected, f"DESCENDING history was {desc!r}, expected {expected!r}"

    asc = _history(sw, asset_id, prop_id, start, end, "ASCENDING")
    assert asc == list(reversed(expected)), (
        f"ASCENDING history was {asc!r}, expected the reverse of DESCENDING {list(reversed(expected))!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
