"""batch-get-aggregates-pages-each-minute-bucket-once."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-aggregates-pages-each-minute-bucket-once"
GROUP = "pagination"
SERVICES = ["iotsitewise"]


def _until(read, ok, *, what: str, budget_s: float = 420.0):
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
        pause = min(pause * 1.5, 15.0)


def _deleted_now(sw, undo) -> bool:
    """Run ``undo``; False when the resource was already gone, any other error raises."""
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


def _meter(ctx, sw) -> tuple[str, str]:
    """An ACTIVE asset with one DOUBLE measurement: (asset id, property id)."""
    model_id = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-meter-model-"),
        assetModelProperties=[{"name": "Energy", "dataType": "DOUBLE", "type": {"measurement": {}}}],
        tags={"sim2real": CHECK},
    )["assetModelId"]
    ctx.on_cleanup(lambda m=model_id: _deleted_now(
        sw, lambda: sw.delete_asset_model(assetModelId=m)))
    model_state = _until(
        lambda: sw.describe_asset_model(assetModelId=model_id)["assetModelStatus"]["state"],
        lambda s: s in ("ACTIVE", "FAILED"), what="asset model terminal state", budget_s=240.0)
    assert model_state == "ACTIVE", f"asset model settled in {model_state!r}, expected ACTIVE"

    asset_id = sw.create_asset(
        assetName=ctx.unique_name("sim2real-meter-"), assetModelId=model_id,
        tags={"sim2real": CHECK},
    )["assetId"]

    def _drop(a=asset_id):
        if _deleted_now(sw, lambda: sw.delete_asset(assetId=a)):
            # the model refuses deletion while one of its assets still exists
            _until(lambda: _asset_state(sw, a), lambda s: s == "ABSENT", what="asset deletion",
                   budget_s=240.0)

    ctx.on_cleanup(_drop)
    state = _until(lambda: _asset_state(sw, asset_id), lambda s: s in ("ACTIVE", "FAILED"),
                   what="asset terminal state", budget_s=240.0)
    assert state == "ACTIVE", f"asset settled in {state!r}, expected ACTIVE"
    prop_id = sw.describe_asset(assetId=asset_id)["assetProperties"][0]["id"]
    return asset_id, prop_id


def _buckets(resp) -> list:
    assert resp["errorEntries"] == [], f"aggregate read reported errors: {resp['errorEntries']!r}"
    hits = [e for e in resp["successEntries"] if e["entryId"] == "energy"]
    assert len(hits) <= 1, f"entry 'energy' appeared {len(hits)} times: {resp['successEntries']!r}"
    rows = hits[0]["aggregatedValues"] if hits else []
    return [(int(r["timestamp"].timestamp()), r["value"]["count"], r["value"]["sum"]) for r in rows]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Paging 1-minute aggregates one bucket per page returns each written minute once, oldest
    first and labelled by its end, with its count and sum; the last page carries no nextToken.
    """
    sw = ctx.client("iotsitewise")
    asset_id, prop_id = _meter(ctx, sw)

    first = (int(time.time()) - 900) // 60 * 60
    readings = {first: [2.0, 6.0], first + 60: [10.0, 1.0, 4.0], first + 120: [8.0]}
    put = sw.batch_put_asset_property_value(entries=[{
        "entryId": "energy", "assetId": asset_id, "propertyId": prop_id,
        "propertyValues": [
            {"value": {"doubleValue": v}, "timestamp": {"timeInSeconds": minute + 7 + 9 * i},
             "quality": "GOOD"}
            for minute, values in readings.items() for i, v in enumerate(values)
        ],
    }])
    assert put["errorEntries"] == [], f"the write reported per-entry errors: {put['errorEntries']!r}"
    # a 1m bucket is labelled with the end of its minute
    expected = [(m + 60, float(len(vs)), sum(vs)) for m, vs in sorted(readings.items())]

    entry = {"entryId": "energy", "assetId": asset_id, "propertyId": prop_id,
             "aggregateTypes": ["COUNT", "SUM"], "resolution": "1m",
             "startDate": first - 1, "endDate": first + 180, "timeOrdering": "ASCENDING"}
    whole = _until(
        lambda: _buckets(sw.batch_get_asset_property_aggregates(entries=[entry], maxResults=50)),
        lambda rows: rows == expected, what=f"aggregates equal to {expected!r}")
    assert whole == expected, f"one-page aggregates were {whole!r}, expected {expected!r}"

    paged, sizes = [], []
    token = None
    for _ in range(len(expected) + 2):
        kwargs = {"entries": [entry], "maxResults": 1}
        if token:
            kwargs["nextToken"] = token
        resp = sw.batch_get_asset_property_aggregates(**kwargs)
        rows = _buckets(resp)
        sizes.append(len(rows))
        paged.extend(rows)
        token = resp.get("nextToken")
        if not token:
            break
    assert token is None, f"aggregate paging still had a token after {len(sizes)} pages"
    assert sizes == [1] * len(expected), (
        f"buckets per page were {sizes!r}; maxResults=1 over {len(expected)} buckets"
    )
    assert paged == expected, f"buckets read page by page were {paged!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
