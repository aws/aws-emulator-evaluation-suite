"""batch-get-value-history-max-results-spans-entries-and-skips-finished."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-value-history-max-results-spans-entries-and-skips-finished"
GROUP = "pagination"
SERVICES = ["iotsitewise"]

_PAGE = 2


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


def _gone_ok(sw, undo) -> bool:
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


def _asset_with(ctx, sw, names) -> tuple[str, dict]:
    """An ACTIVE asset with one DOUBLE measurement per name: (asset id, {name: property id})."""
    model_id = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-pagemodel-"),
        assetModelProperties=[
            {"name": n, "dataType": "DOUBLE", "type": {"measurement": {}}} for n in names
        ],
        tags={"sim2real": CHECK},
    )["assetModelId"]
    ctx.on_cleanup(lambda m=model_id: _gone_ok(sw, lambda: sw.delete_asset_model(assetModelId=m)))
    model_state = _until(
        lambda: sw.describe_asset_model(assetModelId=model_id)["assetModelStatus"]["state"],
        lambda s: s in ("ACTIVE", "FAILED"), what="asset model terminal state")
    assert model_state == "ACTIVE", f"asset model settled in {model_state!r}, expected ACTIVE"

    asset_id = sw.create_asset(
        assetName=ctx.unique_name("sim2real-pageasset-"), assetModelId=model_id,
        tags={"sim2real": CHECK},
    )["assetId"]

    def _drop(a=asset_id):
        if _gone_ok(sw, lambda: sw.delete_asset(assetId=a)):
            # the model refuses deletion while one of its assets still exists
            _until(lambda: _asset_state(sw, a), lambda s: s == "ABSENT", what="asset deletion")

    ctx.on_cleanup(_drop)
    state = _until(lambda: _asset_state(sw, asset_id), lambda s: s in ("ACTIVE", "FAILED"),
                   what="asset terminal state")
    assert state == "ACTIVE", f"asset settled in {state!r}, expected ACTIVE"
    props = sw.describe_asset(assetId=asset_id)["assetProperties"]
    return asset_id, {p["name"]: p["id"] for p in props}


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """History maxResults caps the data points of a page across all entries; following nextToken
    returns every point once in order, and an entry already finished comes back as skipped SUCCESS.
    """
    sw = ctx.client("iotsitewise")
    asset_id, ids = _asset_with(ctx, sw, ["Speed", "Torque"])

    minute = (int(time.time()) - 780) // 60 * 60
    start, end = minute, minute + 180
    written = {
        "speed": [(minute + 6, 1.5), (minute + 21, 2.5), (minute + 37, 3.5), (minute + 52, 4.5),
                  (minute + 68, 5.5)],
        "torque": [(minute + 14, 70.0)],
    }
    put = sw.batch_put_asset_property_value(entries=[
        {"entryId": key, "assetId": asset_id, "propertyId": ids[key.capitalize()],
         "propertyValues": [
             {"value": {"doubleValue": v}, "timestamp": {"timeInSeconds": t}, "quality": "GOOD"}
             for t, v in pts]}
        for key, pts in written.items()
    ])
    assert put["errorEntries"] == [], f"the write reported per-entry errors: {put['errorEntries']!r}"

    entries = [
        {"entryId": key, "assetId": asset_id, "propertyId": ids[key.capitalize()],
         "startDate": start, "endDate": end, "timeOrdering": "ASCENDING"}
        for key in written
    ]
    total = sum(len(p) for p in written.values())

    def _count(resp):
        return sum(len(e["assetPropertyValueHistory"]) for e in resp["successEntries"])

    _until(lambda: sw.batch_get_asset_property_value_history(entries=entries, maxResults=50),
           lambda r: _count(r) >= total, what="every written point visible in one read")

    got = {key: [] for key in written}
    pages = []
    token = None
    for _ in range(total + 2):
        kwargs = {"entries": entries, "maxResults": _PAGE}
        if token:
            kwargs["nextToken"] = token
        resp = sw.batch_get_asset_property_value_history(**kwargs)
        assert resp["errorEntries"] == [], f"a page reported errors: {resp['errorEntries']!r}"
        pages.append(resp)
        for entry in resp["successEntries"]:
            got[entry["entryId"]].extend(
                (p["timestamp"]["timeInSeconds"], p["value"]["doubleValue"])
                for p in entry["assetPropertyValueHistory"])
        token = resp.get("nextToken")
        if not token:
            break
    assert token is None, f"pagination still had a token after {len(pages)} pages"

    sizes = [_count(p) for p in pages]
    assert all(s == _PAGE for s in sizes[:-1]) and 0 < sizes[-1] <= _PAGE, (
        f"points per page were {sizes!r}; every page but the last must hold maxResults={_PAGE}"
    )
    assert sum(sizes) == total, f"pages held {sum(sizes)} points in all, {total} were written"
    assert got == written, f"points read through the pages were {got!r}, written {written!r}"

    carried = [n for n, page in enumerate(pages, start=1) if any(
        e["entryId"] == "torque" and e["assetPropertyValueHistory"] for e in page["successEntries"])]
    assert len(carried) == 1, f"the one-point entry carried points on pages {carried!r}"
    assert carried[0] < len(pages), "the one-point entry finished only on the last page"
    for n, page in enumerate(pages[carried[0]:], start=carried[0] + 1):
        listed = {e["entryId"] for e in page["successEntries"]}
        skipped = {e["entryId"]: e["completionStatus"] for e in page["skippedEntries"]}
        assert "torque" not in listed and skipped.get("torque") == "SUCCESS", (
            f"page {n}: the finished entry was listed={'torque' in listed}, skipped as "
            f"{skipped.get('torque')!r}; expected skipped with completionStatus 'SUCCESS'"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
