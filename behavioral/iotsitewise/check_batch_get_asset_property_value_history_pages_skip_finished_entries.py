"""batch-get-asset-property-value-history-pages-skip-finished-entries."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-asset-property-value-history-pages-skip-finished-entries"
GROUP = "data-plane"
SERVICES = ["iotsitewise"]

MODEL_ID = re.compile(
    r"^(?!00000000-0000-0000-0000-000000000000)"
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)


def _poll_active(read, label: str, budget_s: float = 180.0) -> None:
    """Read a status until ACTIVE; FAILED or the deadline raises."""
    stop = time.monotonic() + budget_s
    cur = None
    while time.monotonic() < stop:
        cur = read()
        if cur["state"] == "ACTIVE":
            return
        if cur["state"] == "FAILED":
            raise AssertionError(f"{label} FAILED: {cur!r}")
        time.sleep(2)
    raise AssertionError(f"{label} never ACTIVE in {budget_s}s: {cur!r}")


def _delete_asset_and_wait(sw, asset_id: str) -> None:
    """Delete the asset and wait for not-found before its model is deleted."""
    try:
        sw.delete_asset(assetId=asset_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    for _ in range(60):
        try:
            sw.describe_asset(assetId=asset_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("asset remained 120 s after delete_asset")


def _delete_model(sw, model_id: str) -> None:
    try:
        sw.delete_asset_model(assetModelId=model_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _well_formed(value: str, label: str) -> None:
    """A returned id must match the model's ID pattern before the check builds on it."""
    assert MODEL_ID.match(value), f"{label} {value!r} does not match the ID pattern"


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Paging a history batch by maxResults data points returns every point exactly once, and a
    later page lists an entry already drained by an earlier page as skipped with SUCCESS.
    """
    sw = ctx.client("iotsitewise")
    model_id = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-behav-mixer-model-"),
        assetModelProperties=[
            {"name": "Level", "dataType": "INTEGER", "type": {"measurement": {}}},
            {"name": "Flag", "dataType": "BOOLEAN", "type": {"measurement": {}}},
        ],
        tags={"sim2real": CHECK},
    )["assetModelId"]
    ctx.on_cleanup(lambda mid=model_id: _delete_model(sw, mid))
    _well_formed(model_id, "assetModelId")
    _poll_active(lambda: sw.describe_asset_model(assetModelId=model_id)["assetModelStatus"], "model")
    asset_id = sw.create_asset(assetName=ctx.unique_name("sim2real-behav-mixer-"),
                               assetModelId=model_id, tags={"sim2real": CHECK})["assetId"]
    ctx.on_cleanup(lambda aid=asset_id: _delete_asset_and_wait(sw, aid))
    _well_formed(asset_id, "assetId")
    _poll_active(lambda: sw.describe_asset(assetId=asset_id)["assetStatus"], "asset")
    ids = {p["name"]: p["id"] for p in sw.describe_asset(assetId=asset_id)["assetProperties"]}
    assert set(ids) == {"Level", "Flag"}, f"asset properties {sorted(ids)!r}"
    for name, prop_id in ids.items():
        _well_formed(prop_id, f"{name} property id")

    t0 = int(time.time()) - 1800
    levels = [(t0 + 60 * i, 100 + i) for i in range(1, 6)]
    flags = [(t0 + 90, True)]
    put = sw.batch_put_asset_property_value(entries=[
        {"entryId": "level", "assetId": asset_id, "propertyId": ids["Level"],
         "propertyValues": [{"value": {"integerValue": v}, "timestamp": {"timeInSeconds": t},
                             "quality": "GOOD"} for t, v in levels]},
        {"entryId": "flag", "assetId": asset_id, "propertyId": ids["Flag"],
         "propertyValues": [{"value": {"booleanValue": v}, "timestamp": {"timeInSeconds": t},
                             "quality": "GOOD"} for t, v in flags]},
    ])
    assert put["errorEntries"] == [], f"seed write refused: {put['errorEntries']!r}"

    span = {"startDate": t0, "endDate": t0 + 900}
    entries = [
        {"entryId": "flag", "assetId": asset_id, "propertyId": ids["Flag"], **span},
        {"entryId": "level", "assetId": asset_id, "propertyId": ids["Level"], **span},
    ]
    # Ingested values become readable shortly after the put; wait for the full series once.
    stop = time.monotonic() + 120
    while True:
        whole = sw.batch_get_asset_property_value_history(entries=entries)
        full = {e["entryId"]: len(e["assetPropertyValueHistory"]) for e in whole["successEntries"]}
        if full == {"flag": 1, "level": 5} or time.monotonic() > stop:
            break
        time.sleep(2)
    assert full == {"flag": 1, "level": 5}, f"unpaged read returned point counts {full!r}"

    pages, token = [], None
    for _ in range(10):
        kwargs = {"entries": entries, "maxResults": 2}
        if token:
            kwargs["nextToken"] = token
        page = sw.batch_get_asset_property_value_history(**kwargs)
        pages.append({
            "success": {e["entryId"]: [(p["timestamp"]["timeInSeconds"],
                                        p["value"].get("integerValue", p["value"].get("booleanValue")))
                                       for p in e["assetPropertyValueHistory"]]
                        for e in page["successEntries"]},
            "skipped": {e["entryId"]: e["completionStatus"] for e in page["skippedEntries"]},
            "errors": page["errorEntries"],
        })
        token = page.get("nextToken")
        if not token:
            break
    assert not token, f"history still paging after {len(pages)} pages of 2 points"
    assert len(pages) >= 3, f"6 points at 2 per page came back in {len(pages)} page(s): {pages!r}"
    for n, page in enumerate(pages):
        points = sum(len(v) for v in page["success"].values())
        assert points <= 2, f"page {n} held {points} points over maxResults 2: {page!r}"
        both = set(page["success"]) & set(page["skipped"])
        assert not both, f"page {n} lists {sorted(both)!r} as both success and skipped"
        assert page["errors"] == [], f"page {n} refused entries: {page['errors']!r}"

    joined = {"flag": [], "level": []}
    for page in pages:
        for entry_id, pts in page["success"].items():
            joined[entry_id].extend(pts)
    assert joined == {"flag": flags, "level": levels}, (
        f"pages joined to {joined!r}, expected each seeded point once in ascending order")

    for entry_id in joined:
        last = max(n for n, page in enumerate(pages) if entry_id in page["success"])
        for n in range(last + 1, len(pages)):
            assert pages[n]["skipped"].get(entry_id) == "SUCCESS", (
                f"{entry_id} finished on page {last} but page {n} skipped {pages[n]['skipped']!r}")
    assert any(page["skipped"] for page in pages), f"no page reported a finished entry: {pages!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
