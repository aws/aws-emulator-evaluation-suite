"""batch-get-aggregates-reports-a-failed-entry-as-skipped-on-later-pages."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-aggregates-reports-a-failed-entry-as-skipped-on-later-pages"
GROUP = "data-ingestion"
SERVICES = ["iotsitewise"]

_SETTLED = ("ACTIVE", "FAILED")


def _state_of(describe) -> str | None:
    """The resource's current state, or None once the service reports it not found."""
    try:
        return describe()["state"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _until_settled(describe, what: str, budget_s: float = 180.0) -> str | None:
    """Poll a SiteWise status until it leaves CREATING/UPDATING/PROPAGATING/DELETING."""
    deadline = time.monotonic() + budget_s
    while True:
        state = _state_of(describe)
        if state is None or state in _SETTLED:
            return state
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still {state!r} after {budget_s}s")
        time.sleep(2)


def _until_gone(describe, what: str, budget_s: float = 180.0) -> None:
    deadline = time.monotonic() + budget_s
    while _state_of(describe) is not None:
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still present {budget_s}s after its delete")
        time.sleep(2)


def _remove(delete, describe, what: str) -> None:
    """Delete once the resource has settled, then wait until it reads as not found."""
    if _until_settled(describe, what) is None:
        return
    try:
        delete()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _until_gone(describe, what)


def _measured_asset(ctx, sw) -> tuple[str, str]:
    """An ACTIVE asset with one DOUBLE measurement; both it and its model are torn down."""
    model_id = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-sw-model-"),
        assetModelProperties=[{"name": "reading", "dataType": "DOUBLE", "type": {"measurement": {}}}],
        tags={"sim2real": CHECK},
    )["assetModelId"]

    def model_state(mid=model_id):
        return sw.describe_asset_model(assetModelId=mid)["assetModelStatus"]

    ctx.on_cleanup(lambda mid=model_id: _remove(
        lambda: sw.delete_asset_model(assetModelId=mid), model_state, "asset model"))
    assert _until_settled(model_state, "asset model") == "ACTIVE", "asset model did not reach ACTIVE"

    asset_id = sw.create_asset(
        assetName=ctx.unique_name("sim2real-sw-asset-"), assetModelId=model_id,
        tags={"sim2real": CHECK},
    )["assetId"]

    def asset_state(aid=asset_id):
        return sw.describe_asset(assetId=aid)["assetStatus"]

    ctx.on_cleanup(lambda aid=asset_id: _remove(
        lambda: sw.delete_asset(assetId=aid), asset_state, "asset"))
    assert _until_settled(asset_state, "asset") == "ACTIVE", "asset did not reach ACTIVE"
    props = sw.describe_asset(assetId=asset_id)["assetProperties"]
    assert [p["name"] for p in props] == ["reading"], f"asset properties were {props!r}"
    return asset_id, props[0]["id"]


def _tqv(seconds: int, value: float) -> dict:
    return {"timestamp": {"timeInSeconds": seconds, "offsetInNanos": 0},
            "quality": "GOOD", "value": {"doubleValue": value}}


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Paged BatchGetAssetPropertyAggregates reports a missing property in errorEntries on the first
    page, then as a skipped ERROR entry on each later page, while its sibling pages through every bucket.

    Reference: https://docs.aws.amazon.com/iot-sitewise/latest/APIReference/API_BatchGetAssetPropertyAggregates.html
    """
    sw = ctx.client("iotsitewise")
    asset_id, property_id = _measured_asset(ctx, sw)
    missing_asset = str(uuid.uuid4())
    now = int(time.time())
    minute = now - now % 60 - 1800
    buckets = [minute - 180, minute - 120, minute - 60]
    seeded = sw.batch_put_asset_property_value(entries=[{
        "entryId": "seed", "assetId": asset_id, "propertyId": property_id,
        "propertyValues": [_tqv(b, 4.0 + n) for n, b in enumerate(buckets)]}])
    assert seeded["errorEntries"] == [], f"seeding reported {seeded['errorEntries']!r}"

    def query(**extra):
        window = {"aggregateTypes": ["COUNT"], "resolution": "1m",
                  "startDate": minute - 300, "endDate": minute}
        return sw.batch_get_asset_property_aggregates(entries=[
            {"entryId": "absent", "assetId": missing_asset, "propertyId": property_id, **window},
            {"entryId": "present", "assetId": asset_id, "propertyId": property_id, **window},
        ], **extra)

    # The unpaged read is the control: once every bucket is aggregated, one page holds all three.
    deadline = time.monotonic() + 90
    while True:
        whole = query()
        found = [e for e in whole["successEntries"] if e["entryId"] == "present"]
        if found and len(found[0]["aggregatedValues"]) == len(buckets):
            break
        assert time.monotonic() < deadline, f"aggregates never covered every bucket: {whole!r}"
        time.sleep(2)
    assert "nextToken" not in whole and whole["skippedEntries"] == [], (
        f"the unpaged read paged or skipped: {whole.get('nextToken')!r}, {whole['skippedEntries']!r}")

    not_found = "ResourceNotFoundException"
    first = query(maxResults=1)
    assert [(e["entryId"], e["errorCode"]) for e in first["errorEntries"]] == [
        ("absent", not_found)], f"first page errorEntries were {first['errorEntries']!r}"
    message = first["errorEntries"][0]["errorMessage"]
    assert message.startswith("Property not found"), f"first page errorMessage was {message!r}"
    assert property_id in message and missing_asset in message, (
        f"first page errorMessage {message!r} did not name the requested property and asset")
    assert first["skippedEntries"] == [], f"first page skipped {first['skippedEntries']!r}"
    assert "nextToken" in first, "maxResults=1 over three buckets returned no nextToken"

    seen = [(v["timestamp"], v["value"]["count"]) for e in first["successEntries"]
            for v in e["aggregatedValues"] if e["entryId"] == "present"]
    token = first["nextToken"]
    later = 0
    while token and later < 8:
        page = query(maxResults=1, nextToken=token)
        later += 1
        assert page["errorEntries"] == [], f"page {later + 1} re-reported {page['errorEntries']!r}"
        failed = [s for s in page["skippedEntries"] if s["entryId"] == "absent"]
        assert len(failed) == 1, f"page {later + 1} skippedEntries were {page['skippedEntries']!r}"
        assert failed[0]["completionStatus"] == "ERROR", f"skipped entry was {failed[0]!r}"
        assert failed[0]["errorInfo"]["errorCode"] == not_found, f"skipped entry was {failed[0]!r}"
        assert "errorTimestamp" in failed[0]["errorInfo"], f"skipped entry was {failed[0]!r}"
        seen += [(v["timestamp"], v["value"]["count"]) for e in page["successEntries"]
                 for v in e["aggregatedValues"] if e["entryId"] == "present"]
        token = page.get("nextToken")
    assert token is None, f"paging had not ended after {later + 1} pages"
    assert later >= 2, f"three buckets at one result per page ended after {later + 1} pages"
    stamps = sorted(int(t.timestamp()) for t, _ in seen)
    assert stamps == buckets, f"paged buckets were {stamps!r}; expected {buckets!r}"
    assert all(c == 1.0 for _, c in seen), f"paged bucket counts were {seen!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
