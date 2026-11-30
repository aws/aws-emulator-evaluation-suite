"""batch-get-value-history-rejected-entries-skipped-on-next-page."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-value-history-rejected-entries-skipped-on-next-page"
GROUP = "data-plane"
SERVICES = ["iotsitewise"]

_MISSING = "ResourceNotFoundException"


def _until(fetch, accept, label, budget_s=240.0):
    """Fetch until ``accept`` holds; a timeout raises with ``label`` and the final answer."""
    limit = time.monotonic() + budget_s
    while True:
        answer = fetch()
        if accept(answer):
            return answer
        if time.monotonic() > limit:
            raise AssertionError(f"{label}: not reached in {budget_s:.0f}s, last {answer!r}")
        time.sleep(2.0)


def _deleter(fn, absent_code):
    """Cleanup that ignores only ``absent_code`` and lets any other failure raise."""

    def go():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != absent_code:
                raise

    return go


def _still_there(sw, asset_id):
    try:
        sw.describe_asset(assetId=asset_id)
        return True
    except ClientError as exc:
        if exc.response["Error"]["Code"] == _MISSING:
            return False
        raise


def _values(entry):
    return [(p["value"]["doubleValue"], p["timestamp"]["timeInSeconds"]) for p in entry["assetPropertyValueHistory"]]


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A paged history batch refuses unknown entries on page one with their code and message, then
    lists them as skipped with completionStatus ERROR on the next page while the known entry resumes.

    Reference: https://docs.aws.amazon.com/iot-sitewise/latest/APIReference/API_BatchGetAssetPropertyValueHistory.html
    """
    sw = ctx.client("iotsitewise")

    model_id = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-behav-swhist-model-"),
        assetModelProperties=[{"name": "Rpm", "dataType": "DOUBLE", "type": {"measurement": {}}}],
        tags={"sim2real": CHECK},
    )["assetModelId"]
    ctx.on_cleanup(_deleter(lambda: sw.delete_asset_model(assetModelId=model_id), _MISSING))
    state = _until(
        lambda: sw.describe_asset_model(assetModelId=model_id)["assetModelStatus"]["state"],
        lambda s: s in ("ACTIVE", "FAILED"),
        "asset model settles",
    )
    assert state == "ACTIVE", f"asset model state {state!r}, expected 'ACTIVE'"

    asset_id = sw.create_asset(
        assetName=ctx.unique_name("sim2real-behav-swhist-asset-"),
        assetModelId=model_id,
        tags={"sim2real": CHECK},
    )["assetId"]

    def remove_asset(aid=asset_id):
        _deleter(lambda: sw.delete_asset(assetId=aid), _MISSING)()
        # Wait for the asset to be gone so the model delete registered before it can succeed.
        _until(lambda: _still_there(sw, aid), lambda there: not there, "asset removal", 180.0)

    ctx.on_cleanup(remove_asset)
    described = _until(
        lambda: sw.describe_asset(assetId=asset_id),
        lambda a: a["assetStatus"]["state"] in ("ACTIVE", "FAILED"),
        "asset settles",
    )
    assert described["assetStatus"]["state"] == "ACTIVE", f"asset status {described['assetStatus']!r}"
    property_id = described["assetProperties"][0]["id"]

    window_start = (int(time.time()) - 1200) // 60 * 60
    readings = [(1500.0, window_start + 7), (1525.5, window_start + 19), (1490.25, window_start + 41)]
    put = sw.batch_put_asset_property_value(
        entries=[
            {
                "entryId": "rpm",
                "assetId": asset_id,
                "propertyId": property_id,
                "propertyValues": [
                    {"value": {"doubleValue": v}, "timestamp": {"timeInSeconds": t}, "quality": "GOOD"}
                    for v, t in readings
                ],
            }
        ]
    )
    assert put["errorEntries"] == [], f"history seed refused: {put['errorEntries']!r}"

    unknown_asset = str(uuid.uuid4())
    unknown_property = str(uuid.uuid4())
    span = {"startDate": window_start, "endDate": window_start + 60}
    entries = [
        {"entryId": "real", "assetId": asset_id, "propertyId": property_id, **span},
        {"entryId": "no-such-asset", "assetId": unknown_asset, "propertyId": property_id, **span},
        {"entryId": "no-such-property", "assetId": asset_id, "propertyId": unknown_property, **span},
    ]
    # Each refusal names the property it could not find, echoing the property and asset ids sent.
    why = {
        "no-such-asset": (property_id, unknown_asset),
        "no-such-property": (unknown_property, asset_id),
    }

    # Ingestion is eventually readable: wait until all three readings are visible in one page.
    _until(
        lambda: sw.batch_get_asset_property_value_history(entries=entries[:1]),
        lambda r: bool(r["successEntries"]) and len(r["successEntries"][0]["assetPropertyValueHistory"]) == 3,
        "all three readings readable",
    )

    page_one = sw.batch_get_asset_property_value_history(entries=entries, maxResults=2)
    ok = {e["entryId"]: e for e in page_one["successEntries"]}
    bad = {e["entryId"]: e for e in page_one["errorEntries"]}
    assert set(ok) == {"real"}, f"page one answered {sorted(ok)!r}, expected only 'real'"
    assert _values(ok["real"]) == readings[:2], f"page one values {_values(ok['real'])!r}, expected {readings[:2]!r}"
    assert set(bad) == set(why), f"page one refused {sorted(bad)!r}, expected {sorted(why)!r}"
    for entry_id, echoed in why.items():
        code, message = bad[entry_id]["errorCode"], bad[entry_id]["errorMessage"]
        assert code == _MISSING, f"page one {entry_id!r} refused with {code!r}, expected {_MISSING!r}"
        assert message.startswith("Property not found ("), (
            f"page one {entry_id!r} message {message!r} does not start with 'Property not found ('"
        )
        absent = [value for value in echoed if value not in message]
        assert not absent, f"page one {entry_id!r} message {message!r} does not echo {absent!r}"
    assert page_one["skippedEntries"] == [], f"page one skipped {page_one['skippedEntries']!r}, expected []"
    token = page_one.get("nextToken")
    assert token, f"page one returned no nextToken with one reading left: {sorted(page_one)!r}"

    page_two = sw.batch_get_asset_property_value_history(entries=entries, maxResults=2, nextToken=token)
    ok = {e["entryId"]: e for e in page_two["successEntries"]}
    assert set(ok) == {"real"}, f"page two answered {sorted(ok)!r}, expected only 'real'"
    assert _values(ok["real"]) == readings[2:], f"page two values {_values(ok['real'])!r}, expected {readings[2:]!r}"
    assert page_two["errorEntries"] == [], f"page two re-refused {page_two['errorEntries']!r}, expected []"
    skipped = {e["entryId"]: e for e in page_two["skippedEntries"]}
    assert set(skipped) == set(why), f"page two skipped {sorted(skipped)!r}, expected {sorted(why)!r}"
    for entry_id, entry in skipped.items():
        assert entry["completionStatus"] == "ERROR", f"{entry_id!r} completionStatus {entry['completionStatus']!r}"
        info = entry.get("errorInfo") or {}
        assert info.get("errorCode") == _MISSING, f"{entry_id!r} errorInfo {info!r}, expected code {_MISSING}"
        assert "errorTimestamp" in info, f"{entry_id!r} errorInfo carries no errorTimestamp: {info!r}"
    assert not page_two.get("nextToken"), "page two still returned a nextToken after the last reading"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
