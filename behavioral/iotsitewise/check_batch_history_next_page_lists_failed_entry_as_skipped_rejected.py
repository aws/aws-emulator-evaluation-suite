"""batch-history-next-page-lists-failed-entry-as-skipped-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-history-next-page-lists-failed-entry-as-skipped-rejected"
GROUP = "data-plane"
SERVICES = ["iotsitewise"]

# A well-formed asset id that no account owns.
_UNKNOWN_ASSET = "0f0f0f0f-1a2b-4c3d-8e9f-a0b1c2d3e4f5"


def _ignore_missing(undo):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return run_undo


def _await_state(read, field, want, budget_s, cap_s=None):
    """Poll ``read()[field]['state']`` until it equals ``want``; raise on FAILED or timeout."""
    state = None
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        state = read()[field]["state"]
        if state == want:
            return
        if state == "FAILED":
            raise AssertionError(f"{field} reached FAILED, expected {want}")
        time.sleep(2)
    if cap_s is not None and budget_s < cap_s:
        raise TimeoutError(f"{field} still {state!r}: the run budget ended first; not graded")
    raise AssertionError(f"{field} still {state!r} after polling, expected {want}")


def _delete_and_await_gone(delete, describe):
    def undo() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        deadline = time.monotonic() + 40
        while time.monotonic() < deadline:
            try:
                describe()
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            time.sleep(2)
        raise AssertionError("resource still readable after its delete was accepted")

    return undo


def _budget(ctx, cap_s):
    """Seconds a wait may take: ``cap_s``, held under the time left less 60 s, or half of it."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, max(left - 60, left / 2)))


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A batch history read paged one value per entry reports an unknown asset as an error on
    the first page and, on the next page, lists it under skippedEntries with completionStatus
    ERROR and errorInfo.errorCode ResourceNotFoundException while the good entry keeps paging.

    Reference: https://docs.aws.amazon.com/iot-sitewise/latest/APIReference/API_BatchGetAssetPropertyValueHistory.html
    """
    sw = ctx.client("iotsitewise")

    model_id = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-pagedhist-model-"),
        assetModelDescription="sim2real paged history reads",
        assetModelProperties=[
            {"name": "flow_rate", "dataType": "DOUBLE", "unit": "L/s", "type": {"measurement": {}}}
        ],
        tags={"sim2real": CHECK},
    )["assetModelId"]
    ctx.on_cleanup(_delete_and_await_gone(
        lambda: sw.delete_asset_model(assetModelId=model_id),
        lambda: sw.describe_asset_model(assetModelId=model_id),
    ))
    _await_state(
        lambda: sw.describe_asset_model(assetModelId=model_id),
        "assetModelStatus",
        "ACTIVE",
        _budget(ctx, 180),
        180,
    )

    asset_id = sw.create_asset(
        assetName=ctx.unique_name("sim2real-pagedhist-asset-"),
        assetModelId=model_id,
        tags={"sim2real": CHECK},
    )["assetId"]
    ctx.on_cleanup(_delete_and_await_gone(
        lambda: sw.delete_asset(assetId=asset_id),
        lambda: sw.describe_asset(assetId=asset_id),
    ))
    _await_state(
        lambda: sw.describe_asset(assetId=asset_id), "assetStatus", "ACTIVE", _budget(ctx, 180), 180
    )
    prop_id = sw.describe_asset(assetId=asset_id)["assetProperties"][0]["id"]

    base = int(time.time()) - 900
    written = [(base, 3.25), (base + 30, 6.5)]
    put = sw.batch_put_asset_property_value(entries=[{
        "entryId": "seed",
        "assetId": asset_id,
        "propertyId": prop_id,
        "propertyValues": [
            {"value": {"doubleValue": v}, "timestamp": {"timeInSeconds": t}, "quality": "GOOD"}
            for t, v in written
        ],
    }])
    assert put["errorEntries"] == [], f"seeding the property was refused: {put['errorEntries']!r}"

    window = {"startDate": base - 60, "endDate": base + 90}
    entries = [
        {"entryId": "known", "assetId": asset_id, "propertyId": prop_id, **window},
        {"entryId": "unknown", "assetId": _UNKNOWN_ASSET, "propertyId": prop_id, **window},
    ]

    # Ingested values become readable shortly after BatchPut returns.
    first = None
    timeout_s = _budget(ctx, 120)
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        first = sw.batch_get_asset_property_value_history(entries=entries, maxResults=1)
        if first["successEntries"] and first["successEntries"][0]["assetPropertyValueHistory"]:
            break
        time.sleep(2)
    else:
        if timeout_s < 120:
            raise TimeoutError(
                "the seeded values never became readable: the run budget ended first; not graded"
            )
        raise AssertionError(f"the seeded values never became readable: {first!r}")

    ok = {e["entryId"]: e for e in first["successEntries"]}
    assert set(ok) == {"known"}, f"page 1 successEntries ids were {sorted(ok)}, expected ['known']"
    page1_values = [
        (p["timestamp"]["timeInSeconds"], p["value"]["doubleValue"])
        for p in ok["known"]["assetPropertyValueHistory"]
    ]
    assert page1_values == written[:1], (
        f"page 1 with maxResults=1 returned {page1_values!r}, expected the oldest {written[:1]!r}"
    )
    errors = [(e["entryId"], e["errorCode"], e["errorMessage"]) for e in first["errorEntries"]]
    assert errors == [(
        "unknown",
        "ResourceNotFoundException",
        f"Property not found (Property Id = {prop_id}, Asset Id = {_UNKNOWN_ASSET})",
    )], f"page 1 errorEntries were {errors!r}"
    assert first["skippedEntries"] == [], (
        f"page 1 listed skipped entries {first['skippedEntries']!r}; nothing was processed before it"
    )
    token = first.get("nextToken")
    assert token, "the known entry holds two values but page 1 returned no nextToken"

    second = sw.batch_get_asset_property_value_history(
        entries=entries, maxResults=1, nextToken=token
    )
    ok2 = {e["entryId"]: e for e in second["successEntries"]}
    assert set(ok2) == {"known"}, f"page 2 successEntries ids were {sorted(ok2)}, expected ['known']"
    page2_values = [
        (p["timestamp"]["timeInSeconds"], p["value"]["doubleValue"])
        for p in ok2["known"]["assetPropertyValueHistory"]
    ]
    assert page2_values == written[1:], (
        f"page 2 returned {page2_values!r}, expected the newer value {written[1:]!r}"
    )
    assert second["errorEntries"] == [], (
        f"page 2 repeated errorEntries {second['errorEntries']!r} for an entry already reported"
    )
    skipped = second["skippedEntries"]
    assert len(skipped) == 1, f"page 2 skippedEntries were {skipped!r}, expected one entry"
    entry = skipped[0]
    assert (entry["entryId"], entry["completionStatus"]) == ("unknown", "ERROR"), (
        f"page 2 skipped entry was {entry!r}, expected entryId 'unknown' with status ERROR"
    )
    assert entry["errorInfo"]["errorCode"] == "ResourceNotFoundException", (
        f"skipped entry errorInfo.errorCode was {entry['errorInfo']['errorCode']!r}"
    )
    assert "errorTimestamp" in entry["errorInfo"], (
        f"skipped entry errorInfo carries no errorTimestamp: {entry['errorInfo']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
