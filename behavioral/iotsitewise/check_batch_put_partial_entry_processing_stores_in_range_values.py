"""batch-put-partial-entry-processing-stores-in-range-values."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-put-partial-entry-processing-stores-in-range-values"
GROUP = "partial-batch"
SERVICES = ["iotsitewise"]

_UUID_FORM = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _ignore_missing(delete):
    try:
        delete()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _ready(status_of, label, seconds=240.0):
    """Block until ``status_of()`` is ACTIVE; a FAILED state or the budget raises."""
    cutoff = time.monotonic() + seconds
    while True:
        s = status_of()
        if s["state"] == "ACTIVE":
            return
        if s["state"] == "FAILED":
            raise AssertionError(f"{label} FAILED: {s!r}")
        if time.monotonic() > cutoff:
            raise AssertionError(f"{label} not ACTIVE within {seconds}s, last {s!r}")
        time.sleep(2.0)


def _retire_asset(sw, asset_id):
    _ignore_missing(lambda: sw.delete_asset(assetId=asset_id))
    cutoff = time.monotonic() + 50.0
    while True:
        try:
            sw.describe_asset(assetId=asset_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > cutoff:
            raise AssertionError("asset still exists 50s after DeleteAsset")
        time.sleep(2.0)


def _quoted_now(errors):
    """The current time a range refusal names in its trailing parentheses."""
    assert len(errors) == 1, f"one error expected for the entry, got {errors!r}"
    text = errors[0][1]
    inner = text[text.rfind("(") + 1:]
    assert inner.endswith(").") and inner[:-2].isdigit(), f"no quoted time in {text!r}"
    return int(inner[:-2])


def _stored(sw, asset_id, prop_id, start, end):
    req = {"assetId": asset_id, "propertyId": prop_id, "startDate": start, "endDate": end}
    rows = []
    while True:
        page = sw.get_asset_property_value_history(**req)
        rows.extend((p["timestamp"]["timeInSeconds"], p["value"]["integerValue"])
                    for p in page["assetPropertyValueHistory"])
        token = page.get("nextToken")
        if not token:
            return sorted(rows)
        req["nextToken"] = token


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """With enablePartialEntryProcessing, an entry holding one future value is reported with only
    that timestamp while its in-range values are stored, and a clean sibling entry is untouched.
    """
    sw = ctx.client("iotsitewise")
    model_id = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-partial-model-"),
        assetModelProperties=[
            {"name": "Counter", "dataType": "INTEGER", "type": {"measurement": {}}},
            {"name": "Cycles", "dataType": "INTEGER", "type": {"measurement": {}}},
        ],
        tags={"sim2real": CHECK},
    )["assetModelId"]
    ctx.on_cleanup(lambda: _ignore_missing(lambda: sw.delete_asset_model(assetModelId=model_id)))
    assert _UUID_FORM.fullmatch(model_id), "the new asset model id is not a lowercase UUID"
    _ready(lambda: sw.describe_asset_model(assetModelId=model_id)["assetModelStatus"],
           "asset model")
    ids = {p["name"]: p["id"]
           for p in sw.describe_asset_model(assetModelId=model_id)["assetModelProperties"]}
    assert sorted(ids) == ["Counter", "Cycles"], f"the model lists properties {sorted(ids)!r}"
    assert all(_UUID_FORM.fullmatch(v) for v in ids.values()), "a property id is not a lowercase UUID"

    asset_id = sw.create_asset(assetName=ctx.unique_name("sim2real-partial-asset-"),
                               assetModelId=model_id, tags={"sim2real": CHECK})["assetId"]
    ctx.on_cleanup(lambda: _retire_asset(sw, asset_id))
    assert _UUID_FORM.fullmatch(asset_id), "the new asset id is not a lowercase UUID"
    _ready(lambda: sw.describe_asset(assetId=asset_id)["assetStatus"], "asset")

    now = int(time.time())
    early, late, future = now - 240, now - 60, now + 3600

    def tqv(n, ts):
        return {"value": {"integerValue": n}, "quality": "GOOD",
                "timestamp": {"timeInSeconds": ts, "offsetInNanos": 0}}

    resp = sw.batch_put_asset_property_value(enablePartialEntryProcessing=True, entries=[
        {"entryId": "withFuture", "assetId": asset_id, "propertyId": ids["Counter"],
         "propertyValues": [tqv(100, early), tqv(200, future), tqv(300, late)]},
        {"entryId": "clean", "assetId": asset_id, "propertyId": ids["Cycles"],
         "propertyValues": [tqv(7, early)]},
    ])
    errs = {e["entryId"]: [(x["errorCode"], x["errorMessage"], x["timestamps"])
                           for x in e["errors"]] for e in resp["errorEntries"]}
    assert list(errs) == ["withFuture"], f"errorEntries named {list(errs)!r}, expected withFuture"
    quoted_now = _quoted_now(errs["withFuture"])
    assert abs(quoted_now - now) <= 600, (
        f"the refusal's current time {quoted_now} is far from the caller's clock {now}")
    assert errs["withFuture"] == [(
        "TimestampOutOfRangeException",
        f"Value '{future}' at 'timeInSeconds' failed to satisfy constraint: Member must be within"
        f" 604800 seconds before and 600 seconds after the current timestamp ({quoted_now}).",
        [{"timeInSeconds": future, "offsetInNanos": 0}],
    )], f"withFuture reported {errs['withFuture']!r}"

    span = (now - 3600, now + 7200)
    cutoff = time.monotonic() + 90.0
    while True:
        counter = _stored(sw, asset_id, ids["Counter"], *span)
        cycles = _stored(sw, asset_id, ids["Cycles"], *span)
        if counter == [(early, 100), (late, 300)] and cycles == [(early, 7)]:
            return
        if time.monotonic() > cutoff:
            raise AssertionError(
                f"after 90s Counter holds {counter!r} (want the two in-range values) and"
                f" Cycles holds {cycles!r} (want the one clean value)")
        time.sleep(2.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
