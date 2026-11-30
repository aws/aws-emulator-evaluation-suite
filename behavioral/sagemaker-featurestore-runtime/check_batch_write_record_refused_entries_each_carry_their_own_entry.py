"""batch-write-record-refused-entries-each-carry-their-own-entry."""
from __future__ import annotations

import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "batch-write-record-refused-entries-each-carry-their-own-entry"
GROUP = "batch-partial-failure"
SERVICES = ["sagemaker-featurestore-runtime"]


def _drop_group(sm, name: str) -> None:
    """Delete the feature group; it holds no key, role or bucket that must outlive it."""
    try:
        sm.delete_feature_group(FeatureGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFound":
            raise


def _online_group(ctx, sm) -> str:
    """An online-only feature group keyed by ``sku`` with event time ``seen_at``."""
    name = ctx.unique_name("sim2real-fsw-")
    sm.create_feature_group(
        FeatureGroupName=name,
        RecordIdentifierFeatureName="sku",
        EventTimeFeatureName="seen_at",
        FeatureDefinitions=[
            {"FeatureName": "sku", "FeatureType": "String"},
            {"FeatureName": "seen_at", "FeatureType": "Fractional"},
            {"FeatureName": "stock", "FeatureType": "Integral"},
        ],
        OnlineStoreConfig={"EnableOnlineStore": True},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda n=name: _drop_group(sm, n))
    deadline = time.monotonic() + 240
    status = None
    while time.monotonic() < deadline:
        status = sm.describe_feature_group(FeatureGroupName=name)["FeatureGroupStatus"]
        if status == "Created":
            return name
        assert status == "Creating", f"feature group went to {status!r} instead of Created"
        time.sleep(2)
    raise AssertionError(f"feature group still {status!r} after 240 s")


def _stored(rt, group: str, sku: str) -> dict | None:
    rec = rt.get_record(FeatureGroupName=group, RecordIdentifierValueAsString=sku).get("Record")
    if rec is None:
        return None
    return {fv["FeatureName"]: fv["ValueAsString"] for fv in rec}


def _await_stored(rt, group: str, sku: str) -> dict:
    deadline = time.monotonic() + 60
    while True:
        got = _stored(rt, group, sku)
        if got is not None:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"record {sku!r} was not readable 60 s after a write")
        time.sleep(1)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """BatchWriteRecord refuses an entry naming an undefined feature and one lacking its event time,
    each in Errors[] carrying that very entry and its own message, while both valid siblings land.
    """
    sm = ctx.client("sagemaker")
    rt = ctx.client("sagemaker-featurestore-runtime")
    group = _online_group(ctx, sm)
    stamp = f"{time.time():.3f}"

    def full(sku: str, stock: str) -> list:
        return [
            {"FeatureName": "sku", "ValueAsString": sku},
            {"FeatureName": "seen_at", "ValueAsString": stamp},
            {"FeatureName": "stock", "ValueAsString": stock},
        ]

    undefined_entry = {
        "FeatureGroupName": group,
        "Record": full("sku-undefined", "8") + [{"FeatureName": "colour", "ValueAsString": "teal"}],
    }
    timeless_entry = {
        "FeatureGroupName": group,
        "Record": [
            {"FeatureName": "sku", "ValueAsString": "sku-timeless"},
            {"FeatureName": "stock", "ValueAsString": "9"},
        ],
    }
    entries = [
        {"FeatureGroupName": group, "Record": full("sku-first", "3")},
        undefined_entry,
        timeless_entry,
        {"FeatureGroupName": group, "Record": full("sku-last", "4")},
    ]
    resp = rt.batch_write_record(Entries=entries)

    status = resp["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 200, f"a batch with refused entries answered HTTP {status}, expected 200"
    assert resp["UnprocessedEntries"] == [], (
        f"expected no unprocessed entries, got {resp['UnprocessedEntries']!r}"
    )
    errors = resp["Errors"]
    assert len(errors) == 2, (
        f"expected exactly 2 refused entries, got {len(errors)}: {[e['ErrorMessage'].replace(ctx.account, '<account>') for e in errors]!r}"
    )
    by_sku = {}
    for err in errors:
        skus = [fv["ValueAsString"] for fv in err["Entry"]["Record"] if fv["FeatureName"] == "sku"]
        assert len(skus) == 1, f"a refused entry carries {len(skus)} sku values: {err['Entry']['Record']!r}"
        by_sku[skus[0]] = err
    assert set(by_sku) == {"sku-undefined", "sku-timeless"}, (
        f"refused entries name skus {sorted(by_sku)!r}, expected sku-timeless and sku-undefined"
    )

    undefined_err = by_sku["sku-undefined"]
    assert undefined_err["Entry"] == undefined_entry, (
        f"refused entry for the undefined feature is not the entry sent: {undefined_err['Entry']!r}"
    )
    want = (
        "Validation Error: Provided values for Feature(s) contain invalid entries which don't "
        f"exist in FeatureGroup [{group}]."
    )
    got = (undefined_err["ErrorCode"], undefined_err["ErrorMessage"])
    assert got == ("ValidationError", want), f"undefined-feature entry refused with {got!r}"

    timeless_err = by_sku["sku-timeless"]
    assert timeless_err["Entry"] == timeless_entry, (
        f"refused entry without event time is not the entry sent: {timeless_err['Entry']!r}"
    )
    want = (
        "Validation Error: Provided Record doesn't contain a required FeatureValue. "
        "Provide a FeatureValue with the name [seen_at]."
    )
    got = (timeless_err["ErrorCode"], timeless_err["ErrorMessage"])
    assert got == ("ValidationError", want), f"entry without event time refused with {got!r}"

    first = _await_stored(rt, group, "sku-first")
    last = _await_stored(rt, group, "sku-last")
    assert first == {"sku": "sku-first", "seen_at": stamp, "stock": "3"}, f"sku-first read {first!r}"
    assert last == {"sku": "sku-last", "seen_at": stamp, "stock": "4"}, f"sku-last read {last!r}"
    # both siblings are readable, so a refused entry that had been written would be readable too
    for sku in ("sku-undefined", "sku-timeless"):
        leaked = _stored(rt, group, sku)
        assert leaked is None, f"refused entry {sku!r} was stored anyway: {leaked!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
