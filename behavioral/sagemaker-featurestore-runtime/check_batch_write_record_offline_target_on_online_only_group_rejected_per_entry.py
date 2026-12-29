"""batch-write-record-offline-target-on-online-only-group-rejected-per-entry."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-write-record-offline-target-on-online-only-group-rejected-per-entry"
GROUP = "batch-partial-failure"
SERVICES = ["sagemaker-featurestore-runtime"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _ready_group(ctx, sm) -> str:
    """An online-only feature group keyed by ``locker``, polled until it reads Created."""
    name = ctx.unique_name("sim2real-fsstore-")
    sm.create_feature_group(
        FeatureGroupName=name,
        RecordIdentifierFeatureName="locker",
        EventTimeFeatureName="opened",
        FeatureDefinitions=[
            {"FeatureName": "locker", "FeatureType": "String"},
            {"FeatureName": "opened", "FeatureType": "Fractional"},
            {"FeatureName": "items", "FeatureType": "Integral"},
        ],
        OnlineStoreConfig={"EnableOnlineStore": True},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda n=name: sm.delete_feature_group(FeatureGroupName=n),
                             "ResourceNotFound"))
    left = ctx.time_left()
    budget = 420.0 if left is None else max(30.0, min(420.0, left - 120.0))
    deadline = time.monotonic() + budget
    while True:
        status = sm.describe_feature_group(FeatureGroupName=name)["FeatureGroupStatus"]
        if status == "Created":
            return name
        assert status == "Creating", f"feature group reached {status!r} rather than 'Created'"
        if time.monotonic() > deadline:
            raise AssertionError(f"feature group still {status!r} after {budget:.0f} s")
        time.sleep(2)


def _items(fs, group: str, locker: str):
    """The ``items`` value GetRecord serves for ``locker``, or None when no record is served."""
    got = fs.get_record(FeatureGroupName=group, RecordIdentifierValueAsString=locker)
    if not got.get("Record"):
        return None
    return {f["FeatureName"]: f["ValueAsString"] for f in got["Record"]}["items"]


def _served_within(fs, group: str, locker: str, budget_s: float):
    """Poll GetRecord until ``locker`` is served, returning its ``items`` value."""
    deadline = time.monotonic() + budget_s
    while True:
        value = _items(fs, group, locker)
        if value is not None:
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"record {locker!r} was never served within {budget_s:.0f} s")
        time.sleep(1)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A BatchWriteRecord entry targeting the OfflineStore of a group without one is refused alone
    in Errors[], carrying its entry as sent, while its OnlineStore sibling is written.

    Reference: https://docs.aws.amazon.com/sagemaker/latest/APIReference/API_feature_store_BatchWriteRecordEntry.html
    """
    sm = ctx.client("sagemaker")
    fs = ctx.client("sagemaker-featurestore-runtime")
    group = _ready_group(ctx, sm)
    opened = f"{time.time():.3f}"

    def record(locker: str, items: int) -> list:
        return [
            {"FeatureName": "locker", "ValueAsString": locker},
            {"FeatureName": "opened", "ValueAsString": opened},
            {"FeatureName": "items", "ValueAsString": str(items)},
        ]

    refused_entry = {"FeatureGroupName": group, "Record": record("locker-offline", 3),
                     "TargetStores": ["OfflineStore"]}
    online_entry = {"FeatureGroupName": group, "Record": record("locker-online", 5),
                    "TargetStores": ["OnlineStore"]}
    resp = fs.batch_write_record(Entries=[refused_entry, online_entry])
    status = resp["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 200, f"a batch with one refusable entry answered HTTP {status}, expected 200"
    assert resp["UnprocessedEntries"] == [], (
        f"the refused entry was returned as retryable: {resp['UnprocessedEntries']!r}"
    )
    assert len(resp["Errors"]) == 1, f"expected exactly one Errors row, got {resp['Errors']!r}"
    err = resp["Errors"][0]
    assert err["Entry"] == refused_entry, (
        f"the Errors row carries {err['Entry']!r}, not the entry that was refused"
    )
    got = (err["ErrorCode"], err["ErrorMessage"])
    assert got == ("ValidationError", "Validation Error: Provided TargetStores: [OfflineStore] aren't enabled."), (
        f"the entry was refused with {got!r}"
    )

    assert _served_within(fs, group, "locker-online", 60.0) == "5", (
        "the OnlineStore sibling was stored with another value"
    )
    assert _items(fs, group, "locker-offline") is None, "the refused entry was stored anyway"

    # The same record with no TargetStores goes to every store the group has: its online store.
    retry = fs.batch_write_record(
        Entries=[{"FeatureGroupName": group, "Record": record("locker-offline", 3)}]
    )
    assert retry["Errors"] == [] and retry["UnprocessedEntries"] == [], (
        f"the entry without TargetStores was refused: {retry['Errors']!r}"
    )
    assert _served_within(fs, group, "locker-offline", 60.0) == "3", (
        "the corrected entry was stored with another value"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
