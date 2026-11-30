"""batch-write-record-every-entry-refused-answers-errors-not-unprocessed."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-write-record-every-entry-refused-answers-errors-not-unprocessed"
GROUP = "batch-operations"
SERVICES = ["sagemaker-featurestore-runtime"]


def _wait_budget(ctx, reserve_s: float, default_s: float = 900.0) -> float:
    """The time left less ``reserve_s`` for the steps after a wait, but never under half the time left."""
    left = ctx.time_left()
    left = default_s if left is None else left
    return max(left - reserve_s, left / 2)


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _online_group(ctx, sm) -> str:
    """An online-only feature group keyed by ``sku`` with event time ``seen_at``, once Created."""
    name = ctx.unique_name("sim2real-fsall-")
    sm.create_feature_group(
        FeatureGroupName=name,
        RecordIdentifierFeatureName="sku",
        EventTimeFeatureName="seen_at",
        FeatureDefinitions=[
            {"FeatureName": "sku", "FeatureType": "String"},
            {"FeatureName": "seen_at", "FeatureType": "Fractional"},
            {"FeatureName": "units", "FeatureType": "Integral"},
        ],
        OnlineStoreConfig={"EnableOnlineStore": True},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: sm.delete_feature_group(FeatureGroupName=name), "ResourceNotFound"))
    budget = min(600.0, _wait_budget(ctx, 60.0, 600.0))
    deadline = time.monotonic() + budget
    while True:
        status = sm.describe_feature_group(FeatureGroupName=name)["FeatureGroupStatus"]
        if status == "Created":
            return name
        assert status == "Creating", f"feature group went to {status!r} instead of 'Created'"
        if time.monotonic() > deadline:
            raise AssertionError(f"feature group still {status!r} after {budget:.0f}s")
        time.sleep(2)


def _stored(fs, group: str, sku: str):
    """The online record for ``sku`` as a name->value dict, or None when the store has none."""
    rec = fs.get_record(FeatureGroupName=group, RecordIdentifierValueAsString=sku).get("Record")
    if rec is None:
        return None
    return {f["FeatureName"]: f.get("ValueAsString") for f in rec}


def _await_stored(fs, group: str, sku: str) -> dict:
    deadline = time.monotonic() + 60.0
    while True:
        got = _stored(fs, group, sku)
        if got is not None:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"record {sku!r} never became readable in the online store")
        time.sleep(1)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A BatchWriteRecord whose every entry is invalid still answers 200, reporting each entry in
    Errors with its own reason while UnprocessedEntries stays empty, and writes none of those aimed
    at the existing group.

    Reference: https://docs.aws.amazon.com/sagemaker/latest/APIReference/API_feature_store_BatchWriteRecord.html
    """
    sm = ctx.client("sagemaker")
    fs = ctx.client("sagemaker-featurestore-runtime")
    group = _online_group(ctx, sm)
    missing_group = ctx.unique_name("sim2real-fsabsent-")
    stamp = f"{time.time():.3f}"

    def row(sku: str, *, omit: str = "", extra: tuple = ()) -> list:
        values = [
            {"FeatureName": "sku", "ValueAsString": sku},
            {"FeatureName": "seen_at", "ValueAsString": stamp},
            {"FeatureName": "units", "ValueAsString": "7"},
        ]
        return [v for v in values if v["FeatureName"] != omit] + list(extra)

    refused = [
        {"FeatureGroupName": missing_group, "Record": row("sku-orphan")},
        {"FeatureGroupName": group, "Record": row("sku-stray", extra=({"FeatureName": "colour", "ValueAsString": "red"},))},
        {"FeatureGroupName": group, "Record": row("sku-untimed", omit="seen_at")},
    ]
    resp = fs.batch_write_record(Entries=refused)
    status = resp["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 200, f"an all-invalid batch answered HTTP {status}, expected 200 with per-entry errors"
    assert resp["UnprocessedEntries"] == [], (
        f"invalid entries were returned as retryable UnprocessedEntries: {resp['UnprocessedEntries']!r}"
    )

    expected = {
        "sku-orphan": (
            "ValidationError",
            "Resource Not Found: Amazon SageMaker can't find a FeatureGroup with name "
            f"[arn:aws:sagemaker:{ctx.region}:{ctx.account}:feature-group/{missing_group}].",
        ),
        "sku-stray": (
            "ValidationError",
            "Validation Error: Provided values for Feature(s) contain invalid entries which don't "
            f"exist in FeatureGroup [{group}].",
        ),
        "sku-untimed": (
            "ValidationError",
            "Validation Error: Provided Record doesn't contain a required FeatureValue. "
            "Provide a FeatureValue with the name [seen_at].",
        ),
    }
    by_sku = {}
    for err in resp["Errors"]:
        sku = next(v["ValueAsString"] for v in err["Entry"]["Record"] if v["FeatureName"] == "sku")
        by_sku.setdefault(sku, []).append((err["ErrorCode"], err["ErrorMessage"]))
    assert sorted(by_sku) == sorted(expected), (
        f"Errors named records {sorted(by_sku)!r}, expected exactly {sorted(expected)!r}"
    )
    for sku, want in expected.items():
        assert by_sku[sku] == [want], f"entry {sku!r} was reported as {by_sku[sku]!r}, expected [{want!r}]"

    # A valid write in the same group bounds how long a stray write could take to show.
    control = fs.batch_write_record(Entries=[{"FeatureGroupName": group, "Record": row("sku-control")}])
    assert control["Errors"] == [] and control["UnprocessedEntries"] == [], (
        f"the valid control batch was not fully accepted: {control!r}"
    )
    _await_stored(fs, group, "sku-control")
    for sku in ("sku-stray", "sku-untimed"):
        leaked = _stored(fs, group, sku)
        assert leaked is None, f"refused entry {sku!r} was written anyway: {leaked!r}"

    fixed = fs.batch_write_record(
        Entries=[
            {"FeatureGroupName": group, "Record": row("sku-stray")},
            {"FeatureGroupName": group, "Record": row("sku-untimed")},
        ]
    )
    assert fixed["Errors"] == [] and fixed["UnprocessedEntries"] == [], (
        f"the corrected entries were not accepted: {fixed!r}"
    )
    for sku in ("sku-stray", "sku-untimed"):
        got = _await_stored(fs, group, sku)
        want = {"sku": sku, "seen_at": stamp, "units": "7"}
        assert got == want, f"corrected record {sku!r} reads back as {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
