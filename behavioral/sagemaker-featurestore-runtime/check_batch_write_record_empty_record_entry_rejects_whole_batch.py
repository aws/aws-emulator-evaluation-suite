"""batch-write-record-empty-record-entry-rejects-whole-batch."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-write-record-empty-record-entry-rejects-whole-batch"
GROUP = "validation"
SERVICES = ["sagemaker-featurestore-runtime"]


def _cap(ctx, wanted: float, margin: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - margin))


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused, but it answered {answer!r}")


def _drop_group(sm, name: str) -> None:
    """Delete the feature group, then poll until DescribeFeatureGroup no longer finds it."""
    try:
        sm.delete_feature_group(FeatureGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFound":
            raise
    deadline = time.monotonic() + 240.0
    while True:
        try:
            sm.describe_feature_group(FeatureGroupName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFound":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"feature group {name} still described 240 s after its delete")
        time.sleep(2.0)


def _await_created(sm, name: str, budget_s: float) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        status = sm.describe_feature_group(FeatureGroupName=name)["FeatureGroupStatus"]
        if status == "Created":
            return
        if status != "Creating":
            raise AssertionError(f"feature group {name} reached {status!r} instead of 'Created'")
        if time.monotonic() > deadline:
            raise AssertionError(f"feature group {name} still Creating after {budget_s:.0f} s")
        time.sleep(2.0)
def _until(read, done, budget_s: float):
    """Re-read until ``done(value)`` holds; a fresh write may take a moment to be served."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"still not served after {budget_s:.0f} s; last answer {value!r}")
        time.sleep(1.0)


def _entry(group: str, device: str, stamp: str, reading: str) -> dict:
    return {
        "FeatureGroupName": group,
        "Record": [
            {"FeatureName": "device_id", "ValueAsString": device},
            {"FeatureName": "read_at", "ValueAsString": stamp},
            {"FeatureName": "celsius", "ValueAsString": reading},
        ],
    }


def _stored(fsr, group: str, device: str) -> dict:
    answer = fsr.get_record(FeatureGroupName=group, RecordIdentifierValueAsString=device)
    return {f["FeatureName"]: f["ValueAsString"] for f in answer.get("Record", [])}


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """BatchWriteRecord with one entry whose Record is empty is refused whole with ValidationException,
    so its valid sibling entry is never written; the same batch with that entry filled in writes both.
    """
    sm = ctx.client("sagemaker")
    fsr = ctx.client("sagemaker-featurestore-runtime")
    unchecked = ctx.client("sagemaker-featurestore-runtime", config=Config(parameter_validation=False))
    group = ctx.unique_name("sim2real-fsbw-")
    sm.create_feature_group(
        FeatureGroupName=group,
        RecordIdentifierFeatureName="device_id",
        EventTimeFeatureName="read_at",
        FeatureDefinitions=[
            {"FeatureName": "device_id", "FeatureType": "String"},
            {"FeatureName": "read_at", "FeatureType": "String"},
            {"FeatureName": "celsius", "FeatureType": "String"},
        ],
        OnlineStoreConfig={"EnableOnlineStore": True},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda g=group: _drop_group(sm, g))
    _await_created(sm, group, _cap(ctx, 300.0, 120.0))

    stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    got = _refusal(
        lambda: unchecked.batch_write_record(
            Entries=[_entry(group, "dev-x", stamp, "21.5"), {"FeatureGroupName": group, "Record": []}]
        )
    )
    want = (
        "ValidationException",
        "1 validation error detected: Value '[]' at 'entries.2.member.record' failed to satisfy "
        "constraint: Member must have length greater than or equal to 1",
    )
    assert got == want, f"a batch whose second entry has an empty Record was answered {got!r}, expected {want!r}"
    answer = fsr.batch_write_record(
        Entries=[_entry(group, "dev-a", stamp, "21.5"), _entry(group, "dev-b", stamp, "19.0")]
    )
    assert answer["Errors"] == [] and answer["UnprocessedEntries"] == [], (
        f"the filled-in batch reported errors {answer['Errors']!r} and unprocessed {answer['UnprocessedEntries']!r}"
    )
    written = _until(
        lambda: {d: _stored(fsr, group, d) for d in ("dev-a", "dev-b")},
        lambda seen: all(seen.values()),
        _cap(ctx, 30.0, 90.0),
    )
    assert written == {
        "dev-a": {"device_id": "dev-a", "read_at": stamp, "celsius": "21.5"},
        "dev-b": {"device_id": "dev-b", "read_at": stamp, "celsius": "19.0"},
    }, f"after the filled-in batch the stored records were {written!r}"
    # Writes made after the refusal are now served, so a late copy of the refused sibling would be too.
    sibling = _stored(fsr, group, "dev-x")
    assert sibling == {}, f"the valid entry of the refused batch was written anyway: {sibling!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
