"""batch-get-record-empty-identifiers-rejected-one-hundred-served."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-record-empty-identifiers-rejected-one-hundred-served"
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


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """BatchGetRecord refuses an empty Identifiers list with ValidationException and serves a list of
    exactly 100 identifiers: the stored record, and a per-identifier error for each unknown group.
    """
    sm = ctx.client("sagemaker")
    fsr = ctx.client("sagemaker-featurestore-runtime")
    unchecked = ctx.client("sagemaker-featurestore-runtime", config=Config(parameter_validation=False))
    group = ctx.unique_name("sim2real-fsbc-")
    sm.create_feature_group(
        FeatureGroupName=group,
        RecordIdentifierFeatureName="parcel_id",
        EventTimeFeatureName="scanned_at",
        FeatureDefinitions=[
            {"FeatureName": "parcel_id", "FeatureType": "String"},
            {"FeatureName": "scanned_at", "FeatureType": "String"},
            {"FeatureName": "depot", "FeatureType": "String"},
        ],
        OnlineStoreConfig={"EnableOnlineStore": True},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda g=group: _drop_group(sm, g))
    _await_created(sm, group, _cap(ctx, 300.0, 120.0))

    stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    fsr.put_record(
        FeatureGroupName=group,
        Record=[
            {"FeatureName": "parcel_id", "ValueAsString": "p-12"},
            {"FeatureName": "scanned_at", "ValueAsString": stamp},
            {"FeatureName": "depot", "ValueAsString": "harbour"},
        ],
    )

    got = _refusal(lambda: unchecked.batch_get_record(Identifiers=[]))
    want = (
        "ValidationException",
        "1 validation error detected: Value '[]' at 'identifiers' failed to satisfy constraint: "
        "Member must have length greater than or equal to 1",
    )
    assert got == want, f"an empty Identifiers list was answered {got!r}, expected {want!r}"

    # Identifiers may not repeat a group, so the other 99 name distinct groups that were never created.
    unknown = [f"{group}-u{i:02d}" for i in range(99)]
    identifiers = [{"FeatureGroupName": group, "RecordIdentifiersValueAsString": ["p-12"]}] + [
        {"FeatureGroupName": name, "RecordIdentifiersValueAsString": ["p-12"]} for name in unknown
    ]
    assert len(identifiers) == 100, f"built {len(identifiers)} identifiers, expected 100"
    answer = _until(
        lambda: fsr.batch_get_record(Identifiers=identifiers),
        lambda resp: bool(resp["Records"]),
        _cap(ctx, 30.0, 90.0),
    )

    records = [
        (r["FeatureGroupName"], r["RecordIdentifierValueAsString"],
         {f["FeatureName"]: f["ValueAsString"] for f in r["Record"]})
        for r in answer["Records"]
    ]
    assert records == [(group, "p-12", {"parcel_id": "p-12", "scanned_at": stamp, "depot": "harbour"})], (
        f"a 100-identifier batch served records {records!r}, expected the one stored record"
    )
    arn_prefix = f"arn:aws:sagemaker:{ctx.region}:{ctx.account}:feature-group"
    errors = sorted(
        (e["FeatureGroupName"], e["RecordIdentifierValueAsString"], e["ErrorCode"], e["ErrorMessage"])
        for e in answer["Errors"]
    )
    expected = sorted(
        (name, "p-12", "ValidationError",
         f"Resource Not Found: Amazon SageMaker can't find a FeatureGroup with name [{arn_prefix}/{name}].")
        for name in unknown
    )
    assert errors == expected, (
        f"expected one ResourceNotFound-worded ValidationError per unknown group ({len(expected)}), got "
        f"{len(errors)} rows with codes {sorted({e[2] for e in errors})!r}"
    )
    assert answer["UnprocessedIdentifiers"] == [], (
        f"a 100-identifier batch left identifiers unprocessed: {answer['UnprocessedIdentifiers']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
