"""batch-get-record-missing-group-identifiers-refused-beside-records."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-record-missing-group-identifiers-refused-beside-records"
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


def _feature_group(ctx, sm) -> str:
    """A Created online feature group keyed by ``member``."""
    name = ctx.unique_name("sim2real-fsget-")
    sm.create_feature_group(
        FeatureGroupName=name,
        RecordIdentifierFeatureName="member",
        EventTimeFeatureName="as_of",
        FeatureDefinitions=[
            {"FeatureName": "member", "FeatureType": "String"},
            {"FeatureName": "as_of", "FeatureType": "Fractional"},
            {"FeatureName": "tier", "FeatureType": "String"},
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
        assert status == "Creating", f"feature group moved to {status!r} rather than 'Created'"
        if time.monotonic() > deadline:
            raise AssertionError(f"feature group not Created within {budget:.0f}s, last {status!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """BatchGetRecord answers every identifier under a missing feature group with its own Errors row,
    beside the records it serves from an existing group, and leaves UnprocessedIdentifiers empty.

    Reference: https://docs.aws.amazon.com/sagemaker/latest/APIReference/API_feature_store_BatchGetRecord.html
    """
    sm = ctx.client("sagemaker")
    fs = ctx.client("sagemaker-featurestore-runtime")
    group = _feature_group(ctx, sm)
    absent_group = ctx.unique_name("sim2real-fsnogroup-")
    as_of = f"{time.time():.3f}"
    fs.put_record(
        FeatureGroupName=group,
        Record=[
            {"FeatureName": "member", "ValueAsString": "m-gold"},
            {"FeatureName": "as_of", "ValueAsString": as_of},
            {"FeatureName": "tier", "ValueAsString": "gold"},
        ],
    )
    deadline = time.monotonic() + 60.0
    while "Record" not in fs.get_record(FeatureGroupName=group, RecordIdentifierValueAsString="m-gold"):
        if time.monotonic() > deadline:
            raise AssertionError("the written record never became readable through GetRecord")
        time.sleep(1)

    resp = fs.batch_get_record(
        Identifiers=[
            {"FeatureGroupName": group, "RecordIdentifiersValueAsString": ["m-gold", "m-unknown"]},
            {"FeatureGroupName": absent_group, "RecordIdentifiersValueAsString": ["m-x", "m-y"]},
        ]
    )
    served = [
        (r["FeatureGroupName"], r["RecordIdentifierValueAsString"], {f["FeatureName"]: f["ValueAsString"] for f in r["Record"]})
        for r in resp["Records"]
    ]
    assert served == [(group, "m-gold", {"member": "m-gold", "as_of": as_of, "tier": "gold"})], (
        f"Records held {served!r}, expected only m-gold from the existing group"
    )
    message = (
        "Resource Not Found: Amazon SageMaker can't find a FeatureGroup with name "
        f"[arn:aws:sagemaker:{ctx.region}:{ctx.account}:feature-group/{absent_group}]."
    )
    rows = sorted(
        (e["FeatureGroupName"], e["RecordIdentifierValueAsString"], e["ErrorCode"], e["ErrorMessage"])
        for e in resp["Errors"]
    )
    keys = [(g, rid) for g, rid, _, _ in rows]
    assert keys == [(absent_group, "m-x"), (absent_group, "m-y")], (
        f"Errors named {keys!r}, expected one row per identifier of the missing group"
    )
    for _, rid, code, text in rows:
        assert (code, text) == ("ValidationError", message), f"identifier {rid!r} was refused as {(code, text)!r}"
    assert resp["UnprocessedIdentifiers"] == [], (
        f"refused identifiers came back as retryable UnprocessedIdentifiers: {resp['UnprocessedIdentifiers']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
