"""batch-get-record-absent-group-refused-per-identifier-beside-records."""
from __future__ import annotations

import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "batch-get-record-absent-group-refused-per-identifier-beside-records"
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
    """An online-only feature group keyed by ``device`` with event time ``read_at``."""
    name = ctx.unique_name("sim2real-fsg-")
    sm.create_feature_group(
        FeatureGroupName=name,
        RecordIdentifierFeatureName="device",
        EventTimeFeatureName="read_at",
        FeatureDefinitions=[
            {"FeatureName": "device", "FeatureType": "String"},
            {"FeatureName": "read_at", "FeatureType": "Fractional"},
            {"FeatureName": "celsius", "FeatureType": "Fractional"},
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


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """BatchGetRecord naming a missing feature group beside an existing one returns the existing
    records and one Errors[] row per requested identifier of the missing group, none unprocessed.
    """
    sm = ctx.client("sagemaker")
    rt = ctx.client("sagemaker-featurestore-runtime")
    group = _online_group(ctx, sm)
    missing = ctx.unique_name("sim2real-fsg-none-")
    stamp = f"{time.time():.3f}"
    readings = {"dev-north": "21.5", "dev-south": "18.25"}
    for device, celsius in readings.items():
        rt.put_record(
            FeatureGroupName=group,
            Record=[
                {"FeatureName": "device", "ValueAsString": device},
                {"FeatureName": "read_at", "ValueAsString": stamp},
                {"FeatureName": "celsius", "ValueAsString": celsius},
            ],
        )

    identifiers = [
        {"FeatureGroupName": group, "RecordIdentifiersValueAsString": sorted(readings)},
        {"FeatureGroupName": missing, "RecordIdentifiersValueAsString": ["dev-east", "dev-west"]},
    ]
    deadline = time.monotonic() + 60
    while True:
        resp = rt.batch_get_record(Identifiers=identifiers)
        if len(resp["Records"]) == len(readings):
            break
        assert len(resp["Records"]) < len(readings), f"more records than written: {resp['Records']!r}"
        assert time.monotonic() < deadline, f"written records unreadable after 60 s: {resp['Records']!r}"
        time.sleep(1)

    got_records = {}
    for item in resp["Records"]:
        assert item["FeatureGroupName"] == group, (
            f"a record came back under another group name, shape {len(item['FeatureGroupName'])} chars"
        )
        got_records[item["RecordIdentifierValueAsString"]] = {
            fv["FeatureName"]: fv["ValueAsString"] for fv in item["Record"]
        }
    want_records = {
        d: {"device": d, "read_at": stamp, "celsius": c} for d, c in readings.items()
    }
    assert got_records == want_records, f"records read {got_records!r}, expected {want_records!r}"

    assert resp["UnprocessedIdentifiers"] == [], (
        f"refused identifiers landed as unprocessed: {resp['UnprocessedIdentifiers']!r}"
    )
    message = (
        "Resource Not Found: Amazon SageMaker can't find a FeatureGroup with name "
        f"[arn:aws:sagemaker:{ctx.region}:{ctx.account}:feature-group/{missing}]."
    )
    rows = sorted(
        (e["FeatureGroupName"] == missing, e["RecordIdentifierValueAsString"], e["ErrorCode"],
         e["ErrorMessage"] == message)
        for e in resp["Errors"]
    )
    want_rows = [(True, "dev-east", "ValidationError", True), (True, "dev-west", "ValidationError", True)]
    assert rows == want_rows, (
        f"Errors rows as (missing group, identifier, code, exact message) were {rows!r}"
    )
    for err in resp["Errors"]:
        got = (err["ErrorCode"], err["ErrorMessage"])
        shown = got[1].replace(ctx.account, "<account>")
        assert got == ("ValidationError", message), f"identifier refused with {got[0]!r}: {shown!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
