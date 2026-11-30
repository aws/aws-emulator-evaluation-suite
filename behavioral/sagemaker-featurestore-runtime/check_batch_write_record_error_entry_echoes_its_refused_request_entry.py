"""batch-write-record-error-entry-echoes-its-refused-request-entry."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-write-record-error-entry-echoes-its-refused-request-entry"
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


def _ready_group(ctx, sm) -> str:
    """A Created online feature group: identifier ``order_ref``, event time ``placed``."""
    name = ctx.unique_name("sim2real-fsecho-")
    sm.create_feature_group(
        FeatureGroupName=name,
        RecordIdentifierFeatureName="order_ref",
        EventTimeFeatureName="placed",
        FeatureDefinitions=[
            {"FeatureName": "order_ref", "FeatureType": "String"},
            {"FeatureName": "placed", "FeatureType": "Fractional"},
            {"FeatureName": "basket", "FeatureType": "Integral"},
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
        assert status == "Creating", f"feature group reached {status!r}, not 'Created'"
        if time.monotonic() > deadline:
            raise AssertionError(f"feature group was still {status!r} after {budget:.0f}s")
        time.sleep(2)


def _read_back(fs, group: str, ref: str):
    rec = fs.get_record(FeatureGroupName=group, RecordIdentifierValueAsString=ref).get("Record")
    return None if rec is None else {f["FeatureName"]: f.get("ValueAsString") for f in rec}


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Each BatchWriteRecord error carries the refused request entry unchanged, so a caller can match it
    back, while the valid entries interleaved with it are written and the refused ones are not.

    Reference: https://docs.aws.amazon.com/sagemaker/latest/APIReference/API_feature_store_BatchWriteRecord.html
    """
    sm = ctx.client("sagemaker")
    fs = ctx.client("sagemaker-featurestore-runtime")
    group = _ready_group(ctx, sm)
    when = f"{time.time():.3f}"

    def good(ref: str, basket: str) -> dict:
        return {
            "FeatureGroupName": group,
            "Record": [
                {"FeatureName": "order_ref", "ValueAsString": ref},
                {"FeatureName": "placed", "ValueAsString": when},
                {"FeatureName": "basket", "ValueAsString": basket},
            ],
        }

    no_time = {
        "FeatureGroupName": group,
        "Record": [
            {"FeatureName": "order_ref", "ValueAsString": "ord-no-time"},
            {"FeatureName": "basket", "ValueAsString": "2"},
        ],
    }
    list_for_scalar = {
        "FeatureGroupName": group,
        "Record": [
            {"FeatureName": "order_ref", "ValueAsString": "ord-list"},
            {"FeatureName": "placed", "ValueAsString": when},
            {"FeatureName": "basket", "ValueAsStringList": ["3"]},
        ],
    }
    entries = [good("ord-a", "11"), no_time, good("ord-b", "12"), list_for_scalar, good("ord-c", "13")]
    resp = fs.batch_write_record(Entries=entries)
    assert resp["UnprocessedEntries"] == [], f"UnprocessedEntries was {resp['UnprocessedEntries']!r}, expected []"

    want = [
        (
            no_time,
            "ValidationError",
            "Validation Error: Provided Record doesn't contain a required FeatureValue. "
            "Provide a FeatureValue with the name [placed].",
        ),
        (list_for_scalar, "ValidationError", "Validation Error: ValueAsString required for feature [basket]."),
    ]
    got = resp["Errors"]
    assert len(got) == len(want), f"expected {len(want)} errors, got {len(got)}: {got!r}"
    for entry, code, message in want:
        hits = [e for e in got if e["Entry"] == entry]
        assert len(hits) == 1, (
            f"expected one error echoing entry {entry['Record'][0]['ValueAsString']!r} verbatim, "
            f"got {len(hits)} among {got!r}"
        )
        assert (hits[0]["ErrorCode"], hits[0]["ErrorMessage"]) == (code, message), (
            f"entry {entry['Record'][0]['ValueAsString']!r} reported "
            f"{(hits[0]['ErrorCode'], hits[0]['ErrorMessage'])!r}, expected {(code, message)!r}"
        )

    for ref, basket in (("ord-a", "11"), ("ord-b", "12"), ("ord-c", "13")):
        deadline = time.monotonic() + 60.0
        while (stored := _read_back(fs, group, ref)) is None:
            if time.monotonic() > deadline:
                raise AssertionError(f"accepted entry {ref!r} never became readable")
            time.sleep(1)
        expected = {"order_ref": ref, "placed": when, "basket": basket}
        assert stored == expected, f"accepted entry {ref!r} reads back as {stored!r}, expected {expected!r}"
    for ref in ("ord-no-time", "ord-list"):
        stored = _read_back(fs, group, ref)
        assert stored is None, f"refused entry {ref!r} was stored anyway: {stored!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
