"""batch-get-record-every-identifier-refused-answers-errors-only."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-record-every-identifier-refused-answers-errors-only"
GROUP = "batch-operations"
SERVICES = ["sagemaker-featurestore-runtime"]


def _budget(ctx, cap_s: float, reserve_s: float = 0.0) -> float:
    """Seconds a wait may take: ``cap_s``, cut to the check's remaining time less ``reserve_s``
    but never under 5 s; ``cap_s`` when the check runs without a budget."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(5.0, min(cap_s, left - reserve_s))


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _new_group(ctx, sm) -> str:
    """A Created online feature group keyed by ``device`` with a String ``firmware`` feature."""
    name = ctx.unique_name("sim2real-fsnone-")
    sm.create_feature_group(
        FeatureGroupName=name,
        RecordIdentifierFeatureName="device",
        EventTimeFeatureName="booted",
        FeatureDefinitions=[
            {"FeatureName": "device", "FeatureType": "String"},
            {"FeatureName": "booted", "FeatureType": "Fractional"},
            {"FeatureName": "firmware", "FeatureType": "String"},
        ],
        OnlineStoreConfig={"EnableOnlineStore": True},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: sm.delete_feature_group(FeatureGroupName=name), "ResourceNotFound"))
    budget = _budget(ctx, 600.0, 60.0)
    deadline = time.monotonic() + budget
    while True:
        status = sm.describe_feature_group(FeatureGroupName=name)["FeatureGroupStatus"]
        if status == "Created":
            return name
        assert status == "Creating", f"feature group entered {status!r} on its way to 'Created'"
        if time.monotonic() > deadline:
            raise AssertionError(f"feature group stayed {status!r} for {budget:.0f}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A BatchGetRecord whose every identifier is refused, one naming a missing group and one an unknown
    feature, still answers 200 with no Records, one Errors row each and no UnprocessedIdentifiers.

    Reference: https://docs.aws.amazon.com/sagemaker/latest/APIReference/API_feature_store_BatchGetRecord.html
    """
    sm = ctx.client("sagemaker")
    fs = ctx.client("sagemaker-featurestore-runtime")
    group = _new_group(ctx, sm)
    gone = ctx.unique_name("sim2real-fsvoid-")
    booted = f"{time.time():.3f}"
    fs.put_record(
        FeatureGroupName=group,
        Record=[
            {"FeatureName": "device", "ValueAsString": "dev-7"},
            {"FeatureName": "booted", "ValueAsString": booted},
            {"FeatureName": "firmware", "ValueAsString": "2.4.1"},
        ],
    )

    # The legal neighbour: the same identifier asking for a feature the group defines.
    deadline = time.monotonic() + 60.0
    while True:
        ok = fs.batch_get_record(
            Identifiers=[{"FeatureGroupName": group, "RecordIdentifiersValueAsString": ["dev-7"], "FeatureNames": ["firmware"]}]
        )
        if ok["Records"]:
            break
        assert ok["Errors"] == [], f"the valid identifier was refused: {ok['Errors']!r}"
        if time.monotonic() > deadline:
            raise AssertionError("the written record never appeared in BatchGetRecord")
        time.sleep(1)
    values = [{f["FeatureName"]: f["ValueAsString"] for f in r["Record"]} for r in ok["Records"]]
    assert values == [{"firmware": "2.4.1"}], f"the valid identifier returned {values!r}"

    resp = fs.batch_get_record(
        Identifiers=[
            {"FeatureGroupName": gone, "RecordIdentifiersValueAsString": ["dev-1"]},
            {"FeatureGroupName": group, "RecordIdentifiersValueAsString": ["dev-7"], "FeatureNames": ["voltage"]},
        ]
    )
    status = resp["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 200, f"a batch with no servable identifier answered HTTP {status}, expected 200"
    assert resp["Records"] == [], f"Records should be empty when every identifier is refused, got {resp['Records']!r}"
    assert resp["UnprocessedIdentifiers"] == [], (
        f"refused identifiers were returned as UnprocessedIdentifiers: {resp['UnprocessedIdentifiers']!r}"
    )
    rows = sorted(
        (e["FeatureGroupName"], e["RecordIdentifierValueAsString"], e["ErrorCode"], e["ErrorMessage"])
        for e in resp["Errors"]
    )
    want = sorted(
        [
            (
                gone,
                "dev-1",
                "ValidationError",
                "Resource Not Found: Amazon SageMaker can't find a FeatureGroup with name "
                f"[arn:aws:sagemaker:{ctx.region}:{ctx.account}:feature-group/{gone}].",
            ),
            (
                group,
                "dev-7",
                "ValidationError",
                f"Validation Error: Provided FeatureName(s) [voltage] doesn't exist in FeatureGroup [{group}].",
            ),
        ]
    )
    assert rows == want, f"Errors held {rows!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
