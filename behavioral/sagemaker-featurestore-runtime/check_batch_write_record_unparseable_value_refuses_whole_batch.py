"""batch-write-record-unparseable-value-refuses-whole-batch."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-write-record-unparseable-value-refuses-whole-batch"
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


def _refusal(fn) -> tuple:
    """``(status, code, message)`` of the error ``fn`` raises; a success raises, quoting the answer."""
    try:
        result = fn()
    except ClientError as exc:
        status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
        return status, exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the batch to be refused outright, it answered {result!r}")


def _group(ctx, sm) -> str:
    """A Created online feature group with an Integral ``reading`` feature."""
    name = ctx.unique_name("sim2real-fsparse-")
    sm.create_feature_group(
        FeatureGroupName=name,
        RecordIdentifierFeatureName="sensor",
        EventTimeFeatureName="taken",
        FeatureDefinitions=[
            {"FeatureName": "sensor", "FeatureType": "String"},
            {"FeatureName": "taken", "FeatureType": "Fractional"},
            {"FeatureName": "reading", "FeatureType": "Integral"},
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
        assert status == "Creating", f"feature group status {status!r}, expected to reach 'Created'"
        if time.monotonic() > deadline:
            raise AssertionError(f"feature group not Created after {budget:.0f}s (last {status!r})")
        time.sleep(2)


def _value(fs, group: str, sensor: str):
    rec = fs.get_record(FeatureGroupName=group, RecordIdentifierValueAsString=sensor).get("Record")
    return None if rec is None else {f["FeatureName"]: f.get("ValueAsString") for f in rec}


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A value that cannot parse as its Integral feature refuses the whole BatchWriteRecord with 400
    and writes no sibling, whereas an entry missing its event time is refused alone in Errors.

    Reference: https://docs.aws.amazon.com/sagemaker/latest/APIReference/API_feature_store_BatchWriteRecord.html
    """
    sm = ctx.client("sagemaker")
    fs = ctx.client("sagemaker-featurestore-runtime")
    group = _group(ctx, sm)
    at = f"{time.time():.3f}"

    def entry(sensor: str, reading: str, *, timed: bool = True) -> dict:
        values = [{"FeatureName": "sensor", "ValueAsString": sensor}]
        if timed:
            values.append({"FeatureName": "taken", "ValueAsString": at})
        values.append({"FeatureName": "reading", "ValueAsString": reading})
        return {"FeatureGroupName": group, "Record": values}

    got = _refusal(lambda: fs.batch_write_record(Entries=[entry("probe-1", "40"), entry("probe-2", "forty")]))
    assert got == (
        400,
        "ValidationError",
        "Validation Error: Attempted to parse the feature value for the feature named [reading] into a "
        "FeatureValue of type Integral. The provided value must be within the range of a 64 bit signed integer.",
    ), f"an unparseable Integral value was refused as {got!r}"

    # The same valid sibling beside an entry refused on its own is written; once it reads back,
    # the refused batch's copy had as long to appear.
    mixed = fs.batch_write_record(Entries=[entry("probe-3", "41"), entry("probe-4", "42", timed=False)])
    assert mixed["UnprocessedEntries"] == [], f"UnprocessedEntries was {mixed['UnprocessedEntries']!r}"
    refused = [(e["Entry"]["Record"][0]["ValueAsString"], e["ErrorCode"], e["ErrorMessage"]) for e in mixed["Errors"]]
    assert refused == [
        (
            "probe-4",
            "ValidationError",
            "Validation Error: Provided Record doesn't contain a required FeatureValue. "
            "Provide a FeatureValue with the name [taken].",
        )
    ], f"the entry without an event time was reported as {refused!r}"
    deadline = time.monotonic() + 60.0
    while (kept := _value(fs, group, "probe-3")) is None:
        if time.monotonic() > deadline:
            raise AssertionError("the valid entry beside a per-entry refusal never became readable")
        time.sleep(1)
    assert kept == {"sensor": "probe-3", "taken": at, "reading": "41"}, f"probe-3 reads back as {kept!r}"
    for sensor in ("probe-1", "probe-2", "probe-4"):
        stray = _value(fs, group, sensor)
        assert stray is None, f"{sensor!r} from a refused write was stored: {stray!r}"

    fixed = fs.batch_write_record(Entries=[entry("probe-1", "40"), entry("probe-2", "44")])
    assert fixed["Errors"] == [] and fixed["UnprocessedEntries"] == [], f"the corrected batch answered {fixed!r}"
    for sensor, reading in (("probe-1", "40"), ("probe-2", "44")):
        deadline = time.monotonic() + 60.0
        while (now := _value(fs, group, sensor)) is None:
            if time.monotonic() > deadline:
                raise AssertionError(f"{sensor!r} from the corrected batch never became readable")
            time.sleep(1)
        assert now == {"sensor": sensor, "taken": at, "reading": reading}, f"{sensor!r} reads back as {now!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
