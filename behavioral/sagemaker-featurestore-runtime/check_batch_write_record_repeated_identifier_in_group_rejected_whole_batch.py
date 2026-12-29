"""batch-write-record-repeated-identifier-in-group-rejected-whole-batch."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-write-record-repeated-identifier-in-group-rejected-whole-batch"
GROUP = "batch-operations"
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


def _start_group(ctx, sm) -> str:
    """Create an online-only feature group keyed by ``meter``; the caller waits for it."""
    name = ctx.unique_name("sim2real-fsdup-")
    sm.create_feature_group(
        FeatureGroupName=name,
        RecordIdentifierFeatureName="meter",
        EventTimeFeatureName="read",
        FeatureDefinitions=[
            {"FeatureName": "meter", "FeatureType": "String"},
            {"FeatureName": "read", "FeatureType": "Fractional"},
            {"FeatureName": "kwh", "FeatureType": "Integral"},
        ],
        OnlineStoreConfig={"EnableOnlineStore": True},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda n=name: sm.delete_feature_group(FeatureGroupName=n),
                             "ResourceNotFound"))
    return name


def _await_created(ctx, sm, name: str) -> None:
    """Poll DescribeFeatureGroup until the group reads Created."""
    left = ctx.time_left()
    budget = 420.0 if left is None else max(30.0, min(420.0, left - 120.0))
    deadline = time.monotonic() + budget
    while True:
        status = sm.describe_feature_group(FeatureGroupName=name)["FeatureGroupStatus"]
        if status == "Created":
            return
        assert status == "Creating", f"feature group reached {status!r} rather than 'Created'"
        if time.monotonic() > deadline:
            raise AssertionError(f"feature group still {status!r} after {budget:.0f} s")
        time.sleep(2)


def _kwh(fs, group: str, meter: str):
    """The ``kwh`` value GetRecord serves for ``meter``, or None when no record is served."""
    got = fs.get_record(FeatureGroupName=group, RecordIdentifierValueAsString=meter)
    if not got.get("Record"):
        return None
    return {f["FeatureName"]: f["ValueAsString"] for f in got["Record"]}["kwh"]


def _served_within(fs, group: str, meter: str, budget_s: float):
    """Poll GetRecord until ``meter`` is served, returning its ``kwh`` value."""
    deadline = time.monotonic() + budget_s
    while True:
        value = _kwh(fs, group, meter)
        if value is not None:
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"record {meter!r} was never served within {budget_s:.0f} s")
        time.sleep(1)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """BatchWriteRecord with two entries for one record identifier of one group refuses the whole
    request with ValidationError and stores no entry, while that identifier in two groups is stored.

    Reference: https://docs.aws.amazon.com/sagemaker/latest/APIReference/API_feature_store_BatchWriteRecord.html
    """
    sm = ctx.client("sagemaker")
    fs = ctx.client("sagemaker-featurestore-runtime")
    first = _start_group(ctx, sm)
    second = _start_group(ctx, sm)
    _await_created(ctx, sm, first)
    _await_created(ctx, sm, second)
    now = time.time()

    def entry(group: str, meter: str, read: float, kwh: int) -> dict:
        return {"FeatureGroupName": group, "Record": [
            {"FeatureName": "meter", "ValueAsString": meter},
            {"FeatureName": "read", "ValueAsString": f"{read:.3f}"},
            {"FeatureName": "kwh", "ValueAsString": str(kwh)},
        ]}

    try:
        answered = fs.batch_write_record(Entries=[
            entry(first, "meter-a", now, 120),
            entry(first, "meter-b", now, 64),
            entry(first, "meter-a", now + 30, 131),
        ])
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"],
               exc.response["ResponseMetadata"]["HTTPStatusCode"])
    else:
        raise AssertionError(f"a batch repeating meter-a in one group was answered: {answered!r}")
    message = (
        f"Validation Error: Duplicate record identifier 'meter-a' found in feature group '{first}'. "
        "Each record within a feature group must have a unique record identifier."
    )
    assert got == ("ValidationError", message, 400), f"the repeated identifier was refused with {got!r}"

    # The legal neighbour: the same identifier once in each of two groups.
    ok = fs.batch_write_record(Entries=[
        entry(first, "meter-a", now, 120),
        entry(second, "meter-a", now, 98),
    ])
    assert ok["Errors"] == [] and ok["UnprocessedEntries"] == [], (
        f"one identifier per group was refused: errors {ok['Errors']!r}, "
        f"unprocessed {ok['UnprocessedEntries']!r}"
    )
    assert _served_within(fs, first, "meter-a", 60.0) == "120", "meter-a stored in the first group with another value"
    assert _served_within(fs, second, "meter-a", 60.0) == "98", "meter-a stored in the second group with another value"
    assert _kwh(fs, first, "meter-b") is None, (
        "meter-b, an entry of the refused batch, was stored although the whole request was refused"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
