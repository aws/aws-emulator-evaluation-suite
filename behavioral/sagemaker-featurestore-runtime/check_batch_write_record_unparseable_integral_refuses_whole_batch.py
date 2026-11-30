"""batch-write-record-unparseable-integral-refuses-whole-batch."""
from __future__ import annotations

import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "batch-write-record-unparseable-integral-refuses-whole-batch"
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
    """An online-only feature group keyed by ``shelf`` with an Integral ``count``."""
    name = ctx.unique_name("sim2real-fsi-")
    sm.create_feature_group(
        FeatureGroupName=name,
        RecordIdentifierFeatureName="shelf",
        EventTimeFeatureName="counted",
        FeatureDefinitions=[
            {"FeatureName": "shelf", "FeatureType": "String"},
            {"FeatureName": "counted", "FeatureType": "Fractional"},
            {"FeatureName": "count", "FeatureType": "Integral"},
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


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; a success raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"expected the batch to be refused, it was answered: {answer!r}")


def _stored(rt, group: str, shelf: str) -> dict | None:
    rec = rt.get_record(FeatureGroupName=group, RecordIdentifierValueAsString=shelf).get("Record")
    if rec is None:
        return None
    return {fv["FeatureName"]: fv["ValueAsString"] for fv in rec}


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """One BatchWriteRecord entry whose Integral value does not parse refuses the whole request
    with ValidationError and stores none of its valid siblings; the parseable neighbour stores all.
    """
    sm = ctx.client("sagemaker")
    rt = ctx.client("sagemaker-featurestore-runtime")
    group = _online_group(ctx, sm)
    stamp = f"{time.time():.3f}"

    def entries(prefix: str, middle_count: str) -> list:
        return [
            {
                "FeatureGroupName": group,
                "Record": [
                    {"FeatureName": "shelf", "ValueAsString": f"{prefix}-{slot}"},
                    {"FeatureName": "counted", "ValueAsString": stamp},
                    {"FeatureName": "count", "ValueAsString": value},
                ],
            }
            for slot, value in (("top", "5"), ("mid", middle_count), ("low", "6"))
        ]

    got = _refusal(lambda: rt.batch_write_record(Entries=entries("refused", "five")))
    want = (
        "ValidationError",
        "Validation Error: Attempted to parse the feature value for the feature named [count] "
        "into a FeatureValue of type Integral. The provided value must be within the range of a "
        "64 bit signed integer.",
    )
    assert got == want, f"the unparseable batch was refused with {got!r}, expected {want!r}"

    accepted = rt.batch_write_record(Entries=entries("kept", "55"))
    assert accepted["Errors"] == [] and accepted["UnprocessedEntries"] == [], (
        f"the parseable batch was not fully accepted: {accepted['Errors']!r} "
        f"{accepted['UnprocessedEntries']!r}"
    )
    deadline = time.monotonic() + 60
    pending = {"kept-top": "5", "kept-mid": "55", "kept-low": "6"}
    while pending:
        for shelf, count in list(pending.items()):
            row = _stored(rt, group, shelf)
            if row is not None:
                assert row == {"shelf": shelf, "counted": stamp, "count": count}, f"{shelf!r} read {row!r}"
                del pending[shelf]
        if pending:
            assert time.monotonic() < deadline, f"{sorted(pending)!r} unreadable 60 s after the write"
            time.sleep(1)
    # the accepted batch is readable, so any entry of the refused batch that was stored would be too
    for shelf in ("refused-top", "refused-mid", "refused-low"):
        leaked = _stored(rt, group, shelf)
        assert leaked is None, f"entry {shelf!r} of the refused batch was stored: {leaked!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
