"""delete-record-event-time-with-line-break-rejected."""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-record-event-time-with-line-break-rejected"
GROUP = "validation"
SERVICES = ["sagemaker-featurestore-runtime"]


def _refused(call):
    """The (code, message) a refused call raised; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was accepted, answering {answer!r}")


def _deadline(ctx, cap_s):
    left = ctx.time_left()
    left = 600.0 if left is None else left
    return time.monotonic() + max(20.0, min(cap_s, left - 90.0))


def _wait_group_settled(sm, name, ctx):
    """Polls DescribeFeatureGroup while the group is still Creating; returns the status."""
    until, pause = _deadline(ctx, 420.0), 2.0
    while True:
        status = sm.describe_feature_group(FeatureGroupName=name)["FeatureGroupStatus"]
        if status != "Creating":
            return status
        if time.monotonic() > until:
            raise AssertionError(f"feature group still Creating at the deadline: {status!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 8.0)


def _remove_group(sm, name, ctx):
    """Deletes the group once it is no longer Creating and waits until it reads as gone."""
    try:
        _wait_group_settled(sm, name, ctx)
        sm.delete_feature_group(FeatureGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFound":
            return
        raise
    until, pause = time.monotonic() + 240.0, 2.0
    while True:
        try:
            sm.describe_feature_group(FeatureGroupName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFound":
                return
            raise
        if time.monotonic() > until:
            raise AssertionError("feature group still readable 240 s after its delete")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _drop_lineage(sm, group, since):
    """Deletes the lineage contexts SageMaker records for the group, which its delete leaves behind.

    They can appear after the group does, so the sweep ends only after three clean reads.
    """
    until, pause, clean = time.monotonic() + 90.0, 2.0, 0
    while clean < 3:
        names = []
        for page in sm.get_paginator("list_contexts").paginate(CreatedAfter=since):
            names += [
                c["ContextName"]
                for c in page["ContextSummaries"]
                if c["ContextName"].startswith(group + "-")
            ]
        clean = 0 if names else clean + 1
        # the pipeline-version context first, the group's own context last
        for name in sorted(names, key=len, reverse=True):
            try:
                sm.delete_context(ContextName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFound":
                    raise
        if clean < 3:
            if time.monotonic() > until:
                raise AssertionError(f"lineage contexts of the group still listed after 90 s: {len(names)}")
            time.sleep(pause)
            pause = min(pause * 2, 8.0)


def _online_values(fsr, group, record_id):
    found = fsr.get_record(FeatureGroupName=group, RecordIdentifierValueAsString=record_id)
    if "Record" not in found:
        return None
    return {f["FeatureName"]: f.get("ValueAsString") for f in found["Record"]}


def _read_until(fsr, group, record_id, wanted, ctx):
    """Reads the record until ``wanted(values)`` holds, or fails naming the last read."""
    until, seen = _deadline(ctx, 60.0), None
    while True:
        seen = _online_values(fsr, group, record_id)
        if wanted(seen):
            return seen
        if time.monotonic() > until:
            raise AssertionError(f"the online record never reached the expected state; last read {seen!r}")
        time.sleep(1.0)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """DeleteRecord refuses an EventTime ending in a line break, which the `.*` pattern does not
    match, with ValidationException and keeps the record; the same time without it deletes it."""
    sm = ctx.client("sagemaker")
    fsr = ctx.client("sagemaker-featurestore-runtime")
    raw = ctx.client("sagemaker-featurestore-runtime", config=Config(parameter_validation=False))
    group = ctx.unique_name("sim2real-fsdelet-")

    since = datetime.now(timezone.utc) - timedelta(minutes=10)
    ctx.on_cleanup(lambda g=group, t=since: _drop_lineage(sm, g, t))
    sm.create_feature_group(
        FeatureGroupName=group,
        RecordIdentifierFeatureName="badge_id",
        EventTimeFeatureName="swiped_at",
        FeatureDefinitions=[
            {"FeatureName": "badge_id", "FeatureType": "String"},
            {"FeatureName": "swiped_at", "FeatureType": "Fractional"},
            {"FeatureName": "door", "FeatureType": "String"},
        ],
        OnlineStoreConfig={"EnableOnlineStore": True, "StorageType": "Standard_V2"},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda g=group: _remove_group(sm, g, ctx))
    status = _wait_group_settled(sm, group, ctx)
    assert status == "Created", f"feature group settled as {status!r}, expected 'Created'"

    stamp = float(int(time.time()))
    fsr.put_record(
        FeatureGroupName=group,
        Record=[
            {"FeatureName": "badge_id", "ValueAsString": "bd-88"},
            {"FeatureName": "swiped_at", "ValueAsString": str(stamp)},
            {"FeatureName": "door", "ValueAsString": "east"},
        ],
    )
    _read_until(fsr, group, "bd-88", lambda v: v is not None and v.get("door") == "east", ctx)

    later = str(stamp + 120.0)
    broken = later + "\n"
    got = _refused(
        lambda: raw.delete_record(
            FeatureGroupName=group, RecordIdentifierValueAsString="bd-88", EventTime=broken
        )
    )
    expected = (
        "ValidationException",
        f"1 validation error detected: Value '{broken}' at 'eventTime' failed to satisfy "
        "constraint: Member must satisfy regular expression pattern: .*",
    )
    assert got == expected, f"an EventTime with a line break was refused as {got!r}, expected {expected!r}"
    kept = _online_values(fsr, group, "bd-88")
    assert kept is not None and kept.get("door") == "east", (
        f"the refused delete changed the record to {kept!r}"
    )

    fsr.delete_record(FeatureGroupName=group, RecordIdentifierValueAsString="bd-88", EventTime=later)
    _read_until(fsr, group, "bd-88", lambda v: v is None, ctx)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
