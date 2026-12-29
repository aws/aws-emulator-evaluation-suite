"""list-records-altered-issued-next-token-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-records-altered-issued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["sagemaker-featurestore-runtime"]

_KEY = "station"
_WHEN = "reading_ts"
_STATIONS = ("north-ridge", "east-weir", "south-dock")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(call):
    """``(code, message)`` of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"ListRecords accepted the altered token and answered {answer!r}")


def _flip_middle(token: str) -> str:
    """``token`` with the character at its midpoint replaced by a different one."""
    mid = len(token) // 2
    swap = "B" if token[mid] != "B" else "C"
    return token[:mid] + swap + token[mid + 1:]


def _drop_group(sm, name: str) -> None:
    """Delete the feature group, then poll until it no longer describes, within a bound."""
    sm.delete_feature_group(FeatureGroupName=name)
    deadline = time.monotonic() + 150.0
    while time.monotonic() < deadline:
        try:
            sm.describe_feature_group(FeatureGroupName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFound":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"feature group {name!r} still described 150 s after its delete")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """ListRecords tokens are opaque: an issued NextToken with one character changed, or cut in
    half, is refused with ValidationError, and the unaltered token then resumes the listing.

    Reference: https://aws.amazon.com/blogs/machine-learning/batch-write-and-discover-records-in-amazon-sagemaker-feature-store/
    """
    sm = ctx.client("sagemaker")
    fsr = ctx.client("sagemaker-featurestore-runtime")
    group = ctx.unique_name("sim2real-fstamper-")
    sm.create_feature_group(
        FeatureGroupName=group,
        RecordIdentifierFeatureName=_KEY,
        EventTimeFeatureName=_WHEN,
        FeatureDefinitions=[
            {"FeatureName": _KEY, "FeatureType": "String"},
            {"FeatureName": _WHEN, "FeatureType": "Fractional"},
            {"FeatureName": "depth_cm", "FeatureType": "Fractional"},
        ],
        OnlineStoreConfig={"EnableOnlineStore": True},
        Description="sim2real altered pagination token",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _drop_group(sm, group), "ResourceNotFound"))
    left = ctx.time_left()
    budget = 300.0 if left is None else max(30.0, min(300.0, left - 120.0))
    deadline = time.monotonic() + budget
    status = None
    while time.monotonic() < deadline:
        status = sm.describe_feature_group(FeatureGroupName=group)["FeatureGroupStatus"]
        if status in ("Created", "CreateFailed"):
            break
        time.sleep(2)
    assert status == "Created", f"feature group ended creation in status {status!r}, expected 'Created'"

    now = time.time()
    for n, station in enumerate(_STATIONS):
        fsr.put_record(
            FeatureGroupName=group,
            Record=[
                {"FeatureName": _KEY, "ValueAsString": station},
                {"FeatureName": _WHEN, "ValueAsString": f"{now + n:.3f}"},
                {"FeatureName": "depth_cm", "ValueAsString": f"{12.5 + n}"},
            ],
        )
    expected = set(_STATIONS)

    # Wait until the listing shows all three writes before paging one at a time.
    deadline = time.monotonic() + 90.0
    while True:
        listed = fsr.list_records(FeatureGroupName=group, MaxResults=100)
        if set(listed["RecordIdentifiers"]) == expected or time.monotonic() >= deadline:
            break
        time.sleep(2)
    assert sorted(listed["RecordIdentifiers"]) == sorted(expected), (
        f"ListRecords never listed the three writes: {listed['RecordIdentifiers']!r}"
    )
    assert "NextToken" not in listed, "a 100-identifier page over three records carried a NextToken"

    first = fsr.list_records(FeatureGroupName=group, MaxResults=1)
    issued = first.get("NextToken")
    assert len(first["RecordIdentifiers"]) == 1, f"MaxResults=1 returned {first['RecordIdentifiers']!r}"
    assert issued and len(issued) >= 4, f"a one-identifier page over three records carried NextToken {issued!r}"

    want = ("ValidationError", "Invalid pagination token")
    flipped = _flip_middle(issued)
    got = _refused(lambda: fsr.list_records(FeatureGroupName=group, MaxResults=1, NextToken=flipped))
    assert got == want, f"an issued token with one character changed answered {got!r}, expected {want!r}"
    halved = issued[: len(issued) // 2]
    got = _refused(lambda: fsr.list_records(FeatureGroupName=group, MaxResults=1, NextToken=halved))
    assert got == want, f"the first half of an issued token answered {got!r}, expected {want!r}"

    rest = fsr.list_records(FeatureGroupName=group, MaxResults=100, NextToken=issued)
    resumed = first["RecordIdentifiers"] + rest["RecordIdentifiers"]
    assert sorted(resumed) == sorted(expected), (
        f"the unaltered token resumed the listing as {resumed!r}, expected each of {sorted(expected)!r} once"
    )
    assert "NextToken" not in rest, "the resumed page holding the last records still carried a NextToken"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
