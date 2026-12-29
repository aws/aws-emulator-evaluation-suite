"""get-record-feature-name-trailing-separator-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-record-feature-name-trailing-separator-rejected"
GROUP = "validation"
SERVICES = ["sagemaker-featurestore-runtime"]

_PATTERN = "^[a-zA-Z0-9]([-_]*[a-zA-Z0-9]){0,63}"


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
    """GetRecord refuses a FeatureName that ends in an underscore with ValidationException, while the
    same name with the underscore inside it, a defined feature, is served with its stored value.
    """
    sm = ctx.client("sagemaker")
    fsr = ctx.client("sagemaker-featurestore-runtime")
    group = ctx.unique_name("sim2real-fsgr-")
    sm.create_feature_group(
        FeatureGroupName=group,
        RecordIdentifierFeatureName="member_id",
        EventTimeFeatureName="seen_at",
        FeatureDefinitions=[
            {"FeatureName": "member_id", "FeatureType": "String"},
            {"FeatureName": "seen_at", "FeatureType": "String"},
            {"FeatureName": "plan_tier", "FeatureType": "String"},
            {"FeatureName": "region_code", "FeatureType": "String"},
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
            {"FeatureName": "member_id", "ValueAsString": "m-7"},
            {"FeatureName": "seen_at", "ValueAsString": stamp},
            {"FeatureName": "plan_tier", "ValueAsString": "gold"},
            {"FeatureName": "region_code", "ValueAsString": "nw"},
        ],
    )

    served = _until(
        lambda: fsr.get_record(
            FeatureGroupName=group, RecordIdentifierValueAsString="m-7", FeatureNames=["plan_tier"]
        ).get("Record"),
        bool,
        _cap(ctx, 30.0, 90.0),
    )
    assert served == [{"FeatureName": "plan_tier", "ValueAsString": "gold"}], (
        f"GetRecord for the defined feature plan_tier served {served!r}, expected only its value 'gold'"
    )

    bad = "plan_tier_"
    got = _refusal(
        lambda: fsr.get_record(FeatureGroupName=group, RecordIdentifierValueAsString="m-7", FeatureNames=[bad])
    )
    want = (
        "ValidationException",
        f"1 validation error detected: Value '[{bad}]' at 'featureNames' failed to satisfy constraint: "
        "Member must satisfy constraint: [Member must have length less than or equal to 64, "
        "Member must have length greater than or equal to 1, "
        f"Member must satisfy regular expression pattern: {_PATTERN}]",
    )
    assert got == want, f"a FeatureName ending in an underscore was answered {got!r}, expected {want!r}"

    whole = fsr.get_record(FeatureGroupName=group, RecordIdentifierValueAsString="m-7")
    values = {f["FeatureName"]: f["ValueAsString"] for f in whole.get("Record", [])}
    assert values == {"member_id": "m-7", "seen_at": stamp, "plan_tier": "gold", "region_code": "nw"}, (
        f"after the refused read the stored record was {values!r}, expected the four values written"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
