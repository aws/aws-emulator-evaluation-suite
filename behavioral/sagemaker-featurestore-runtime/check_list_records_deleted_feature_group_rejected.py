"""list-records-deleted-feature-group-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-records-deleted-feature-group-rejected"
GROUP = "lifecycle"
SERVICES = ["sagemaker-featurestore-runtime"]


def _await_refusal(fsr, group, budget_s):
    """Poll ListRecords on ``group`` until it is refused; ``(code, message)`` of that refusal."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        try:
            out = fsr.list_records(FeatureGroupName=group, MaxResults=100)
        except ClientError as exc:
            err = exc.response["Error"]
            return err.get("Code"), err.get("Message")
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"ListRecords still served the deleted group after {budget_s:.0f}s: "
                f"{out['RecordIdentifiers']!r}"
            )
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


def _budget_s(ctx, cap_s):
    """At most ``cap_s`` seconds, leaving a minute of the check's budget for cleanup."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(30.0, min(cap_s, left - 60.0))


def _status(sm, name):
    """The group's FeatureGroupStatus, or None once DescribeFeatureGroup no longer finds it."""
    try:
        return sm.describe_feature_group(FeatureGroupName=name)["FeatureGroupStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFound":
            return None
        raise


def _await_status(sm, name, want, budget_s):
    """Poll until the group's status is ``want`` (None meaning deleted)."""
    deadline = time.monotonic() + budget_s
    while True:
        last = _status(sm, name)
        if last in ("CreateFailed", "DeleteFailed"):
            raise AssertionError(f"feature group ended in {last!r} while waiting for {want!r}")
        if last == want or time.monotonic() >= deadline:
            break
        time.sleep(2)
    assert last == want, f"feature group status {last!r} after {budget_s:.0f}s, wanted {want!r}"


def _drop_group(sm, name):
    """Delete the feature group unless it is gone or already deleting."""
    if _status(sm, name) in (None, "Deleting"):
        return
    try:
        sm.delete_feature_group(FeatureGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFound":
            raise


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Once a feature group's deletion completes, ListRecords on its name is refused as not found
    instead of listing the records it held, which it listed before the delete."""
    sm = ctx.client("sagemaker")
    fsr = ctx.client("sagemaker-featurestore-runtime")
    group = ctx.unique_name("sim2real-lrdel-")
    group_arn = sm.create_feature_group(
        FeatureGroupName=group,
        RecordIdentifierFeatureName="device",
        EventTimeFeatureName="seen_at",
        FeatureDefinitions=[
            {"FeatureName": "device", "FeatureType": "String"},
            {"FeatureName": "seen_at", "FeatureType": "Fractional"},
            {"FeatureName": "battery", "FeatureType": "Integral"},
        ],
        OnlineStoreConfig={"EnableOnlineStore": True},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["FeatureGroupArn"]
    ctx.on_cleanup(lambda g=group: _drop_group(sm, g))
    _await_status(sm, group, "Created", _budget_s(ctx, 300.0))

    devices = ["dev-east", "dev-west"]
    for dev in devices:
        fsr.put_record(
            FeatureGroupName=group,
            Record=[
                {"FeatureName": "device", "ValueAsString": dev},
                {"FeatureName": "seen_at", "ValueAsString": repr(time.time())},
                {"FeatureName": "battery", "ValueAsString": "88"},
            ],
        )

    # Positive control: the live group lists what was written.
    deadline = time.monotonic() + 60.0
    while True:
        listed = fsr.list_records(FeatureGroupName=group, MaxResults=100)["RecordIdentifiers"]
        if sorted(listed) == devices or time.monotonic() >= deadline:
            break
        time.sleep(2)
    assert sorted(listed) == devices, f"live group listed {listed!r}, wanted {devices!r}"

    sm.delete_feature_group(FeatureGroupName=group)
    _await_status(sm, group, None, _budget_s(ctx, 600.0))

    # The runtime may keep serving the group briefly after the control plane forgets it.
    got = _await_refusal(fsr, group, _budget_s(ctx, 900.0))
    want = (
        "ValidationError",
        f"Resource Not Found: Amazon SageMaker can't find a FeatureGroup with name [{group_arn}].",
    )
    assert got == want, f"ListRecords on the deleted group answered {got!r}, wanted {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
