"""batch-get-record-duplicate-feature-group-identifiers-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-record-duplicate-feature-group-identifiers-rejected"
GROUP = "batch-operations"
SERVICES = ["sagemaker-featurestore-runtime"]


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """BatchGetRecord refuses two Identifiers naming the same feature group with ValidationError,
    while the same record identifiers listed under one Identifier are both returned."""
    sm = ctx.client("sagemaker")
    fsr = ctx.client("sagemaker-featurestore-runtime")
    group = _online_group(ctx, sm, "fsr-dupid")
    _until_created(sm, group)
    stamp = str(time.time())
    fsr.put_record(FeatureGroupName=group, Record=_row("north", stamp, "amber"))
    fsr.put_record(FeatureGroupName=group, Record=_row("south", stamp, "cobalt"))

    merged = [{"FeatureGroupName": group, "RecordIdentifiersValueAsString": ["north", "south"]}]
    answer = _eventually(
        lambda: fsr.batch_get_record(Identifiers=merged), lambda a: len(a["Records"]) == 2
    )
    shades = {
        r["RecordIdentifierValueAsString"]: {f["FeatureName"]: f.get("ValueAsString") for f in r["Record"]}["shade"]
        for r in answer["Records"]
    }
    assert shades == {"north": "amber", "south": "cobalt"}, f"one Identifier read back {shades!r}"
    assert answer["Errors"] == [], f"one Identifier reported errors {answer['Errors']!r}"

    split = [
        {"FeatureGroupName": group, "RecordIdentifiersValueAsString": ["north"]},
        {"FeatureGroupName": group, "RecordIdentifiersValueAsString": ["south"]},
    ]
    got = _refusal(lambda: fsr.batch_get_record(Identifiers=split))
    want = (
        "ValidationError",
        "Validation Error: identifier list contains at least two identifiers having same feature "
        "group name. Remove duplicates and try again.",
    )
    assert got == want, f"two Identifiers for one feature group answered {got!r}, expected {want!r}"


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop_group(sm, group):
    try:
        sm.delete_feature_group(FeatureGroupName=group)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFound":
            raise


def _online_group(ctx, sm, label):
    """An online-only feature group keyed by ``key`` with event time ``ts`` and a ``shade`` feature."""
    group = ctx.unique_name(f"sim2real-{label}-")
    sm.create_feature_group(
        FeatureGroupName=group,
        RecordIdentifierFeatureName="key",
        EventTimeFeatureName="ts",
        FeatureDefinitions=[
            {"FeatureName": "key", "FeatureType": "String"},
            {"FeatureName": "ts", "FeatureType": "Fractional"},
            {"FeatureName": "shade", "FeatureType": "String"},
        ],
        OnlineStoreConfig={"EnableOnlineStore": True},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda g=group: _drop_group(sm, g))
    return group


def _until_created(sm, group, budget_s=300.0):
    deadline = time.monotonic() + budget_s
    status = None
    while time.monotonic() < deadline:
        status = sm.describe_feature_group(FeatureGroupName=group)["FeatureGroupStatus"]
        if status == "Created":
            return
        if status == "CreateFailed":
            break
        time.sleep(2)
    raise AssertionError(f"feature group never reached Created; last status {status!r}")


def _row(key, ts, shade=None):
    row = [{"FeatureName": "key", "ValueAsString": key}, {"FeatureName": "ts", "ValueAsString": ts}]
    if shade is not None:
        row.append({"FeatureName": "shade", "ValueAsString": shade})
    return row


def _eventually(read, ready, budget_s=30.0):
    """Re-run ``read`` until ``ready`` holds of its answer; raise with the last answer otherwise."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if ready(got):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"condition never held within {budget_s}s; last answer {got!r}")
        time.sleep(1)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
