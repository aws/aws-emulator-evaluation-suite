"""batch-write-record-more-than-25-entries-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-write-record-more-than-25-entries-rejected"
GROUP = "batch-operations"
SERVICES = ["sagemaker-featurestore-runtime"]


def _entries(group, prefix, count, stamp):
    return [{"FeatureGroupName": group, "Record": _row(f"{prefix}{i}", stamp)} for i in range(count)]


def _echo(group, prefix, count, stamp):
    """How the refusal message renders the entries the request carried."""
    return ", ".join(
        f"BatchWriteRecordEntry(featureGroupName={group}, record=[FeatureValue(featureName=key, "
        f"valueAsString={prefix}{i}, valueAsStringList=null), FeatureValue(featureName=ts, "
        f"valueAsString={stamp}, valueAsStringList=null)], targetStores=null, ttlDuration=null)"
        for i in range(count)
    )


def _stored(fsr, group, keys):
    answer = fsr.batch_get_record(Identifiers=[{"FeatureGroupName": group, "RecordIdentifiersValueAsString": keys}])
    return {r["RecordIdentifierValueAsString"] for r in answer["Records"]}


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """BatchWriteRecord refuses 26 entries with ValidationException and writes none of them, while
    25 entries, the documented maximum, are all written."""
    sm = ctx.client("sagemaker")
    fsr = ctx.client("sagemaker-featurestore-runtime")
    group = _online_group(ctx, sm, "fsr-bw26")
    _until_created(sm, group)
    stamp = str(time.time())

    got = _refusal(lambda: fsr.batch_write_record(Entries=_entries(group, "over", 26, stamp)))
    want = (
        "ValidationException",
        f"1 validation error detected: Value '[{_echo(group, 'over', 26, stamp)}]' at 'entries' "
        "failed to satisfy constraint: Member must have length less than or equal to 25",
    )
    assert got == want, f"26 entries answered {got!r}, expected {want!r}"

    answer = fsr.batch_write_record(Entries=_entries(group, "fit", 25, stamp))
    assert answer["Errors"] == [], f"25 entries reported errors {answer['Errors']!r}"
    assert answer["UnprocessedEntries"] == [], f"25 entries left {answer['UnprocessedEntries']!r} unprocessed"
    fit = [f"fit{i}" for i in range(25)]
    seen = _eventually(lambda: _stored(fsr, group, fit), lambda s: s == set(fit))
    assert seen == set(fit), f"of the 25 written entries {len(seen)} read back"

    refused = _stored(fsr, group, [f"over{i}" for i in range(26)])
    assert refused == set(), f"{len(refused)} entries of the refused batch were stored: {sorted(refused)!r}"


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
