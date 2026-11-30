"""batch-get-record-unknown-feature-name-reported-per-identifier."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-record-unknown-feature-name-reported-per-identifier"
GROUP = "batch-operations"
SERVICES = ["sagemaker-featurestore-runtime"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """BatchGetRecord asking for a feature the group does not define reports that identifier in
    Errors with ValidationError and its message, while another group's identifier in the same
    call is still returned."""
    sm = ctx.client("sagemaker")
    fsr = ctx.client("sagemaker-featurestore-runtime")
    asked = _online_group(ctx, sm, "fsr-badfeat")
    other = _online_group(ctx, sm, "fsr-goodfeat")
    _until_created(sm, asked)
    _until_created(sm, other)
    stamp = str(time.time())
    fsr.put_record(FeatureGroupName=asked, Record=_row("east", stamp, "jade"))
    fsr.put_record(FeatureGroupName=other, Record=_row("west", stamp, "rust"))

    narrowed = _eventually(
        lambda: fsr.batch_get_record(
            Identifiers=[{"FeatureGroupName": asked, "RecordIdentifiersValueAsString": ["east"], "FeatureNames": ["shade"]}]
        ),
        lambda a: len(a["Records"]) == 1,
    )
    fields = narrowed["Records"][0]["Record"]
    assert fields == [{"FeatureName": "shade", "ValueAsString": "jade"}], f"a defined feature read back {fields!r}"

    answer = fsr.batch_get_record(
        Identifiers=[
            {"FeatureGroupName": asked, "RecordIdentifiersValueAsString": ["east"], "FeatureNames": ["shade", "hue"]},
            {"FeatureGroupName": other, "RecordIdentifiersValueAsString": ["west"]},
        ]
    )
    want_error = {
        "FeatureGroupName": asked,
        "RecordIdentifierValueAsString": "east",
        "ErrorCode": "ValidationError",
        "ErrorMessage": f"Validation Error: Provided FeatureName(s) [hue] doesn't exist in FeatureGroup [{asked}].",
    }
    assert answer["Errors"] == [want_error], f"Errors was {answer['Errors']!r}, expected [{want_error!r}]"
    returned = [(r["FeatureGroupName"], r["RecordIdentifierValueAsString"]) for r in answer["Records"]]
    assert returned == [(other, "west")], f"Records held {returned!r}; only the other group's record should be there"
    other_shade = {f["FeatureName"]: f.get("ValueAsString") for f in answer["Records"][0]["Record"]}.get("shade")
    assert other_shade == "rust", f"the other group's record read back shade {other_shade!r}"
    assert answer["UnprocessedIdentifiers"] == [], f"UnprocessedIdentifiers was {answer['UnprocessedIdentifiers']!r}"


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
