"""batch-write-record-missing-groups-rejected-per-entry."""
from __future__ import annotations

import re
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "batch-write-record-missing-groups-rejected-per-entry"
GROUP = "missing-resource"
SERVICES = ["sagemaker-featurestore-runtime"]

_KEY = "sensor_id"
_TIME = "read_at"


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A BatchWriteRecord whose every entry names a missing feature group, by name or by ARN, still
    answers 200 and reports each entry as a ValidationError naming the group's ARN, and creates no
    group under either form; the same batch aimed at an existing group writes both records.
    """
    sm = ctx.client("sagemaker")
    fsr = ctx.client("sagemaker-featurestore-runtime")
    own = _online_group(ctx, sm)
    own_arn = sm.describe_feature_group(FeatureGroupName=own)["FeatureGroupArn"]
    arn_shape = rf"arn:aws:sagemaker:{re.escape(ctx.region)}:{ctx.account}:feature-group/{re.escape(own)}"
    assert re.fullmatch(arn_shape, own_arn), f"the group's ARN has an unexpected shape: {own_arn!r}"
    _until_runtime_serves(fsr, own)

    missing = ctx.unique_name("sim2real-fsb-absent-")
    missing_arn = f"arn:aws:sagemaker:{ctx.region}:{ctx.account}:feature-group/{missing}"
    stamp = f"{time.time():.3f}"
    refused = fsr.batch_write_record(
        Entries=[
            {"FeatureGroupName": missing, "Record": _record("probe-n", stamp, "11.5")},
            {"FeatureGroupName": missing_arn, "Record": _record("probe-a", stamp, "12.5")},
        ]
    )
    status = refused["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 200, f"a batch of only failing entries answered HTTP {status!r}, not 200"
    assert refused["UnprocessedEntries"] == [], f"unprocessed entries: {refused['UnprocessedEntries']!r}"
    by_group = {e["Entry"]["FeatureGroupName"]: e for e in refused["Errors"]}
    assert sorted(by_group) == sorted([missing, missing_arn]) and len(refused["Errors"]) == 2, (
        f"expected one error per entry, got {refused['Errors']!r}"
    )
    for form, err in by_group.items():
        code, message = err["ErrorCode"], err["ErrorMessage"]
        assert code == "ValidationError", f"entry for {form!r} reported code {code!r}"
        assert message.startswith(
            "Resource Not Found: Amazon SageMaker can't find a FeatureGroup with name [arn:"
        ) and message.endswith(f":feature-group/{missing}]."), f"entry for {form!r} reported {message!r}"
        sent = _record(*{missing: ("probe-n", stamp, "11.5"), missing_arn: ("probe-a", stamp, "12.5")}[form])
        assert err["Entry"]["Record"] == sent, f"error for {form!r} echoed {err['Entry']!r}"

    for form in (missing, missing_arn):
        status, code, message = _refusal(lambda f=form: sm.describe_feature_group(FeatureGroupName=f))
        assert (status, code) == (400, "ResourceNotFound"), f"the group via {form!r} read as {status!r} {code!r}"
        assert message.startswith(
            "Resource Not Found: Amazon SageMaker can't find a FeatureGroup with name "
        ) and message.endswith(missing), f"unexpected not-found message for {form!r}: {message!r}"

    written = fsr.batch_write_record(
        Entries=[
            {"FeatureGroupName": own, "Record": _record("probe-n", stamp, "11.5")},
            {"FeatureGroupName": own_arn, "Record": _record("probe-a", stamp, "12.5")},
        ]
    )
    assert (written["Errors"], written["UnprocessedEntries"]) == ([], []), f"control batch: {written!r}"
    for rid, reading in (("probe-n", "11.5"), ("probe-a", "12.5")):
        got = _poll(lambda r=rid: _values(fsr, own, r), lambda v: v is not None, 60.0)
        assert got == {_KEY: rid, _TIME: stamp, "reading": reading}, f"record {rid!r} read back as {got!r}"
    ids = _all_ids(fsr, own)
    assert ids == {"probe-n", "probe-a"}, f"ListRecords on the existing group gave {sorted(ids)!r}"


def _record(rid: str, stamp: str, reading: str) -> list:
    return [
        {"FeatureName": _KEY, "ValueAsString": rid},
        {"FeatureName": _TIME, "ValueAsString": stamp},
        {"FeatureName": "reading", "ValueAsString": reading},
    ]


def _online_group(ctx, sm) -> str:
    name = ctx.unique_name("sim2real-fsb-")
    sm.create_feature_group(
        FeatureGroupName=name,
        RecordIdentifierFeatureName=_KEY,
        EventTimeFeatureName=_TIME,
        FeatureDefinitions=[
            {"FeatureName": _KEY, "FeatureType": "String"},
            {"FeatureName": _TIME, "FeatureType": "Fractional"},
            {"FeatureName": "reading", "FeatureType": "Fractional"},
        ],
        OnlineStoreConfig={"EnableOnlineStore": True},
        Description="sim2real batch write refusal",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: sm.delete_feature_group(FeatureGroupName=name), "ResourceNotFound"))
    status = _poll(
        lambda: sm.describe_feature_group(FeatureGroupName=name)["FeatureGroupStatus"],
        lambda s: s in ("Created", "CreateFailed"),
        300.0,
    )
    assert status == "Created", f"feature group {name!r} ended in {status!r}"
    return name


def _until_runtime_serves(fsr, name: str) -> None:
    """The runtime answers "isn't in ACTIVE state" for a short while after the group is Created."""
    def serving() -> bool:
        try:
            fsr.list_records(FeatureGroupName=name, MaxResults=1)
            return True
        except ClientError as exc:
            if "isn't in ACTIVE state" not in exc.response["Error"].get("Message", ""):
                raise
            return False

    _poll(serving, bool, 120.0)


def _values(fsr, group: str, rid: str):
    record = fsr.get_record(FeatureGroupName=group, RecordIdentifierValueAsString=rid).get("Record")
    if record is None:
        return None
    return {fv["FeatureName"]: fv["ValueAsString"] for fv in record}


def _all_ids(fsr, group: str) -> set:
    ids: set = set()
    kwargs = {"FeatureGroupName": group, "MaxResults": 100}
    while True:
        page = fsr.list_records(**kwargs)
        ids.update(page["RecordIdentifiers"])
        if not page.get("NextToken"):
            return ids
        kwargs["NextToken"] = page["NextToken"]


def _refusal(fn):
    """``(http status, code, message)`` of the error ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return exc.response["ResponseMetadata"]["HTTPStatusCode"], err.get("Code"), err.get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded with {result!r}")


def _poll(read, done, budget_s: float):
    deadline = time.monotonic() + budget_s
    while True:
        last = read()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"condition not reached within {budget_s}s; last read {last!r}")
        time.sleep(2)


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
