"""batch-write-record-entry-ttl-overrides-request-ttl."""
from __future__ import annotations

import datetime
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-write-record-entry-ttl-overrides-request-ttl"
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


def _ready_group(ctx, sm) -> tuple[str, str]:
    """An online-only feature group keyed by ``parcel``, polled until it reads Created."""
    name = ctx.unique_name("sim2real-fsttl-")
    arn = sm.create_feature_group(
        FeatureGroupName=name,
        RecordIdentifierFeatureName="parcel",
        EventTimeFeatureName="scanned",
        FeatureDefinitions=[
            {"FeatureName": "parcel", "FeatureType": "String"},
            {"FeatureName": "scanned", "FeatureType": "Fractional"},
            {"FeatureName": "grams", "FeatureType": "Integral"},
        ],
        OnlineStoreConfig={"EnableOnlineStore": True},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["FeatureGroupArn"]
    ctx.on_cleanup(_teardown(lambda n=name: sm.delete_feature_group(FeatureGroupName=n),
                             "ResourceNotFound"))
    pattern = rf"arn:aws[a-z-]*:sagemaker:{re.escape(ctx.region)}:{ctx.account}:feature-group/{name}"
    assert re.fullmatch(pattern, arn), f"CreateFeatureGroup returned an ARN of {len(arn)} chars off form"
    left = ctx.time_left()
    budget = 420.0 if left is None else max(30.0, min(420.0, left - 120.0))
    deadline = time.monotonic() + budget
    while True:
        status = sm.describe_feature_group(FeatureGroupName=name)["FeatureGroupStatus"]
        if status == "Created":
            return name, arn
        assert status == "Creating", f"feature group reached {status!r} rather than 'Created'"
        if time.monotonic() > deadline:
            raise AssertionError(f"feature group still {status!r} after {budget:.0f} s")
        time.sleep(2)


def _iso(epoch_s: int) -> str:
    """The ISO-8601 UTC form, with milliseconds, that ExpiresAt is written in."""
    moment = datetime.datetime.fromtimestamp(epoch_s, tz=datetime.timezone.utc)
    return moment.strftime("%Y-%m-%dT%H:%M:%S.000Z")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A BatchWriteRecord entry's own TtlDuration wins over the request's, which every other entry
    takes, so ExpiresAt is each record's EventTime plus the TTL that applied to it.

    Reference: https://docs.aws.amazon.com/sagemaker/latest/APIReference/API_feature_store_BatchWriteRecord.html
    Reference: https://docs.aws.amazon.com/sagemaker/latest/dg/feature-store-time-to-live.html
    """
    sm = ctx.client("sagemaker")
    fs = ctx.client("sagemaker-featurestore-runtime")
    group, arn = _ready_group(ctx, sm)
    scanned = int(time.time())

    def record(parcel: str, grams: int) -> list:
        return [
            {"FeatureName": "parcel", "ValueAsString": parcel},
            {"FeatureName": "scanned", "ValueAsString": str(scanned)},
            {"FeatureName": "grams", "ValueAsString": str(grams)},
        ]

    wrote = fs.batch_write_record(
        TtlDuration={"Unit": "Days", "Value": 3},
        Entries=[
            {"FeatureGroupName": group, "Record": record("pkg-default", 410)},
            {"FeatureGroupName": group, "Record": record("pkg-own", 925),
             "TtlDuration": {"Unit": "Minutes", "Value": 90}},
        ],
    )
    assert wrote["Errors"] == [] and wrote["UnprocessedEntries"] == [], (
        f"a valid batch was not fully written: errors {wrote['Errors']!r}, "
        f"unprocessed {wrote['UnprocessedEntries']!r}"
    )
    fs.put_record(FeatureGroupName=group, Record=record("pkg-none", 77))

    asked = [{"FeatureGroupName": group,
              "RecordIdentifiersValueAsString": ["pkg-default", "pkg-own", "pkg-none"]}]
    deadline = time.monotonic() + 60.0
    while True:
        got = fs.batch_get_record(Identifiers=asked, ExpirationTimeResponse="Enabled")
        if len(got["Records"]) == 3:
            break
        assert got["Errors"] == [], f"reading the written records was refused: {got['Errors']!r}"
        if time.monotonic() > deadline:
            raise AssertionError(f"only {len(got['Records'])} of 3 written records became readable")
        time.sleep(1)

    expiry = {r["RecordIdentifierValueAsString"]: r.get("ExpiresAt") for r in got["Records"]}
    want = {
        "pkg-default": _iso(scanned + 3 * 86400),
        "pkg-own": _iso(scanned + 90 * 60),
        "pkg-none": None,
    }
    assert expiry == want, f"ExpiresAt per record was {expiry!r}, expected {want!r}"
    grams = {
        r["RecordIdentifierValueAsString"]: {f["FeatureName"]: f["ValueAsString"] for f in r["Record"]}["grams"]
        for r in got["Records"]
    }
    assert grams == {"pkg-default": "410", "pkg-own": "925", "pkg-none": "77"}, (
        f"feature values read back were {grams!r}"
    )
    assert {r["FeatureGroupName"] for r in got["Records"]} == {group}, (
        "records came back under a group reference other than the requested name"
    )

    plain = fs.batch_get_record(
        Identifiers=[{"FeatureGroupName": arn, "RecordIdentifiersValueAsString": ["pkg-own"]}]
    )
    assert len(plain["Records"]) == 1, f"one identifier read back {len(plain['Records'])} records"
    assert "ExpiresAt" not in plain["Records"][0], (
        f"ExpiresAt returned without ExpirationTimeResponse: {plain['Records'][0].get('ExpiresAt')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
