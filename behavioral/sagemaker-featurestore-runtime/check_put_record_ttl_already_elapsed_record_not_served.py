"""put-record-ttl-already-elapsed-record-not-served."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-record-ttl-already-elapsed-record-not-served"
GROUP = "record-expiry"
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


def _ready_group(ctx, sm) -> str:
    """An online-only feature group keyed by ``badge``, polled until it reads Created."""
    name = ctx.unique_name("sim2real-fsexp-")
    sm.create_feature_group(
        FeatureGroupName=name,
        RecordIdentifierFeatureName="badge",
        EventTimeFeatureName="swiped",
        FeatureDefinitions=[
            {"FeatureName": "badge", "FeatureType": "String"},
            {"FeatureName": "swiped", "FeatureType": "Fractional"},
            {"FeatureName": "door", "FeatureType": "String"},
        ],
        OnlineStoreConfig={"EnableOnlineStore": True},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda n=name: sm.delete_feature_group(FeatureGroupName=n),
                             "ResourceNotFound"))
    left = ctx.time_left()
    budget = 420.0 if left is None else max(30.0, min(420.0, left - 120.0))
    deadline = time.monotonic() + budget
    while True:
        status = sm.describe_feature_group(FeatureGroupName=name)["FeatureGroupStatus"]
        if status == "Created":
            return name
        assert status == "Creating", f"feature group reached {status!r} rather than 'Created'"
        if time.monotonic() > deadline:
            raise AssertionError(f"feature group still {status!r} after {budget:.0f} s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A record whose EventTime plus TtlDuration already lies in the past is accepted by PutRecord
    yet served by neither GetRecord nor BatchGetRecord, while an unexpired record still is.

    Reference: https://docs.aws.amazon.com/sagemaker/latest/dg/feature-store-time-to-live.html
    """
    sm = ctx.client("sagemaker")
    fs = ctx.client("sagemaker-featurestore-runtime")
    group = _ready_group(ctx, sm)
    now = int(time.time())
    hour = {"Unit": "Hours", "Value": 1}

    def record(badge: str, swiped: int, door: str) -> list:
        return [
            {"FeatureName": "badge", "ValueAsString": badge},
            {"FeatureName": "swiped", "ValueAsString": str(swiped)},
            {"FeatureName": "door", "ValueAsString": door},
        ]

    # Two hours old with a one-hour TTL: expired at the moment it is written.
    fs.put_record(FeatureGroupName=group, Record=record("badge-stale", now - 7200, "east"),
                  TtlDuration=hour)
    fs.put_record(FeatureGroupName=group, Record=record("badge-fresh", now, "west"),
                  TtlDuration=hour)

    deadline = time.monotonic() + 60.0
    while True:
        fresh = fs.get_record(FeatureGroupName=group, RecordIdentifierValueAsString="badge-fresh")
        if fresh.get("Record"):
            break
        if time.monotonic() > deadline:
            raise AssertionError("the unexpired record never became readable through GetRecord")
        time.sleep(1)
    doors = {f["FeatureName"]: f["ValueAsString"] for f in fresh["Record"]}
    assert doors == {"badge": "badge-fresh", "swiped": str(now), "door": "west"}, (
        f"the unexpired record read back as {doors!r}"
    )

    stale = fs.get_record(FeatureGroupName=group, RecordIdentifierValueAsString="badge-stale",
                          ExpirationTimeResponse="Enabled")
    assert "Record" not in stale and "ExpiresAt" not in stale, (
        f"GetRecord served the expired record: {stale.get('Record')!r}, {stale.get('ExpiresAt')!r}"
    )

    batch = fs.batch_get_record(
        Identifiers=[{"FeatureGroupName": group,
                      "RecordIdentifiersValueAsString": ["badge-stale", "badge-fresh"]}]
    )
    served = sorted(r["RecordIdentifierValueAsString"] for r in batch["Records"])
    assert served == ["badge-fresh"], f"BatchGetRecord served {served!r}, expected only badge-fresh"
    assert batch["Errors"] == [] and batch["UnprocessedIdentifiers"] == [], (
        f"the expired identifier was reported rather than omitted: errors {batch['Errors']!r}, "
        f"unprocessed {batch['UnprocessedIdentifiers']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
