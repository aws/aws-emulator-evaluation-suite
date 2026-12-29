"""get-record-omits-record-already-past-its-ttl."""
from __future__ import annotations

import time
from datetime import datetime

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-record-omits-record-already-past-its-ttl"
GROUP = "ttl"
SERVICES = ["sagemaker-featurestore-runtime"]

_PK = "badge"
_TS = "swiped_at"
_LAPSED = "badge-lapsed"
_LIVE = "badge-live"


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


def _delete_and_wait(sm, name: str) -> None:
    """Delete the feature group, then poll until DescribeFeatureGroup no longer finds it."""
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


def _row(badge: str, at: float) -> list:
    return [
        {"FeatureName": _PK, "ValueAsString": badge},
        {"FeatureName": _TS, "ValueAsString": f"{at:.3f}"},
        {"FeatureName": "door", "ValueAsString": "east-lobby"},
    ]


def _values(resp: dict) -> dict:
    return {f["FeatureName"]: f["ValueAsString"] for f in resp.get("Record", [])}


def _await_record(fsr, group: str, rid: str, *, present: bool) -> dict:
    """GetRecord ``rid`` until a Record is (or is not) returned, within a bound; the last answer."""
    deadline = time.monotonic() + 60.0
    while True:
        got = fsr.get_record(
            FeatureGroupName=group, RecordIdentifierValueAsString=rid, ExpirationTimeResponse="Enabled"
        )
        if ("Record" in got) == present or time.monotonic() >= deadline:
            return got
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """ExpiresAt is EventTime plus TtlDuration, so overwriting a record with an EventTime an hour old
    and a one-minute TTL expires it on arrival: GetRecord and BatchGetRecord stop returning it.

    Reference: https://docs.aws.amazon.com/sagemaker/latest/dg/feature-store-time-to-live.html
    """
    sm = ctx.client("sagemaker")
    fsr = ctx.client("sagemaker-featurestore-runtime")
    group = ctx.unique_name("sim2real-fsttl-")
    sm.create_feature_group(
        FeatureGroupName=group,
        RecordIdentifierFeatureName=_PK,
        EventTimeFeatureName=_TS,
        FeatureDefinitions=[
            {"FeatureName": _PK, "FeatureType": "String"},
            {"FeatureName": _TS, "FeatureType": "Fractional"},
            {"FeatureName": "door", "FeatureType": "String"},
        ],
        OnlineStoreConfig={"EnableOnlineStore": True},
        Description="sim2real expired record reads",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _delete_and_wait(sm, group), "ResourceNotFound"))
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

    hour_ago = time.time() - 3600.0
    fsr.put_record(
        FeatureGroupName=group,
        Record=_row(_LAPSED, hour_ago),
        TtlDuration={"Unit": "Days", "Value": 1},
    )
    first = _await_record(fsr, group, _LAPSED, present=True)
    assert _values(first) == {_PK: _LAPSED, _TS: f"{hour_ago:.3f}", "door": "east-lobby"}, (
        f"GetRecord of the record before its overwrite returned {_values(first)!r}"
    )

    fsr.put_record(
        FeatureGroupName=group,
        Record=_row(_LIVE, hour_ago),
        TtlDuration={"Unit": "Days", "Value": 1},
    )
    # A newer EventTime one second later with a one-minute TTL: ExpiresAt lands 59 minutes ago.
    fsr.put_record(
        FeatureGroupName=group,
        Record=_row(_LAPSED, hour_ago + 1.0),
        TtlDuration={"Unit": "Minutes", "Value": 1},
    )

    gone = _await_record(fsr, group, _LAPSED, present=False)
    assert "Record" not in gone, f"GetRecord still returned the expired overwrite: {_values(gone)!r}"

    live = _await_record(fsr, group, _LIVE, present=True)
    assert _values(live) == {_PK: _LIVE, _TS: f"{hour_ago:.3f}", "door": "east-lobby"}, (
        f"GetRecord of the unexpired twin returned {_values(live)!r}"
    )
    expires_at = live.get("ExpiresAt")
    assert expires_at, "GetRecord with ExpirationTimeResponse=Enabled gave no ExpiresAt for the twin"
    expires_epoch = datetime.fromisoformat(expires_at.replace("Z", "+00:00")).timestamp()
    want = round(hour_ago, 3) + 86400.0
    assert abs(expires_epoch - want) <= 5.0, (
        f"the twin's ExpiresAt {expires_at!r} is {expires_epoch - want:+.3f} s from its EventTime plus one day"
    )

    batch = fsr.batch_get_record(
        Identifiers=[{"FeatureGroupName": group, "RecordIdentifiersValueAsString": [_LAPSED, _LIVE]}]
    )
    returned = sorted(r["RecordIdentifierValueAsString"] for r in batch["Records"])
    assert returned == [_LIVE], f"BatchGetRecord returned records for {returned!r}; expected only {_LIVE!r}"
    assert batch["Errors"] == [] and batch["UnprocessedIdentifiers"] == [], (
        f"BatchGetRecord reported Errors {batch['Errors']!r} and UnprocessedIdentifiers "
        f"{batch['UnprocessedIdentifiers']!r} for an expired and a live record"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
