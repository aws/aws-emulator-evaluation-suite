"""batch-get-record-undefined-feature-name-refused-per-identifier."""
from __future__ import annotations

import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "batch-get-record-undefined-feature-name-refused-per-identifier"
GROUP = "batch-partial-failure"
SERVICES = ["sagemaker-featurestore-runtime"]


def _drop_group(sm, name: str) -> None:
    """Delete the feature group; it holds no key, role or bucket that must outlive it."""
    try:
        sm.delete_feature_group(FeatureGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFound":
            raise


def _online_group(ctx, sm, label: str) -> str:
    """An online-only feature group keyed by ``member`` with event time ``joined``."""
    name = ctx.unique_name(f"sim2real-fsf{label}-")
    sm.create_feature_group(
        FeatureGroupName=name,
        RecordIdentifierFeatureName="member",
        EventTimeFeatureName="joined",
        FeatureDefinitions=[
            {"FeatureName": "member", "FeatureType": "String"},
            {"FeatureName": "joined", "FeatureType": "Fractional"},
            {"FeatureName": "tier", "FeatureType": "String"},
        ],
        OnlineStoreConfig={"EnableOnlineStore": True},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda n=name: _drop_group(sm, n))
    deadline = time.monotonic() + 240
    status = None
    while time.monotonic() < deadline:
        status = sm.describe_feature_group(FeatureGroupName=name)["FeatureGroupStatus"]
        if status == "Created":
            return name
        assert status == "Creating", f"feature group went to {status!r} instead of Created"
        time.sleep(2)
    raise AssertionError(f"feature group still {status!r} after 240 s")


def _put(rt, group: str, member: str, stamp: str, tier: str) -> None:
    rt.put_record(
        FeatureGroupName=group,
        Record=[
            {"FeatureName": "member", "ValueAsString": member},
            {"FeatureName": "joined", "ValueAsString": stamp},
            {"FeatureName": "tier", "ValueAsString": tier},
        ],
    )


def _features(item: dict) -> dict:
    return {fv["FeatureName"]: fv["ValueAsString"] for fv in item["Record"]}


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """BatchGetRecord asking one group for an undefined feature refuses each of that group's
    identifiers in Errors[] by group and identifier, while another group's identifiers are served.
    """
    sm = ctx.client("sagemaker")
    rt = ctx.client("sagemaker-featurestore-runtime")
    bad_group = _online_group(ctx, sm, "a")
    good_group = _online_group(ctx, sm, "b")
    stamp = f"{time.time():.3f}"
    _put(rt, bad_group, "mem-ada", stamp, "gold")
    _put(rt, bad_group, "mem-bo", stamp, "silver")
    _put(rt, good_group, "mem-cy", stamp, "bronze")

    def batch(names_for_bad: list) -> dict:
        return rt.batch_get_record(Identifiers=[
            {
                "FeatureGroupName": bad_group,
                "RecordIdentifiersValueAsString": ["mem-ada", "mem-bo"],
                "FeatureNames": names_for_bad,
            },
            {
                "FeatureGroupName": good_group,
                "RecordIdentifiersValueAsString": ["mem-cy"],
                "FeatureNames": ["tier"],
            },
        ])

    # the legal neighbour names only defined features; it also proves every record is readable
    deadline = time.monotonic() + 60
    while True:
        control = batch(["tier"])
        if len(control["Records"]) == 3:
            break
        assert time.monotonic() < deadline, f"records unreadable after 60 s: {control['Records']!r}"
        time.sleep(1)
    assert control["Errors"] == [], f"the defined-feature batch was refused: {control['Errors']!r}"
    served = {(r["FeatureGroupName"], r["RecordIdentifierValueAsString"]): _features(r)
              for r in control["Records"]}
    assert served == {
        (bad_group, "mem-ada"): {"tier": "gold"},
        (bad_group, "mem-bo"): {"tier": "silver"},
        (good_group, "mem-cy"): {"tier": "bronze"},
    }, f"defined-feature batch served {served!r}"

    resp = batch(["tier", "nickname"])
    assert resp["UnprocessedIdentifiers"] == [], (
        f"refused identifiers landed as unprocessed: {resp['UnprocessedIdentifiers']!r}"
    )
    records = {(r["FeatureGroupName"], r["RecordIdentifierValueAsString"]): _features(r)
               for r in resp["Records"]}
    assert records == {(good_group, "mem-cy"): {"tier": "bronze"}}, (
        f"only the other group's record should be served, got {records!r}"
    )
    message = (
        f"Validation Error: Provided FeatureName(s) [nickname] doesn't exist in FeatureGroup "
        f"[{bad_group}]."
    )
    refused = {}
    for err in resp["Errors"]:
        assert err["FeatureGroupName"] == bad_group, f"an error names another group: {err!r}"
        got = (err["ErrorCode"], err["ErrorMessage"])
        assert got == ("ValidationError", message), f"identifier refused with {got!r}"
        refused[err["RecordIdentifierValueAsString"]] = refused.get(err["RecordIdentifierValueAsString"], 0) + 1
    assert refused == {"mem-ada": 1, "mem-bo": 1}, (
        f"expected one error per identifier of the refused group, got counts {refused!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
