"""list-records-unissued-next-token-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-records-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["sagemaker-featurestore-runtime"]

# Base64 of a small JSON object the service never handed out as a continuation token.
_FORGED_TOKEN = "eyJjdXJzb3IiOiJmb3JnZWQifQ=="
_RECORD_IDS = ("item-alpha", "item-bravo", "item-charlie")


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the request was accepted instead of refused: {out!r}")


def _await_group_created(sm, name, budget_s):
    """Poll DescribeFeatureGroup until the group reports Created."""
    deadline = time.monotonic() + budget_s
    while True:
        status = sm.describe_feature_group(FeatureGroupName=name)["FeatureGroupStatus"]
        if status == "Created":
            return
        if status == "CreateFailed":
            raise AssertionError(f"feature group creation ended in {status!r}")
        if time.monotonic() >= deadline:
            break
        time.sleep(2)
    raise AssertionError(f"feature group never reached 'Created' in {budget_s:.0f}s; last {status!r}")


def _drop_group(sm, name):
    """Delete the feature group; only ResourceNotFound counts as already gone."""
    try:
        sm.delete_feature_group(FeatureGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFound":
            raise


def _ids_listed(fsr, group):
    """Every RecordIdentifier ListRecords returns, following NextToken to the end."""
    seen, token = [], None
    for _ in range(10):
        kwargs = {"FeatureGroupName": group, "MaxResults": 100}
        if token:
            kwargs["NextToken"] = token
        page = fsr.list_records(**kwargs)
        seen.extend(page["RecordIdentifiers"])
        token = page.get("NextToken")
        if not token:
            return seen
    raise AssertionError(f"ListRecords still returned a NextToken after 10 pages; saw {seen!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """ListRecords refuses a NextToken it never issued with ValidationError, while the
    token it did issue for the same request resumes the listing with the remaining records."""
    sm = ctx.client("sagemaker")
    fsr = ctx.client("sagemaker-featurestore-runtime")
    group = ctx.unique_name("sim2real-lrtok-")
    sm.create_feature_group(
        FeatureGroupName=group,
        RecordIdentifierFeatureName="item_id",
        EventTimeFeatureName="written_at",
        FeatureDefinitions=[
            {"FeatureName": "item_id", "FeatureType": "String"},
            {"FeatureName": "written_at", "FeatureType": "String"},
            {"FeatureName": "colour", "FeatureType": "String"},
        ],
        OnlineStoreConfig={"EnableOnlineStore": True},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda g=group: _drop_group(sm, g))
    _await_group_created(sm, group, min(300.0, max(60.0, (ctx.time_left() or 300.0) - 60.0)))

    stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    for rid in _RECORD_IDS:
        fsr.put_record(
            FeatureGroupName=group,
            Record=[
                {"FeatureName": "item_id", "ValueAsString": rid},
                {"FeatureName": "written_at", "ValueAsString": stamp},
                {"FeatureName": "colour", "ValueAsString": "teal"},
            ],
        )

    expected = set(_RECORD_IDS)
    deadline = time.monotonic() + 60.0
    while True:
        listed = _ids_listed(fsr, group)
        if set(listed) == expected or time.monotonic() >= deadline:
            break
        time.sleep(2)
    assert sorted(listed) == sorted(expected), f"ListRecords never converged to {sorted(expected)!r}: {listed!r}"

    # Positive control: an issued token resumes the listing without repeating the first page.
    first = fsr.list_records(FeatureGroupName=group, MaxResults=1)
    issued = first.get("NextToken")
    assert len(first["RecordIdentifiers"]) == 1, f"MaxResults=1 returned {first['RecordIdentifiers']!r}"
    assert issued, f"a MaxResults=1 page over 3 records carried no NextToken: {first!r}"
    rest = fsr.list_records(FeatureGroupName=group, MaxResults=100, NextToken=issued)
    resumed = first["RecordIdentifiers"] + rest["RecordIdentifiers"]
    assert sorted(resumed) == sorted(expected), f"issued token did not resume the listing: {resumed!r}"

    got = _refusal(
        lambda: fsr.list_records(FeatureGroupName=group, MaxResults=1, NextToken=_FORGED_TOKEN)
    )
    assert got == ("ValidationError", "Invalid pagination token"), f"forged NextToken answered {got!r}"

    # The refusal left the group's records listable.
    after = _ids_listed(fsr, group)
    assert sorted(after) == sorted(expected), f"records listed after the refusal: {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
