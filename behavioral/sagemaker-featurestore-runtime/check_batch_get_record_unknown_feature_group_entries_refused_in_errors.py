"""batch-get-record-unknown-feature-group-entries-refused-in-errors."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-record-unknown-feature-group-entries-refused-in-errors"
GROUP = "batch-operations"
SERVICES = ["sagemaker-featurestore-runtime"]


def _budget(ctx, cap_s: float, reserve_s: float = 0.0) -> float:
    """Seconds a wait may take: ``cap_s``, cut to the check's remaining time less ``reserve_s``
    but never under 5 s; ``cap_s`` when the check runs without a budget."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(5.0, min(cap_s, left - reserve_s))


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, unless the code means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it answered {result!r}")


def _await_group(sm, name: str, budget_s: float) -> None:
    """Poll DescribeFeatureGroup until the group is Created; any failed status raises."""
    deadline = time.monotonic() + budget_s
    status = None
    while time.monotonic() < deadline:
        status = sm.describe_feature_group(FeatureGroupName=name)["FeatureGroupStatus"]
        if status == "Created":
            return
        if status in ("CreateFailed", "DeleteFailed"):
            raise AssertionError(f"feature group reached {status!r} instead of 'Created'")
        time.sleep(2)
    raise AssertionError(f"feature group still {status!r} after {budget_s:.0f}s")


def _group_status(sm, name: str) -> str | None:
    """The group's FeatureGroupStatus, or None once SageMaker answers ResourceNotFound for it."""
    try:
        return sm.describe_feature_group(FeatureGroupName=name)["FeatureGroupStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFound":
            return None
        raise


def _drop_group(sm, name: str, budget_s: float = 50.0) -> None:
    """Delete the group unless it is already gone; a group still Creating cannot be deleted, so wait that out."""
    deadline = time.monotonic() + budget_s
    status = _group_status(sm, name)
    while status == "Creating" and time.monotonic() < deadline:
        time.sleep(2)
        status = _group_status(sm, name)
    if status in (None, "Deleting"):
        return
    sm.delete_feature_group(FeatureGroupName=name)


def _create_group(ctx, sm, name: str) -> None:
    """Create an online-only feature group, register its delete, and wait until it is Created."""
    sm.create_feature_group(
        FeatureGroupName=name,
        RecordIdentifierFeatureName="sku",
        EventTimeFeatureName="observed_at",
        FeatureDefinitions=[
            {"FeatureName": "sku", "FeatureType": "String"},
            {"FeatureName": "observed_at", "FeatureType": "Fractional"},
            {"FeatureName": "shelf", "FeatureType": "String"},
        ],
        OnlineStoreConfig={"EnableOnlineStore": True},
        Description="batch get refusal",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda n=name: _drop_group(sm, n), "ResourceNotFound"))
    _await_group(sm, name, _budget(ctx, 240.0, 40.0))


def _put(fsr, group: str, sku: str, observed_at: str, shelf: str) -> None:
    fsr.put_record(
        FeatureGroupName=group,
        Record=[
            {"FeatureName": "sku", "ValueAsString": sku},
            {"FeatureName": "observed_at", "ValueAsString": observed_at},
            {"FeatureName": "shelf", "ValueAsString": shelf},
        ],
    )


def _until(read, served, budget_s: float):
    """Repeat ``read()`` until ``served(result)`` holds, at most 2 s apart; raise once the budget ends."""
    deadline = time.monotonic() + budget_s
    while True:
        result = read()
        if served(result):
            return result
        if time.monotonic() >= deadline:
            raise AssertionError(f"the written record was not served within {budget_s:.0f}s")
        time.sleep(2)


def _records(resp) -> list:
    """Records as sorted (group, identifier, {feature: value}) rows."""
    rows = [
        (
            r["FeatureGroupName"],
            r["RecordIdentifierValueAsString"],
            {f["FeatureName"]: f["ValueAsString"] for f in r["Record"]},
        )
        for r in resp["Records"]
    ]
    return sorted(rows, key=lambda row: (row[0], row[1]))


def _errors(resp) -> list:
    """Errors as sorted (group, identifier, code, message) rows."""
    return sorted(
        (e["FeatureGroupName"], e["RecordIdentifierValueAsString"], e["ErrorCode"], e["ErrorMessage"])
        for e in resp["Errors"]
    )


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """BatchGetRecord refuses each identifier of an unknown feature group in Errors, not the call:
    a known group's record still comes back beside them, a batch of only unknown groups answers
    with no Records, and the same batch is served once the missing group exists."""
    sm = ctx.client("sagemaker")
    fsr = ctx.client("sagemaker-featurestore-runtime")
    shelves = ctx.unique_name("sim2real-fsbg-")
    late = ctx.unique_name("sim2real-fsbg-late-")
    never = ctx.unique_name("sim2real-fsbg-never-")
    arn_prefix = f"arn:aws:sagemaker:{ctx.region}:{ctx.account}:feature-group"
    late_missing = f"Resource Not Found: Amazon SageMaker can't find a FeatureGroup with name [{arn_prefix}/{late}]."
    never_missing = f"Resource Not Found: Amazon SageMaker can't find a FeatureGroup with name [{arn_prefix}/{never}]."

    _create_group(ctx, sm, shelves)
    stamp = f"{time.time():.3f}"
    _put(fsr, shelves, "sku-417", stamp, "aisle-9")
    fetched = _until(
        lambda: fsr.get_record(FeatureGroupName=shelves, RecordIdentifierValueAsString="sku-417"),
        lambda resp: bool(resp.get("Record")),
        _budget(ctx, 30.0, 60.0),
    )
    stored = {f["FeatureName"]: f["ValueAsString"] for f in fetched["Record"]}
    assert stored.get("shelf") == "aisle-9", f"GetRecord served {stored!r}, expected shelf 'aisle-9'"

    mixed = fsr.batch_get_record(
        Identifiers=[
            {"FeatureGroupName": shelves, "RecordIdentifiersValueAsString": ["sku-417"]},
            {"FeatureGroupName": late, "RecordIdentifiersValueAsString": ["sku-1", "sku-2"]},
        ]
    )
    want_record = (shelves, "sku-417", {"sku": "sku-417", "observed_at": stamp, "shelf": "aisle-9"})
    assert _records(mixed) == [want_record], (
        f"the known group's record beside refused entries came back as {_records(mixed)!r}"
    )
    want = sorted(
        [
            (late, "sku-1", "ValidationError", late_missing),
            (late, "sku-2", "ValidationError", late_missing),
        ]
    )
    assert _errors(mixed) == want, (
        f"expected one ValidationError per identifier of the unknown group, got {len(mixed['Errors'])} "
        f"rows with codes {[e['ErrorCode'] for e in mixed['Errors']]!r}"
    )
    assert mixed["UnprocessedIdentifiers"] == [], (
        f"expected no unprocessed identifiers, got {mixed['UnprocessedIdentifiers']!r}"
    )

    def every_unknown():
        return fsr.batch_get_record(
            Identifiers=[
                {"FeatureGroupName": late, "RecordIdentifiersValueAsString": ["sku-1"]},
                {"FeatureGroupName": never, "RecordIdentifiersValueAsString": ["sku-3"]},
            ]
        )

    refused = every_unknown()
    assert refused["Records"] == [], f"a batch of only unknown groups returned {_records(refused)!r}"
    want = sorted(
        [
            (late, "sku-1", "ValidationError", late_missing),
            (never, "sku-3", "ValidationError", never_missing),
        ]
    )
    assert _errors(refused) == want, (
        f"expected each entry of an all-unknown batch refused with ValidationError, got "
        f"{len(refused['Errors'])} rows with codes {[e['ErrorCode'] for e in refused['Errors']]!r}"
    )
    assert refused["UnprocessedIdentifiers"] == [], (
        f"expected no unprocessed identifiers, got {refused['UnprocessedIdentifiers']!r}"
    )

    got = _refusal(lambda: fsr.get_record(FeatureGroupName=late, RecordIdentifierValueAsString="sku-1"))
    assert got == ("ValidationError", late_missing), (
        f"GetRecord on the unknown group answered {got[0]!r} with message length {len(got[1])}"
    )

    # Restore: once the refused group exists and holds the record, the identical batch serves it.
    _create_group(ctx, sm, late)
    restamp = f"{time.time():.3f}"
    _put(fsr, late, "sku-1", restamp, "aisle-2")
    served = _until(
        every_unknown,
        lambda resp: any(r["FeatureGroupName"] == late for r in resp["Records"]),
        _budget(ctx, 30.0, 60.0),
    )
    want_record = (late, "sku-1", {"sku": "sku-1", "observed_at": restamp, "shelf": "aisle-2"})
    assert _records(served) == [want_record], (
        f"after the group was created the batch returned {_records(served)!r}"
    )
    assert _errors(served) == [(never, "sku-3", "ValidationError", never_missing)], (
        f"after the group was created expected only the still-unknown entry refused, got "
        f"{len(served['Errors'])} rows"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
