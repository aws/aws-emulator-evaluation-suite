"""batch-get-record-identifier-over-358400-chars-rejected."""
from __future__ import annotations

import datetime
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-record-identifier-over-358400-chars-rejected"
GROUP = "limits"
SERVICES = ["sagemaker-featurestore-runtime", "sagemaker"]

_LIMIT = 358400
_READY_BUDGET_S = 600.0
_GONE_BUDGET_S = 600.0


def _poll_cap(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 60.0))


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; a success raises with what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call answered {str(result)[:300]!r}")


def _await_created(sm, group: str, budget_s: float) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        status = sm.describe_feature_group(FeatureGroupName=group)["FeatureGroupStatus"]
        if status == "Created":
            return
        assert status == "Creating", f"feature group reached {status!r} instead of Created"
        assert time.monotonic() < deadline, f"feature group still Creating after {budget_s}s"
        time.sleep(2)


def _remove_group(sm, group: str, budget_s: float) -> None:
    """Delete the feature group and wait until a describe no longer finds it."""
    try:
        sm.delete_feature_group(FeatureGroupName=group)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFound":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            sm.describe_feature_group(FeatureGroupName=group)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFound":
                return
            raise
        assert time.monotonic() < deadline, f"feature group {group} still present after {budget_s}s"
        time.sleep(2)


def _until_readable(fsr, group: str, record: list, budget_s: float) -> None:
    """Read the record back until GetRecord serves exactly what was written."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = fsr.get_record(FeatureGroupName=group, RecordIdentifierValueAsString="parcel-88").get("Record")
        if seen == record:
            return
        assert time.monotonic() < deadline, f"GetRecord served {seen!r}, expected {record!r}"
        time.sleep(1)


def _drop_lineage(sm, group: str, since) -> None:
    """Delete the lineage contexts SageMaker keeps for the group, and their associations."""
    names, arns, token = [], [], None
    while True:
        page = sm.list_contexts(CreatedAfter=since, **({"NextToken": token} if token else {}))
        mine = [c for c in page["ContextSummaries"] if c["ContextName"].startswith(group + "-")]
        names += [c["ContextName"] for c in mine]
        arns += [c["ContextArn"] for c in mine]
        token = page.get("NextToken")
        if not token:
            break
    links = set()
    for arn in arns:
        for side in ("SourceArn", "DestinationArn"):
            for link in sm.list_associations(**{side: arn})["AssociationSummaries"]:
                links.add((link["SourceArn"], link["DestinationArn"]))
    for source, destination in sorted(links):
        try:
            sm.delete_association(SourceArn=source, DestinationArn=destination)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFound":
                raise
    for name in sorted(names, key=len, reverse=True):
        try:
            sm.delete_context(ContextName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFound":
                raise


def _brief(text: str) -> str:
    return f"<{len(text)} chars: {text[:160]!r} ... {text[-160:]!r}>"


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """BatchGetRecord refuses a 358401-char identifier as ValidationException; at 358400 it answers
    with the stored record found and the long identifier reported in Errors, not in Records.
    """
    sm = ctx.client("sagemaker")
    fsr = ctx.client("sagemaker-featurestore-runtime")
    group = ctx.unique_name("sim2real-behav-fsr-bgid-")

    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=5)
    ctx.on_cleanup(lambda: _drop_lineage(sm, group, since))
    sm.create_feature_group(
        FeatureGroupName=group,
        RecordIdentifierFeatureName="parcel_id",
        EventTimeFeatureName="scanned_at",
        FeatureDefinitions=[
            {"FeatureName": "parcel_id", "FeatureType": "String"},
            {"FeatureName": "scanned_at", "FeatureType": "String"},
            {"FeatureName": "depot", "FeatureType": "String"},
        ],
        OnlineStoreConfig={"EnableOnlineStore": True},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _remove_group(sm, group, _poll_cap(ctx, _GONE_BUDGET_S)))
    _await_created(sm, group, _poll_cap(ctx, _READY_BUDGET_S))

    scanned_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 60))
    stored = [
        {"FeatureName": "parcel_id", "ValueAsString": "parcel-88"},
        {"FeatureName": "scanned_at", "ValueAsString": scanned_at},
        {"FeatureName": "depot", "ValueAsString": "harbor"},
    ]
    fsr.put_record(FeatureGroupName=group, Record=stored)
    _until_readable(fsr, group, stored, _poll_cap(ctx, 60.0))

    over = "p" * (_LIMIT + 1)
    code, message = _refusal(lambda: fsr.batch_get_record(
        Identifiers=[{"FeatureGroupName": group, "RecordIdentifiersValueAsString": ["parcel-88", over]}]
    ))
    expected = (
        f"1 validation error detected: Value '[parcel-88, {over}]' at "
        "'identifiers.1.member.recordIdentifiersValueAsString' failed to satisfy constraint: "
        "Member must satisfy constraint: [Member must have length less than or equal to 358400, "
        "Member must have length greater than or equal to 0, "
        "Member must satisfy regular expression pattern: .*]"
    )
    assert code == "ValidationException", f"a {len(over)}-char identifier answered code {code!r}"
    assert message == expected, f"refusal message was {_brief(message)}, expected {_brief(expected)}"

    at_limit = "p" * _LIMIT
    answer = fsr.batch_get_record(
        Identifiers=[{"FeatureGroupName": group, "RecordIdentifiersValueAsString": ["parcel-88", at_limit]}]
    )
    records = [(r["FeatureGroupName"], r["RecordIdentifierValueAsString"], r["Record"]) for r in answer["Records"]]
    assert records == [(group, "parcel-88", stored)], (
        f"beside a {_LIMIT}-char identifier the stored record came back as {str(records)[:400]!r}"
    )
    errors = [(e["FeatureGroupName"], e["RecordIdentifierValueAsString"] == at_limit) for e in answer["Errors"]]
    assert errors == [(group, True)], (
        f"the {_LIMIT}-char identifier was reported as {str(errors)[:400]!r}"
    )
    assert answer["UnprocessedIdentifiers"] == [], (
        f"unprocessed identifiers: {str(answer['UnprocessedIdentifiers'])[:300]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
