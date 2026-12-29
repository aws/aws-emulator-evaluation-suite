"""update-record-list-element-over-358400-chars-rejected."""
from __future__ import annotations

import datetime
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-record-list-element-over-358400-chars-rejected"
GROUP = "limits"
SERVICES = ["sagemaker-featurestore-runtime", "sagemaker"]

_ELEMENT_MAX = 358400
_FITS = 300000
_IN_MEMORY_READY_S = 1200.0
_IN_MEMORY_GONE_S = 900.0


def _cap(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 60.0))


def _refused(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an accepted call raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted: {str(answer)[:300]!r}")


def _until_created(sm, group: str, budget_s: float) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        state = sm.describe_feature_group(FeatureGroupName=group)["FeatureGroupStatus"]
        if state == "Created":
            return
        assert state == "Creating", f"in-memory feature group went to {state!r}"
        assert time.monotonic() < deadline, f"in-memory feature group not Created within {budget_s}s"
        time.sleep(2)


def _delete_and_wait(sm, group: str, budget_s: float) -> None:
    """Delete the group, then read until it is gone."""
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
        assert time.monotonic() < deadline, f"{group} still described after {budget_s}s"
        time.sleep(2)


def _labels(fsr, group: str) -> list[str]:
    record = fsr.get_record(FeatureGroupName=group, RecordIdentifierValueAsString="crew-3")["Record"]
    return next(f.get("ValueAsStringList") for f in record if f["FeatureName"] == "labels")


def _labels_become(fsr, group: str, expected: list[str], budget_s: float) -> list[str]:
    """Poll the list feature until it equals ``expected``; return the last value read."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = _labels(fsr, group)
        if seen == expected or time.monotonic() > deadline:
            return seen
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


def _sketch(text: str) -> str:
    return f"<{len(text)} chars: {text[:160]!r} ... {text[-160:]!r}>"


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """UpdateRecord refuses a list feature element over 358400 characters as ValidationException
    and leaves the list unchanged; a 300000-character element is stored.
    """
    sm = ctx.client("sagemaker")
    fsr = ctx.client("sagemaker-featurestore-runtime")
    group = ctx.unique_name("sim2real-behav-fsr-list-")

    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=5)
    ctx.on_cleanup(lambda: _drop_lineage(sm, group, since))
    sm.create_feature_group(
        FeatureGroupName=group,
        RecordIdentifierFeatureName="crew_id",
        EventTimeFeatureName="seen_at",
        FeatureDefinitions=[
            {"FeatureName": "crew_id", "FeatureType": "String"},
            {"FeatureName": "seen_at", "FeatureType": "String"},
            {"FeatureName": "labels", "FeatureType": "String", "CollectionType": "List"},
        ],
        OnlineStoreConfig={"EnableOnlineStore": True, "StorageType": "InMemory"},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _delete_and_wait(sm, group, _cap(ctx, _IN_MEMORY_GONE_S)))
    _until_created(sm, group, _cap(ctx, _IN_MEMORY_READY_S))

    seen_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 60))
    fsr.put_record(FeatureGroupName=group, Record=[
        {"FeatureName": "crew_id", "ValueAsString": "crew-3"},
        {"FeatureName": "seen_at", "ValueAsString": seen_at},
        {"FeatureName": "labels", "ValueAsStringList": ["initial"]},
    ])
    first = _labels_become(fsr, group, ["initial"], _cap(ctx, 60.0))
    assert first == ["initial"], f"the written list reads back as {str(first)[:200]!r}"

    def update(element: str):
        return fsr.update_record(
            FeatureGroupName=group,
            RecordIdentifierValueAsString="crew-3",
            Features=[{"FeatureName": "labels", "ValueAsStringList": [element]}],
        )

    too_long = "m" * (_ELEMENT_MAX + 1)
    code, message = _refused(lambda: update(too_long))
    wanted = (
        f"1 validation error detected: Value '[{too_long}]' at "
        "'features.1.member.valueAsStringList' failed to satisfy constraint: "
        "Member must satisfy constraint: [Member must have length less than or equal to 358400, "
        "Member must have length greater than or equal to 0, "
        "Member must satisfy regular expression pattern: .*]"
    )
    assert code == "ValidationException", f"a {len(too_long)}-char element answered {code!r}"
    assert message == wanted, f"message was {_sketch(message)}, expected {_sketch(wanted)}"

    kept = _labels(fsr, group)
    assert kept == ["initial"], f"after the refused update the list holds {str(kept)[:200]!r}"

    fits = "m" * _FITS
    update(fits)
    stored = _labels_become(fsr, group, [fits], _cap(ctx, 60.0))
    assert stored == [fits], (
        f"after a {_FITS}-char update the list holds {[len(v) for v in stored or []]!r} char elements"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
