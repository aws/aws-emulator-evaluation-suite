"""list-records-next-token-from-other-group-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-records-next-token-from-other-group-rejected"
GROUP = "pagination"
SERVICES = ["sagemaker-featurestore-runtime"]


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the request was accepted instead of refused: {out!r}")


def _make_group(ctx, sm, prefix):
    """Create an online-only feature group keyed by ``sku`` and register its deletion."""
    name = ctx.unique_name(prefix)
    sm.create_feature_group(
        FeatureGroupName=name,
        RecordIdentifierFeatureName="sku",
        EventTimeFeatureName="observed",
        FeatureDefinitions=[
            {"FeatureName": "sku", "FeatureType": "String"},
            {"FeatureName": "observed", "FeatureType": "Fractional"},
            {"FeatureName": "stock", "FeatureType": "Integral"},
        ],
        OnlineStoreConfig={"EnableOnlineStore": True},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda n=name: _drop_group(sm, n))
    return name


def _drop_group(sm, name):
    """Delete the feature group; only ResourceNotFound counts as already gone."""
    try:
        sm.delete_feature_group(FeatureGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFound":
            raise


def _await_created(sm, names, budget_s):
    """Poll DescribeFeatureGroup until every named group reports Created."""
    deadline = time.monotonic() + budget_s
    pending = set(names)
    status = {}
    while True:
        for n in sorted(pending):
            status[n] = sm.describe_feature_group(FeatureGroupName=n)["FeatureGroupStatus"]
            if status[n] == "CreateFailed":
                raise AssertionError(f"a feature group ended in {status[n]!r}")
            if status[n] == "Created":
                pending.discard(n)
        if not pending or time.monotonic() >= deadline:
            break
        time.sleep(2)
    assert not pending, f"{len(pending)} group(s) not Created in {budget_s:.0f}s: {sorted(status.values())!r}"


def _write(fsr, group, skus, at):
    for sku in skus:
        fsr.put_record(
            FeatureGroupName=group,
            Record=[
                {"FeatureName": "sku", "ValueAsString": sku},
                {"FeatureName": "observed", "ValueAsString": repr(at)},
                {"FeatureName": "stock", "ValueAsString": "7"},
            ],
        )


def _converged(fsr, group, want, budget_s=60.0):
    """Poll an unpaged ListRecords until it returns exactly ``want``; return that list."""
    deadline = time.monotonic() + budget_s
    while True:
        got = fsr.list_records(FeatureGroupName=group, MaxResults=100)["RecordIdentifiers"]
        if sorted(got) == sorted(want) or time.monotonic() >= deadline:
            break
        time.sleep(2)
    assert sorted(got) == sorted(want), f"ListRecords on a group never converged to {sorted(want)!r}: {got!r}"
    return got


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A NextToken ListRecords issued for one feature group is refused when sent with another
    group's name, so a continuation token cannot read across groups; on its own group it resumes."""
    sm = ctx.client("sagemaker")
    fsr = ctx.client("sagemaker-featurestore-runtime")
    source = _make_group(ctx, sm, "sim2real-lrsrc-")
    other = _make_group(ctx, sm, "sim2real-lrdst-")
    _await_created(sm, [source, other], min(300.0, max(60.0, (ctx.time_left() or 300.0) - 60.0)))

    now = time.time()
    source_ids = ["sku-100", "sku-200", "sku-300"]
    other_ids = ["sku-900", "sku-901", "sku-902"]
    _write(fsr, source, source_ids, now)
    _write(fsr, other, other_ids, now)
    _converged(fsr, source, source_ids)
    _converged(fsr, other, other_ids)

    first = fsr.list_records(FeatureGroupName=source, MaxResults=1)
    token = first.get("NextToken")
    assert token, f"a MaxResults=1 page over 3 records carried no NextToken: {first!r}"

    got = _refusal(lambda: fsr.list_records(FeatureGroupName=other, MaxResults=100, NextToken=token))
    assert got == ("ValidationError", "Invalid pagination token"), f"source group's token on the other group answered {got!r}"

    # Positive control: the same token on the group that issued it resumes without overlap.
    rest = fsr.list_records(FeatureGroupName=source, MaxResults=100, NextToken=token)
    resumed = first["RecordIdentifiers"] + rest["RecordIdentifiers"]
    assert sorted(resumed) == sorted(source_ids), f"token on its own group resumed to {resumed!r}"
    assert not set(rest["RecordIdentifiers"]) & set(other_ids), f"resumed page held other-group ids: {rest!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
