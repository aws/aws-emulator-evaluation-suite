"""list-records-default-page-size-is-ten."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-records-default-page-size-is-ten"
GROUP = "pagination"
SERVICES = ["sagemaker-featurestore-runtime"]

_ID = "sku"
_AT = "observed_at"
_SKUS = tuple(f"sku-{n:02d}" for n in range(12))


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


def _remove_group(sm, name: str) -> None:
    """Delete the feature group and wait, bounded, until DescribeFeatureGroup reports it gone."""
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
    raise AssertionError(f"feature group {name!r} was still described 150 s after its delete")


def _ready_group(ctx, sm) -> str:
    """An online-store feature group of ours that has reached Created."""
    name = ctx.unique_name("sim2real-fspage-")
    sm.create_feature_group(
        FeatureGroupName=name,
        RecordIdentifierFeatureName=_ID,
        EventTimeFeatureName=_AT,
        FeatureDefinitions=[
            {"FeatureName": _ID, "FeatureType": "String"},
            {"FeatureName": _AT, "FeatureType": "Fractional"},
            {"FeatureName": "aisle", "FeatureType": "Integral"},
        ],
        OnlineStoreConfig={"EnableOnlineStore": True},
        Description="sim2real default page size",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _remove_group(sm, name), "ResourceNotFound"))
    left = ctx.time_left()
    budget = 300.0 if left is None else max(30.0, min(300.0, left - 120.0))
    deadline = time.monotonic() + budget
    status = None
    while time.monotonic() < deadline:
        status = sm.describe_feature_group(FeatureGroupName=name)["FeatureGroupStatus"]
        if status in ("Created", "CreateFailed"):
            break
        time.sleep(2)
    assert status == "Created", f"feature group ended creation in status {status!r}, expected 'Created'"
    return name


def _pages(fsr, group: str, **extra) -> list:
    """The RecordIdentifiers of each page, following NextToken until a page carries none."""
    pages, token = [], None
    for _ in range(20):
        kwargs = dict(FeatureGroupName=group, **extra)
        if token:
            kwargs["NextToken"] = token
        page = fsr.list_records(**kwargs)
        pages.append(list(page["RecordIdentifiers"]))
        token = page.get("NextToken")
        if not token:
            return pages
    raise AssertionError(f"ListRecords still returned a NextToken after 20 pages: {pages!r}")


def _settled_walk(fsr, group: str, expected: set, **extra) -> list:
    """Pages of a full walk, repeated within a bound until it covers ``expected``: the listing
    converges on recent writes."""
    deadline = time.monotonic() + 90.0
    while True:
        pages = _pages(fsr, group, **extra)
        if {rid for page in pages for rid in page} >= expected or time.monotonic() >= deadline:
            return pages
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """ListRecords without MaxResults pages ten identifiers at a time, as MaxResults=10 does, and
    following NextToken until it is absent yields every stored identifier exactly once.

    Reference: https://aws.amazon.com/blogs/machine-learning/batch-write-and-discover-records-in-amazon-sagemaker-feature-store/
    """
    sm = ctx.client("sagemaker")
    fsr = ctx.client("sagemaker-featurestore-runtime")
    group = _ready_group(ctx, sm)

    base = time.time()
    for n, sku in enumerate(_SKUS):
        fsr.put_record(
            FeatureGroupName=group,
            Record=[
                {"FeatureName": _ID, "ValueAsString": sku},
                {"FeatureName": _AT, "ValueAsString": f"{base + n:.3f}"},
                {"FeatureName": "aisle", "ValueAsString": str(n)},
            ],
        )
    expected = set(_SKUS)

    whole = _settled_walk(fsr, group, expected, MaxResults=100)
    assert sorted(rid for page in whole for rid in page) == sorted(expected), (
        f"a MaxResults=100 listing never matched the 12 writes: {whole!r}"
    )

    explicit = _settled_walk(fsr, group, expected, MaxResults=10)
    defaulted = _settled_walk(fsr, group, expected)

    sizes_explicit = [len(p) for p in explicit]
    sizes_default = [len(p) for p in defaulted]
    assert sizes_explicit == [10, 2], f"MaxResults=10 over 12 identifiers paged as {sizes_explicit!r}, expected [10, 2]"
    assert sizes_default == [10, 2], (
        f"omitting MaxResults over 12 identifiers paged as {sizes_default!r}, expected the default 10: [10, 2]"
    )

    flat = [rid for page in defaulted for rid in page]
    repeated = sorted({rid for rid in flat if flat.count(rid) > 1})
    assert not repeated, f"the default-size walk repeated identifiers {repeated!r}"
    assert set(flat) == expected, (
        f"the default-size walk lost {sorted(expected - set(flat))!r} and added {sorted(set(flat) - expected)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
