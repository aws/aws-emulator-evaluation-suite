"""list-distributions-by-connection-mode-marker-pages-own-tenant-only-distributions."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-distributions-by-connection-mode-marker-pages-own-tenant-only-distributions"
GROUP = "pagination"
SERVICES = ["cloudfront"]

_PAGE = 1
_TAG = {"Key": "sim2real", "Value": CHECK}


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


def _until(ctx, read, done, what: str, floor_s: float = 60.0):
    """Read until ``done(value)``; raise naming ``what`` and the last value when time runs out."""
    deadline = time.monotonic() + max(floor_s, ctx.time_left() - 120.0)
    delay = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen in time; last read {value!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 20.0)


def _origin_bucket(ctx) -> str:
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-cfpage-").lower()[:63]
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [_TAG]})
    return f"{bucket}.s3.{ctx.region}.amazonaws.com"


def _cache_policy(ctx, cf) -> str:
    name = ctx.unique_name("sim2real-cfpage-cp-")[:128]
    created = cf.create_cache_policy(
        CachePolicyConfig={
            "Name": name,
            "MinTTL": 0,
            "DefaultTTL": 0,
            "MaxTTL": 0,
            "ParametersInCacheKeyAndForwardedToOrigin": {
                "EnableAcceptEncodingGzip": False,
                "HeadersConfig": {"HeaderBehavior": "none"},
                "CookiesConfig": {"CookieBehavior": "none"},
                "QueryStringsConfig": {"QueryStringBehavior": "none"},
            },
        }
    )
    policy_id = created["CachePolicy"]["Id"]

    def _delete() -> None:
        etag = cf.get_cache_policy(Id=policy_id)["ETag"]
        cf.delete_cache_policy(Id=policy_id, IfMatch=etag)

    ctx.on_cleanup(_teardown(_delete, "NoSuchCachePolicy"))
    return policy_id


def _delete_disabled_distribution(ctx, cf, dist_id: str) -> None:
    got = _until(
        ctx,
        lambda: cf.get_distribution(Id=dist_id),
        lambda r: r["Distribution"]["Status"] == "Deployed",
        "the distribution reaching Deployed before its delete",
    )
    cf.delete_distribution(Id=dist_id, IfMatch=got["ETag"])
    _until(
        ctx,
        lambda: _distribution_gone(cf, dist_id),
        bool,
        "the distribution reading NoSuchDistribution after its delete",
    )


def _distribution_gone(cf, dist_id: str) -> bool:
    try:
        cf.get_distribution(Id=dist_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchDistribution":
            return True
        raise
    return False


def _tenant_only_distribution(ctx, cf, origin: str, policy_id: str, n: int) -> str:
    created = cf.create_distribution_with_tags(
        DistributionConfigWithTags={
            "DistributionConfig": {
                "CallerReference": ctx.unique_name(f"sim2real-cfpage-{n}-"),
                "Comment": f"paged listing member {n}",
                "Enabled": False,
                "ConnectionMode": "tenant-only",
                "TenantConfig": {"ParameterDefinitions": []},
                "Origins": {
                    "Quantity": 1,
                    "Items": [
                        {
                            "Id": "own-bucket",
                            "DomainName": origin,
                            "S3OriginConfig": {"OriginAccessIdentity": ""},
                        }
                    ],
                },
                "DefaultCacheBehavior": {
                    "TargetOriginId": "own-bucket",
                    "ViewerProtocolPolicy": "https-only",
                    "CachePolicyId": policy_id,
                },
            },
            "Tags": {"Items": [_TAG]},
        }
    )
    dist_id = created["Distribution"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda d=dist_id: _delete_disabled_distribution(ctx, cf, d), "NoSuchDistribution")
    )
    assert created["Distribution"]["DistributionConfig"]["ConnectionMode"] == "tenant-only", (
        f"created distribution echoed ConnectionMode "
        f"{created['Distribution']['DistributionConfig'].get('ConnectionMode')!r}"
    )
    assert re.fullmatch(r"E[0-9A-Z]{8,}", dist_id), f"distribution id of length {len(dist_id)} is not E[0-9A-Z]+"
    return dist_id


def _walk(cf) -> list[dict]:
    """Every page of the tenant-only partition at MaxItems=1, each Marker taken from NextMarker."""
    pages = []
    marker = None
    for _ in range(500):
        kwargs = {"ConnectionMode": "tenant-only", "MaxItems": _PAGE}
        if marker is not None:
            kwargs["Marker"] = marker
        page = cf.list_distributions_by_connection_mode(**kwargs)["DistributionList"]
        pages.append(page)
        if not page["IsTruncated"]:
            return pages
        marker = page["NextMarker"]
    raise AssertionError(f"tenant-only listing still truncated after {len(pages)} pages")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListDistributionsByConnectionMode pages at MaxItems=1: each page holds one item and a
    NextMarker that, passed back as Marker, reaches every own tenant-only distribution once."""
    cf = ctx.client("cloudfront")
    origin = _origin_bucket(ctx)
    policy_id = _cache_policy(ctx, cf)
    own = {_tenant_only_distribution(ctx, cf, origin, policy_id, n) for n in (1, 2)}

    pages = _until(
        ctx,
        lambda: _walk(cf),
        lambda ps: own <= {i["Id"] for p in ps for i in p.get("Items", [])},
        "both own tenant-only distributions appearing in the paged listing",
    )

    first = pages[0]
    assert first["IsTruncated"] is True, f"first page IsTruncated={first['IsTruncated']!r}"
    assert first["MaxItems"] == _PAGE, f"first page echoed MaxItems={first['MaxItems']!r}"
    assert first["Quantity"] == _PAGE and len(first["Items"]) == _PAGE, (
        f"first page held Quantity={first['Quantity']!r}, {len(first['Items'])} item(s)"
    )
    assert first.get("NextMarker"), f"first truncated page carried no NextMarker: {first!r}"

    for n, page in enumerate(pages[1:], start=2):
        assert page["Quantity"] <= _PAGE and len(page.get("Items", [])) == page["Quantity"], (
            f"page {n} held Quantity={page['Quantity']!r}, {len(page.get('Items', []))} item(s)"
        )
    for n, page in enumerate(pages[:-1], start=1):
        assert page["IsTruncated"] is True and page.get("NextMarker"), (
            f"page {n} of {len(pages)} ended the walk early: IsTruncated={page['IsTruncated']!r}"
        )
    last = pages[-1]
    assert last["IsTruncated"] is False and "NextMarker" not in last, (
        f"last page IsTruncated={last['IsTruncated']!r} NextMarker={last.get('NextMarker')!r}"
    )

    ids = [i["Id"] for p in pages for i in p.get("Items", [])]
    assert len(ids) == len(set(ids)), f"{len(ids) - len(set(ids))} id(s) appeared on more than one page"
    modes = {i["Id"]: i.get("ConnectionMode") for p in pages for i in p.get("Items", [])}
    assert all(modes[d] == "tenant-only" for d in own), (
        f"own distributions listed with modes {[modes[d] for d in sorted(own)]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
