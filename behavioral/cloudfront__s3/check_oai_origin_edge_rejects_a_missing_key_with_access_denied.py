"""oai-origin-edge-rejects-a-missing-key-with-access-denied."""

from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "oai-origin-edge-rejects-a-missing-key-with-access-denied"
GROUP = "invalidation-edge"
SERVICES = ["cloudfront", "s3"]

@tags("axis:rejection", "concern:data-plane", "concern:negative-classes", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """Through an OAI distribution a missing key is 403 AccessDenied, not 404: the identity has only
    s3:GetObject, so S3 hides whether the key exists. A seeded page and the default root object
    serving is the positive control."""
    cf = ctx.client("cloudfront")
    bucket = _site_bucket(ctx)
    oai = _origin_identity(ctx)
    _grant_identity(ctx, bucket, oai["Id"])
    _seed(ctx, bucket, _SEED)
    created = _site_distribution(ctx, bucket, oai["Id"], enabled=True)["Distribution"]
    did, domain = created["Id"], created["DomainName"]
    _wait_deployed(cf, did)

    page1 = _SEED["page1.html"]
    _get_until(ctx, f"{domain}/page1.html", lambda st, h, b: st == 200 and b == page1,
               "the edge serving page1.html")
    st, _, body = _get(ctx, f"{domain}/")
    assert (st, body) == (200, _SEED["index.html"]), (
        f"the root served {st!r} {body[:120]!r}, expected the DefaultRootObject index.html"
    )

    st, hdrs, body = _get(ctx, f"{domain}/{ctx.unique_name('missing-')}.html")
    assert st == 403, f"a missing key through the identity-bound origin returned HTTP {st!r}: {body[:200]!r}"
    assert "<Code>AccessDenied</Code>" in body, f"the 403 body is not S3's AccessDenied: {body[:300]!r}"


# ===== helpers =====
#: AWS's managed "CachingOptimized" cache policy -- the id CDK's CachePolicy.CACHING_OPTIMIZED pins.
_CACHING_OPTIMIZED = "658327ea-f89d-4fab-a63d-7e88639e58f6"
#: Enable -> Deployed and disable -> Deployed each take about three minutes; the deadline
#: is the tail.
_DEPLOYED_DEADLINE_S = 900
_INVALIDATION_DEADLINE_S = 300
#: A just-deployed distribution's hostname can take a little while to resolve and serve.
_EDGE_DEADLINE_S = 300

#: The three site pages, byte for byte.
_SEED = {
    "index.html": "<html><body><h1>CloudFront Test Page</h1><p>Version 1.0</p></body></html>",
    "page1.html": "<html><body><h1>Page 1</h1><p>Content for testing</p></body></html>",
    "page2.html": "<html><body><h1>Page 2</h1><p>More content</p></body></html>",
}


def _site_bucket(ctx) -> str:
    """The website bucket the CDK stack declares: versioned, SSE-S3, all public access blocked."""
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-cf-site-")
    kw = {"Bucket": bucket}
    # us-east-1 alone REJECTS an explicit LocationConstraint, so only that value is special-cased.
    if ctx.region != "us-east-1":
        kw["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kw)
    ctx.on_cleanup(lambda: _drop_bucket(ctx, bucket))
    s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration={
        "BlockPublicAcls": True, "IgnorePublicAcls": True,
        "BlockPublicPolicy": True, "RestrictPublicBuckets": True,
    })
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    s3.put_bucket_encryption(Bucket=bucket, ServerSideEncryptionConfiguration={
        "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}],
    })
    return bucket


def _bucket_origin_domain(ctx, bucket: str) -> str:
    """The bucket's regional domain, the form CDK's S3Origin hands CloudFront."""
    return f"{bucket}.s3.{ctx.region}.amazonaws.com"


def _origin_identity(ctx) -> dict:
    cf = ctx.client("cloudfront")
    resp = cf.create_cloud_front_origin_access_identity(CloudFrontOriginAccessIdentityConfig={
        "CallerReference": ctx.unique_name("sim2real-cf-oai-"),
        "Comment": "sim2real invalidate-cloudfront-cache",
    })
    oai = resp["CloudFrontOriginAccessIdentity"]
    ctx.on_cleanup(lambda: _drop_identity(ctx, oai["Id"]))
    return oai


def _grant_identity(ctx, bucket: str, oai_id: str) -> None:
    """The bucket policy S3Origin + enforceSSL synthesise: the identity may read, plain HTTP may not.

    A just-minted identity is refused as `MalformedPolicy: Invalid principal` for a few seconds."""
    s3 = ctx.client("s3")
    policy = json.dumps(_bucket_policy(bucket, oai_id))
    deadline = time.monotonic() + 120
    while True:
        try:
            s3.put_bucket_policy(Bucket=bucket, Policy=policy)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "MalformedPolicy" or time.monotonic() > deadline:
                raise
            time.sleep(3)


def _bucket_policy(bucket: str, oai_id: str) -> dict:
    return {"Version": "2012-10-17", "Statement": [
        {"Sid": "OriginIdentityRead", "Effect": "Allow",
         "Principal": {"AWS": f"arn:aws:iam::cloudfront:user/CloudFront Origin Access Identity {oai_id}"},
         "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/*"},
        {"Sid": "EnforceSSL", "Effect": "Deny", "Principal": {"AWS": "*"}, "Action": "s3:*",
         "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
         "Condition": {"Bool": {"aws:SecureTransport": "false"}}},
    ]}


def _seed(ctx, bucket: str, pages: dict[str, str]) -> None:
    s3 = ctx.client("s3")
    for key, body in pages.items():
        s3.put_object(Bucket=bucket, Key=key, Body=body.encode("utf-8"), ContentType="text/html")


def _site_distribution(ctx, bucket: str, oai_id: str, *, enabled: bool) -> dict:
    """The CDK Distribution: S3 origin via the identity, HTTPS redirect, CachingOptimized, index.html."""
    cf = ctx.client("cloudfront")
    resp = cf.create_distribution(DistributionConfig={
        "CallerReference": ctx.unique_name("sim2real-cf-"),
        "Comment": "sim2real invalidate-cloudfront-cache",
        "Enabled": enabled,
        "DefaultRootObject": "index.html",
        "Origins": {"Quantity": 1, "Items": [{
            "Id": "site-bucket",
            "DomainName": _bucket_origin_domain(ctx, bucket),
            "S3OriginConfig": {"OriginAccessIdentity": f"origin-access-identity/cloudfront/{oai_id}"},
        }]},
        "DefaultCacheBehavior": {
            "TargetOriginId": "site-bucket",
            "ViewerProtocolPolicy": "redirect-to-https",
            "CachePolicyId": _CACHING_OPTIMIZED,
        },
    })
    did = resp["Distribution"]["Id"]
    ctx.on_cleanup(lambda: _delete_distribution(ctx, did))
    return resp


def _wait_deployed(cf, did: str) -> dict:
    deadline = time.monotonic() + _DEPLOYED_DEADLINE_S
    while True:
        got = cf.get_distribution(Id=did)
        if got["Distribution"]["Status"] == "Deployed":
            return got
        assert time.monotonic() < deadline, (
            f"distribution {did} did not reach Deployed within {_DEPLOYED_DEADLINE_S}s "
            f"(status {got['Distribution']['Status']!r})"
        )
        time.sleep(2)


def _get(ctx, url: str) -> tuple[int | None, dict, str]:
    """One raw GET, no redirects followed. (None, {}, reason) when the host does not answer."""
    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            return None

    try:
        target, route_headers = ctx.endpoint_route(url)
        opener = urllib.request.build_opener(_NoRedirect, urllib.request.HTTPSHandler(context=_https_context(ctx.http_verify)))
        with opener.open(urllib.request.Request(target, headers=route_headers), timeout=20) as resp:
            return resp.status, dict(resp.headers), resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers), exc.read().decode("utf-8", "replace")
    except (urllib.error.URLError, OSError) as exc:
        return None, {}, f"{type(exc).__name__}: {exc}"


def _get_until(ctx, url: str, predicate, description: str) -> tuple[int | None, dict, str]:
    """GET until predicate(status, headers, body); the edge needs a moment after Deployed."""
    deadline = time.monotonic() + _EDGE_DEADLINE_S
    last = None
    while time.monotonic() < deadline:
        last = _get(ctx, url)
        if predicate(*last):
            return last
        time.sleep(5)
    raise AssertionError(f"{description} not observed within {_EDGE_DEADLINE_S}s; last {last!r}")


def _wait_completed(cf, did: str, iid: str) -> dict:
    deadline = time.monotonic() + _INVALIDATION_DEADLINE_S
    last = None
    while time.monotonic() < deadline:
        last = cf.get_invalidation(DistributionId=did, Id=iid)["Invalidation"]
        if last["Status"] == "Completed":
            return last
        time.sleep(5)
    raise AssertionError(f"invalidation {iid} did not complete within {_INVALIDATION_DEADLINE_S}s: {last!r}")


def _delete_distribution(ctx, did: str) -> None:
    """Disable (if needed), wait for the change to deploy, delete. A failure raises."""
    cf = ctx.client("cloudfront")
    deadline = time.monotonic() + _DEPLOYED_DEADLINE_S
    try:
        while True:
            try:
                got = cf.get_distribution(Id=did)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "NoSuchDistribution":
                    return
                raise
            dist = got["Distribution"]
            if dist["DistributionConfig"]["Enabled"]:
                cfg = cf.get_distribution_config(Id=did)
                body = cfg["DistributionConfig"]
                body["Enabled"] = False
                cf.update_distribution(Id=did, DistributionConfig=body, IfMatch=cfg["ETag"])
            elif dist["Status"] == "Deployed":
                cf.delete_distribution(Id=did, IfMatch=got["ETag"])
                return
            if time.monotonic() > deadline:
                raise RuntimeError(f"cloudfront distribution {did} not deletable within "
                                   f"{_DEPLOYED_DEADLINE_S}s (status {dist['Status']!r})")
            time.sleep(10)
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
        if teardown_code not in ("NoSuchDistribution",):
            raise RuntimeError(
                f"cloudfront distribution {did}: {type(exc).__name__}: {exc}"
            ) from exc


def _drop_identity(ctx, oai_id: str) -> None:
    cf = ctx.client("cloudfront")
    try:
        etag = cf.get_cloud_front_origin_access_identity(Id=oai_id)["ETag"]
        cf.delete_cloud_front_origin_access_identity(Id=oai_id, IfMatch=etag)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchCloudFrontOriginAccessIdentity":
            raise RuntimeError(f"origin access identity {oai_id}: {exc}") from exc
    except Exception as exc:  # noqa: BLE001
        raise RuntimeError(
            f"origin access identity {oai_id}: {type(exc).__name__}: {exc}"
        ) from exc


def _empty_bucket(ctx, bucket: str) -> int:
    """Delete every version and delete marker; return how many remain (-1 on failure)."""
    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
        return len(_versions(ctx, bucket))
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return 0
        raise RuntimeError(f"could not empty {bucket}: {exc}") from exc
    except Exception as exc:  # noqa: BLE001
        raise RuntimeError(f"could not empty {bucket}: {type(exc).__name__}: {exc}") from exc
    return -1


def _versions(ctx, bucket: str) -> list[tuple[str, str]]:
    """(key, version id) for every version and delete marker, paginated."""
    out: list[tuple[str, str]] = []
    for page in ctx.client("s3").get_paginator("list_object_versions").paginate(Bucket=bucket):
        for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or []):
            out.append((v["Key"], v["VersionId"]))
    return sorted(out)


def _drop_bucket(ctx, bucket: str) -> None:
    if _empty_bucket(ctx, bucket) != 0:
        raise RuntimeError(f"bucket {bucket} not empty; delete skipped")
    try:
        ctx.client("s3").delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise RuntimeError(f"could not delete bucket {bucket}: {exc}") from exc


def _error_code(fn) -> str:
    """The AWS error code fn() raises; raises itself when the call SUCCEEDS."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _https_context(verify) -> ssl.SSLContext:
    """The TLS context http.client builds by default, verifying with ``ctx.http_verify``."""
    if verify is False:
        context = ssl._create_unverified_context()
    else:
        context = ssl.create_default_context(cafile=verify if isinstance(verify, str) and verify else None)
    context.set_alpn_protocols(["http/1.1"])
    if context.post_handshake_auth is not None:
        context.post_handshake_auth = True
    return context


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
