"""invalidation-refreshes-once-and-the-edge-re-caches-the-updated-object."""

from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invalidation-refreshes-once-and-the-edge-re-caches-the-updated-object"
GROUP = "invalidation-edge"
SERVICES = ["cloudfront", "s3"]


@tags("axis:happy-path", "concern:data-plane", "concern:e2e", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An invalidation evicts once: after /* refreshes index.html to v2 the edge caches v2 again, so a
    later v3 at the origin stays unseen until a second invalidation of /index.html serves it. Every
    deploy that changes an object needs its own invalidation.
    """
    cf = ctx.client("cloudfront")
    s3 = ctx.client("s3")
    bucket = _site_bucket(ctx)
    oai = _origin_identity(ctx)
    _grant_identity(ctx, bucket, oai["Id"])
    _seed(ctx, bucket, _SEED)
    created = _site_distribution(ctx, bucket, oai["Id"], enabled=True)["Distribution"]
    did, domain = created["Id"], created["DomainName"]
    _wait_deployed(cf, did)

    url = f"{domain}/index.html"
    v1 = _SEED["index.html"]
    v2 = v1.replace("Version 1.0", "Version 2.0")
    v3 = v1.replace("Version 1.0", "Version 3.0")
    _get_until(ctx, url, lambda st, h, b: st == 200 and b == v1,
               "the edge serving the seeded index.html")

    def put(body: str) -> None:
        s3.put_object(Bucket=bucket, Key="index.html", Body=body.encode("utf-8"),
                      ContentType="text/html")

    def invalidate(path: str) -> None:
        inv = cf.create_invalidation(DistributionId=did, InvalidationBatch={
            "Paths": {"Quantity": 1, "Items": [path]},
            "CallerReference": ctx.unique_name("sim2real-inv-"),
        })["Invalidation"]
        _wait_completed(cf, did, inv["Id"])

    put(v2)
    invalidate("/*")
    _, _, body = _get_until(ctx, url, lambda st, h, b: st == 200 and b != v1,
                            "the edge serving something other than the stale v1")
    assert body == v2, f"after the /* invalidation the edge serves {body!r}, expected {v2!r}"
    # The refetched v2 is cached again under CachingOptimized: wait for it to answer as a Hit.
    _get_until(ctx, url,
               lambda st, h, b: st == 200 and b == v2 and h.get("X-Cache", "").startswith("Hit"),
               "the refreshed v2 served as a cache Hit")

    put(v3)
    reads = [_get(ctx, url)[::2] for _ in range(3)]
    assert reads == [(200, v2)] * 3, (
        f"with v3 at the origin and no new invalidation the edge served {reads!r}; the earlier "
        f"invalidation must not keep the object uncached"
    )

    invalidate("/index.html")
    _, _, body = _get_until(ctx, url, lambda st, h, b: st == 200 and b != v2,
                            "the edge serving something other than the cached v2")
    assert body == v3, f"after invalidating /index.html the edge serves {body!r}, expected {v3!r}"


#: AWS's managed "CachingOptimized" cache policy: a cached 200 lives for a day by default.
_CACHING_OPTIMIZED = "658327ea-f89d-4fab-a63d-7e88639e58f6"
#: Enable -> Deployed and disable -> Deployed each took about three minutes on real AWS; the
#: deadline is the tail. Declaring it also lifts the suite's per-check and cleanup budgets.
_DEPLOYED_DEADLINE_S = 900
_INVALIDATION_DEADLINE_S = 300
#: A just-deployed distribution's hostname can take a little while to resolve and serve.
_EDGE_DEADLINE_S = 300

#: The three pages the site bucket is seeded with.
_SEED = {
    "index.html": "<html><body><h1>CloudFront Test Page</h1><p>Version 1.0</p></body></html>",
    "page1.html": "<html><body><h1>Page 1</h1><p>Content for testing</p></body></html>",
    "page2.html": "<html><body><h1>Page 2</h1><p>More content</p></body></html>",
}


def _site_bucket(ctx) -> str:
    """A private website bucket: versioned, SSE-S3, all public access blocked."""
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-cf-site-")
    kw = {"Bucket": bucket}
    # us-east-1 is named for S3's region-pinned legacy default: it alone REJECTS an explicit
    # LocationConstraint, so the region is read from ctx and only that one value is special-cased.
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
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real:managed", "Value": "true"}]})
    return bucket


def _bucket_origin_domain(ctx, bucket: str) -> str:
    """The bucket's regional domain, the S3 origin form CloudFront takes."""
    return f"{bucket}.s3.{ctx.region}.amazonaws.com"


def _origin_identity(ctx) -> dict:
    cf = ctx.client("cloudfront")
    resp = cf.create_cloud_front_origin_access_identity(CloudFrontOriginAccessIdentityConfig={
        "CallerReference": ctx.unique_name("sim2real-cf-oai-"),
        "Comment": CHECK,
    })
    oai = resp["CloudFrontOriginAccessIdentity"]
    ctx.on_cleanup(lambda: _drop_identity(ctx, oai["Id"]))
    return oai


def _grant_identity(ctx, bucket: str, oai_id: str) -> None:
    """A bucket policy where the identity may read and plain HTTP may not.

    S3 validates the identity principal against CloudFront, and a just-minted identity is refused
    as `MalformedPolicy: Invalid principal` for a few seconds. That refusal is
    retried here, bounded, on THIS call only.
    """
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
    """S3 origin via the identity, HTTPS redirect, CachingOptimized, index.html as root object."""
    cf = ctx.client("cloudfront")
    resp = cf.create_distribution(DistributionConfig={
        "CallerReference": ctx.unique_name("sim2real-cf-"),
        "Comment": CHECK,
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
    cf.tag_resource(Resource=resp["Distribution"]["ARN"],
                    Tags={"Items": [{"Key": "sim2real:managed", "Value": "true"}]})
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
    """Disable if enabled, wait for Deployed, delete with the current ETag; raises if it survives."""
    cf = ctx.client("cloudfront")
    deadline = time.monotonic() + _DEPLOYED_DEADLINE_S
    while time.monotonic() < deadline:
        try:
            got = cf.get_distribution(Id=did)
            cfg = got["Distribution"]["DistributionConfig"]
            if cfg["Enabled"]:
                cfg["Enabled"] = False
                cf.update_distribution(Id=did, IfMatch=got["ETag"], DistributionConfig=cfg)
            elif got["Distribution"]["Status"] == "Deployed":
                cf.delete_distribution(Id=did, IfMatch=got["ETag"])
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NoSuchDistribution":
                return
            # A concurrent change rotated the ETag, or the disable has not deployed yet: retry.
            if code not in ("DistributionNotDisabled", "PreconditionFailed"):
                raise
        time.sleep(10)
    raise AssertionError(f"distribution {did} not deleted within {_DEPLOYED_DEADLINE_S}s")


def _drop_identity(ctx, oai_id: str) -> None:
    """Delete the identity; only NoSuchCloudFrontOriginAccessIdentity means it is already gone."""
    cf = ctx.client("cloudfront")
    try:
        etag = cf.get_cloud_front_origin_access_identity(Id=oai_id)["ETag"]
        cf.delete_cloud_front_origin_access_identity(Id=oai_id, IfMatch=etag)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchCloudFrontOriginAccessIdentity":
            raise


def _drop_bucket(ctx, bucket: str) -> None:
    """Delete every version and delete marker, then the bucket; only NoSuchBucket means gone."""
    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs, "Quiet": True})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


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
