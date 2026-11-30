"""oac-origin-tenant-directory-path-rejected-until-list-reveals-no-such-key."""

from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "oac-origin-tenant-directory-path-rejected-until-list-reveals-no-such-key"
GROUP = "origin-error-edge"
SERVICES = ["cloudfront", "s3"]


@tags("axis:rejection", "concern:data-plane", "concern:negative-classes", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A directory-style tenant URL forwards to S3 as the literal key `<tenant>/` and is refused:
    403 AccessDenied while the OAC grants only s3:GetObject, flipping to 404 NoSuchKey naming that
    exact key once s3:ListBucket is also granted -- proving the path is relayed unmodified.
    """
    cf = ctx.client("cloudfront")
    bucket = _tenant_bucket(ctx)
    _grant_cloudfront(ctx, bucket)
    for tenant in ("basalt-tenant", "onyx-test"):
        _seed_tenant(ctx, bucket, tenant)
    oac_id = _origin_access_control(ctx)
    created = _create_distribution(ctx, _distribution_config(ctx, bucket, oac_id, enabled=True))
    did, domain = created["Id"], created["DomainName"]
    _wait_deployed(cf, did)

    # Positive control: the object path serves the provisioned page, byte for byte.
    want = _index_html("onyx-test")
    st, hdrs, body = _get_until(ctx, f"{domain}/onyx-test/index.html",
                                lambda st, h, b: st == 200, "the edge serving onyx-test/index.html")
    assert body == want, f"onyx-test/index.html served {body[:200]!r}, expected the provisioned page"

    # The fault: the directory URL the workflow stores in DynamoDB, and the slash-less form.
    st, hdrs, body = _get(ctx, f"{domain}/onyx-test/")
    assert st == 403, f"/onyx-test/ through the bare distribution returned HTTP {st!r}: {body[:300]!r}"
    assert "<Code>AccessDenied</Code>" in body, f"the 403 body is not S3's AccessDenied: {body[:300]!r}"
    st, _, body = _get(ctx, f"{domain}/onyx-test")
    assert st == 403, f"/onyx-test (no slash) returned HTTP {st!r}: {body[:300]!r}"
    # No default root object, so the distribution root is refused the same way.
    st, _, body = _get(ctx, f"{domain}/")
    assert st == 403, f"/ with no DefaultRootObject returned HTTP {st!r}: {body[:300]!r}"

    # Repair the one thing that hides existence. A path never requested before, so no cached 403.
    _grant_cloudfront(ctx, bucket, list_bucket=True)
    st, _, body = _get_until(ctx, f"{domain}/basalt-tenant/", lambda st, h, b: st == 404,
                             "a 404 for /basalt-tenant/ once s3:ListBucket is granted")
    assert "<Code>NoSuchKey</Code>" in body, f"the 404 body is not S3's NoSuchKey: {body[:300]!r}"
    assert "<Key>basalt-tenant/</Key>" in body, (
        f"S3 was not asked for the verbatim key 'basalt-tenant/': {body[:300]!r}"
    )
    st, _, body = _get(ctx, f"{domain}/basalt-tenant/index.html")
    assert (st, body) == (200, _index_html("basalt-tenant")), (
        f"basalt-tenant/index.html served {st!r} {body[:200]!r} after the policy change"
    )


# ===== self-contained helpers =====
#: AWS's managed "CachingOptimized" cache policy, by its fixed id.
_CACHING_OPTIMIZED = "658327ea-f89d-4fab-a63d-7e88639e58f6"
#: Create -> Deployed and disable -> Deployed each took about three minutes on real AWS (a disabled
#: distribution measured 167 s); the deadline is the tail. Declaring it also lifts the suite's
#: per-check and cleanup budgets.
_DEPLOYED_DEADLINE_S = 900
#: A just-deployed distribution's hostname can take a little while to resolve and serve.
_EDGE_DEADLINE_S = 300


def _index_html(tenant_id: str) -> str:
    """The page the check writes to <tenant>/index.html."""
    return f"""<!DOCTYPE html>
<html>
<head>
    <title>Tenant: {tenant_id}</title>
    <script src="app.js"></script>
</head>
<body>
    <h1>Welcome to {tenant_id}</h1>
    <p>This is your tenant application.</p>
    <div id="tenant-info"></div>
</body>
</html>"""


def _app_js(tenant_id: str) -> str:
    """The script the check writes to <tenant>/app.js."""
    return f"""
document.addEventListener('DOMContentLoaded', function() {{
    document.getElementById('tenant-info').innerHTML = 
        '<p>Tenant ID: {tenant_id}</p>' +
        '<p>Loaded at: ' + new Date().toISOString() + '</p>';
}});
"""


def _tenant_bucket(ctx) -> str:
    """The stack's TenantServicesBucket: versioned, SSE-S3, every public access path blocked."""
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-cf-tenant-")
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
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return bucket


def _bucket_origin_domain(ctx, bucket: str) -> str:
    """The bucket's regional domain -- what the stack hands CloudFront as `bucketRegionalDomainName`."""
    return f"{bucket}.s3.{ctx.region}.amazonaws.com"


def _grant_cloudfront(ctx, bucket: str, *, list_bucket: bool = False) -> None:
    """The stack's AllowCloudFrontServicePrincipal statement: GetObject for any distribution of the
    account. `list_bucket` adds s3:ListBucket on the bucket itself, which the stack does NOT grant."""
    statements = [{
        "Sid": "AllowCloudFrontServicePrincipal", "Effect": "Allow",
        "Principal": {"Service": "cloudfront.amazonaws.com"},
        "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/*",
        "Condition": {"StringLike": {"AWS:SourceArn": f"arn:aws:cloudfront::{ctx.account}:distribution/*"}},
    }]
    if list_bucket:
        statements.append({
            "Sid": "AllowCloudFrontList", "Effect": "Allow",
            "Principal": {"Service": "cloudfront.amazonaws.com"},
            "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}",
            "Condition": {"StringLike": {"AWS:SourceArn": f"arn:aws:cloudfront::{ctx.account}:distribution/*"}},
        })
    ctx.client("s3").put_bucket_policy(
        Bucket=bucket, Policy=json.dumps({"Version": "2012-10-17", "Statement": statements}))


def _seed_tenant(ctx, bucket: str, tenant_id: str) -> None:
    """What ProvisionKeyspaceFunction uploads for one tenant (the 'S3 objects are there' premise)."""
    s3 = ctx.client("s3")
    s3.put_object(Bucket=bucket, Key=f"{tenant_id}/index.html",
                  Body=_index_html(tenant_id).encode("utf-8"), ContentType="text/html")
    s3.put_object(Bucket=bucket, Key=f"{tenant_id}/app.js",
                  Body=_app_js(tenant_id).encode("utf-8"), ContentType="application/javascript")


def _origin_access_control(ctx) -> str:
    """The stack's TenantOAC: S3 origin type, always sign, SigV4."""
    cf = ctx.client("cloudfront")
    oac = cf.create_origin_access_control(OriginAccessControlConfig={
        "Name": ctx.unique_name("sim2real-cf-oac-"),
        "OriginAccessControlOriginType": "s3",
        "SigningBehavior": "always",
        "SigningProtocol": "sigv4",
    })["OriginAccessControl"]
    # Registered BEFORE the distribution's net, so LIFO deletes the distribution first: an OAC a
    # distribution still references refuses deletion with OriginAccessControlInUse.
    ctx.on_cleanup(lambda: _drop_oac(ctx, oac["Id"]))
    return oac["Id"]


def _distribution_config(ctx, bucket: str, oac_id: str, *, enabled: bool,
                         root_object: str = "", function_arn: str = "") -> dict:
    """The stack's MultiTenantDistribution, field for field: one S3 origin through the OAC, a single
    default behavior, NO default root object, NO extra cache behaviors, NO function associations."""
    behavior = {
        "TargetOriginId": "S3Origin",
        "ViewerProtocolPolicy": "redirect-to-https",
        "CachePolicyId": _CACHING_OPTIMIZED,
        "Compress": True,
        "AllowedMethods": {"Quantity": 3, "Items": ["GET", "HEAD", "OPTIONS"],
                           "CachedMethods": {"Quantity": 2, "Items": ["GET", "HEAD"]}},
    }
    if function_arn:
        behavior["FunctionAssociations"] = {"Quantity": 1, "Items": [
            {"FunctionARN": function_arn, "EventType": "viewer-request"}]}
    cfg = {
        "CallerReference": ctx.unique_name("sim2real-cf-ref-"),
        "Comment": "sim2real multi-tenant distribution",
        "Enabled": enabled,
        "Origins": {"Quantity": 1, "Items": [{
            "Id": "S3Origin",
            "DomainName": _bucket_origin_domain(ctx, bucket),
            "OriginAccessControlId": oac_id,
            "S3OriginConfig": {"OriginAccessIdentity": ""},
        }]},
        "DefaultCacheBehavior": behavior,
        "HttpVersion": "http2",
        "IsIPV6Enabled": False,
    }
    if root_object:
        cfg["DefaultRootObject"] = root_object
    return cfg


def _create_distribution(ctx, cfg: dict) -> dict:
    cf = ctx.client("cloudfront")
    resp = cf.create_distribution(DistributionConfig=cfg)["Distribution"]
    ctx.on_cleanup(lambda: _delete_distribution(ctx, resp["Id"]))
    cf.tag_resource(Resource=resp["ARN"], Tags={"Items": [{"Key": "sim2real", "Value": CHECK}]})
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


def _delete_distribution(ctx, did: str) -> None:
    """Disable (if needed), wait for the change to deploy, delete. A failed delete raises."""
    cf = ctx.client("cloudfront")
    deadline = time.monotonic() + _DEPLOYED_DEADLINE_S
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
            raise AssertionError(
                f"cloudfront distribution {did} not deletable within {_DEPLOYED_DEADLINE_S}s "
                f"(status {dist['Status']!r})"
            )
        time.sleep(10)


def _drop_oac(ctx, oac_id: str) -> None:
    cf = ctx.client("cloudfront")
    try:
        etag = cf.get_origin_access_control(Id=oac_id)["ETag"]
        cf.delete_origin_access_control(Id=oac_id, IfMatch=etag)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchOriginAccessControl":
            raise


def _empty_bucket(ctx, bucket: str) -> int:
    """Delete every version and delete marker; return how many remain."""
    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
        left = 0
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            left += len(page.get("Versions") or []) + len(page.get("DeleteMarkers") or [])
        return left
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return 0
        raise


def _drop_bucket(ctx, bucket: str) -> None:
    left = _empty_bucket(ctx, bucket)
    if left != 0:
        raise AssertionError(f"bucket {bucket} still has {left} version(s)/marker(s) after emptying")
    try:
        ctx.client("s3").delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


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
