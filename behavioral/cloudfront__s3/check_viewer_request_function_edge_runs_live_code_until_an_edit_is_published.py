"""viewer-request-function-edge-runs-live-code-until-an-edit-is-published."""

from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "viewer-request-function-edge-runs-live-code-until-an-edit-is-published"
GROUP = "origin-error-edge"
SERVICES = ["cloudfront", "s3"]

#: The edit: map a directory-style URI onto the tenant's app.js instead of its index.html.
_EDIT_SRC = """function handler(event) {
    var request = event.request;
    var uri = request.uri;
    if (uri.endsWith('/')) {
        request.uri += 'app.js';
    } else if (!uri.includes('.')) {
        request.uri += '/app.js';
    }
    return request;
}
"""


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """The edge runs a function's LIVE stage: after UpdateFunction edits DEVELOPMENT, /<tenant>/
    keeps serving the published rewrite's index.html, and only PublishFunction makes the same
    distribution serve the edit's app.js, with no UpdateDistribution in between.
    """
    cf = ctx.client("cloudfront")
    bucket = _tenant_bucket(ctx)
    _grant_cloudfront(ctx, bucket)
    tenant = "onyx-test"
    _seed_tenant(ctx, bucket, tenant)
    name, fn_arn = _rewrite_function(ctx, publish=True)
    oac_id = _origin_access_control(ctx)
    created = _create_distribution(
        ctx, _distribution_config(ctx, bucket, oac_id, enabled=True, function_arn=fn_arn))
    did, domain = created["Id"], created["DomainName"]
    _wait_deployed(cf, did)
    url = f"{domain}/{tenant}/"

    _, _, body = _get_until(ctx, url, lambda st, h, b: st == 200,
                            f"the edge serving /{tenant}/ through the published rewrite")
    assert body == _index_html(tenant), f"/{tenant}/ served {body[:200]!r}, expected its index.html"

    dev = cf.describe_function(Name=name, Stage="DEVELOPMENT")
    edited = cf.update_function(Name=name, IfMatch=dev["ETag"], FunctionConfig={
        "Comment": "rewrite /tenant/ to /tenant/app.js", "Runtime": "cloudfront-js-2.0",
    }, FunctionCode=_EDIT_SRC.encode("utf-8"))
    reads = [_get(ctx, url)[::2] for _ in range(3)]
    assert reads == [(200, _index_html(tenant))] * 3, (
        f"with the edit only in DEVELOPMENT the edge served {[(s, b[:80]) for s, b in reads]!r}; "
        f"it must keep running the LIVE rewrite"
    )

    cf.publish_function(Name=name, IfMatch=edited["ETag"])
    deadline = time.monotonic() + _DEPLOYED_DEADLINE_S
    while True:
        st, _, body = _get(ctx, url)
        if st == 200 and body != _index_html(tenant):
            break
        assert time.monotonic() < deadline, (
            f"the published edit never reached the edge within {_DEPLOYED_DEADLINE_S}s; last "
            f"{st!r} {body[:200]!r}"
        )
        time.sleep(2)
    assert body == _app_js(tenant), (
        f"after PublishFunction /{tenant}/ served {body[:200]!r}, expected the edit's app.js"
    )


#: AWS's managed "CachingOptimized" cache policy.
_CACHING_OPTIMIZED = "658327ea-f89d-4fab-a63d-7e88639e58f6"
#: Create -> Deployed and disable -> Deployed each take a few minutes; the deadline is the tail.
_DEPLOYED_DEADLINE_S = 900
#: A just-deployed distribution's hostname can take a little while to resolve and serve.
_EDGE_DEADLINE_S = 300


def _index_html(tenant_id: str) -> str:
    """The page stored at <tenant>/index.html."""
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
    """The script stored at <tenant>/app.js."""
    return f"""
document.addEventListener('DOMContentLoaded', function() {{
    document.getElementById('tenant-info').innerHTML = 
        '<p>Tenant ID: {tenant_id}</p>' +
        '<p>Loaded at: ' + new Date().toISOString() + '</p>';
}});
"""


def _tenant_bucket(ctx) -> str:
    """The tenant bucket: versioned, SSE-S3, every public access path blocked."""
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-cf-tenant-")
    kw = {"Bucket": bucket}
    # us-east-1 alone REJECTS an explicit LocationConstraint, so only that value is special-cased.
    if ctx.region != "us-east-1":
        kw["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kw)
    ctx.on_cleanup(lambda: _drop_bucket(ctx, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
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
    """The bucket's regional domain, the S3 origin form CloudFront takes."""
    return f"{bucket}.s3.{ctx.region}.amazonaws.com"


def _grant_cloudfront(ctx, bucket: str, *, list_bucket: bool = False) -> None:
    """GetObject for any distribution of the account; `list_bucket` adds s3:ListBucket on the bucket."""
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
    """Upload one tenant's index.html and app.js."""
    s3 = ctx.client("s3")
    s3.put_object(Bucket=bucket, Key=f"{tenant_id}/index.html",
                  Body=_index_html(tenant_id).encode("utf-8"), ContentType="text/html")
    s3.put_object(Bucket=bucket, Key=f"{tenant_id}/app.js",
                  Body=_app_js(tenant_id).encode("utf-8"), ContentType="application/javascript")


def _origin_access_control(ctx) -> str:
    """An S3 origin access control: always sign, SigV4."""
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
    """One S3 origin through the OAC and a single default behavior, optionally with a root object
    and a viewer-request function."""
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
        "Comment": CHECK,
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


def _drop_oac(ctx, oac_id: str) -> None:
    """Delete the OAC; only NoSuchOriginAccessControl means it is already gone."""
    cf = ctx.client("cloudfront")
    try:
        etag = cf.get_origin_access_control(Id=oac_id)["ETag"]
        cf.delete_origin_access_control(Id=oac_id, IfMatch=etag)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchOriginAccessControl":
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


#: A viewer-request CloudFront Function that maps a
#: directory-style URI onto its index document before the request reaches the S3 REST origin.
_REWRITE_SRC = """function handler(event) {
    var request = event.request;
    var uri = request.uri;
    if (uri.endsWith('/')) {
        request.uri += 'index.html';
    } else if (!uri.includes('.')) {
        request.uri += '/index.html';
    }
    return request;
}
"""


def _rewrite_function(ctx, *, publish: bool) -> tuple[str, str]:
    """Create the rewrite function (DEVELOPMENT stage); optionally publish it. Returns (name, ARN)."""
    cf = ctx.client("cloudfront")
    name = ctx.unique_name("sim2real-cf-rewrite-")
    made = cf.create_function(Name=name, FunctionConfig={
        "Comment": "rewrite /tenant/ to /tenant/index.html", "Runtime": "cloudfront-js-2.0",
    }, FunctionCode=_REWRITE_SRC.encode("utf-8"))
    # Registered BEFORE any distribution that will reference it: LIFO then deletes the distribution
    # first, and an associated function refuses deletion.
    ctx.on_cleanup(lambda: _drop_function(ctx, name))
    arn = made["FunctionSummary"]["FunctionMetadata"]["FunctionARN"]
    cf.tag_resource(Resource=arn, Tags={"Items": [{"Key": "sim2real", "Value": CHECK}]})
    if publish:
        cf.publish_function(Name=name, IfMatch=made["ETag"])
    return name, arn


def _drop_function(ctx, name: str) -> None:
    """Delete the function; only NoSuchFunctionExists means it is already gone."""
    cf = ctx.client("cloudfront")
    try:
        etag = cf.describe_function(Name=name)["ETag"]
        cf.delete_function(Name=name, IfMatch=etag)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchFunctionExists":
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
