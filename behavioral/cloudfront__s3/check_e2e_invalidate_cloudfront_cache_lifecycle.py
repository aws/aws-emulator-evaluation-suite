"""e2e-invalidate-cloudfront-cache-lifecycle."""

from __future__ import annotations

import contextlib
import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "e2e-invalidate-cloudfront-cache-lifecycle"

#: `e2e` plus `lifecycle`: a deploy-to-destroy flow with its own cleanup, not a CRUD round trip.
GROUP = "e2e-lifecycle"

#: iam only provides the invalidation role; it is infrastructure, not the subject under test.
SERVICES = ["cloudfront", "s3"]

PHASES = ("deploy", "setup", "pre_invoke", "solve", "post_invoke", "cleanup", "destroy")


class _Trajectory:
    """The frozen SDK operation sequence asserted in the solve phase (a paginated or polled op
    counts once): resolve the distribution id from its domain, invalidate it, poll to completion."""

    OPS = ("ListDistributions", "CreateInvalidation", "GetInvalidation")
    PATHS = ["/*"]


@tags("axis:happy-path", "concern:data-plane", "concern:e2e", "concern:representation",
      "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """The distribution's cache-invalidation lifecycle: edge HTTP->HTTPS and seeded content,
    a domain-resolved list/invalidate/poll trajectory that refreshes the edge after a reset,
    and a destroy that leaves nothing CloudFront, IAM or S3 still describes."""
    cf = ctx.client("cloudfront")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout
    est: dict = {}
    done = {"destroy": None}

    with j.phase("deploy"):
        est["bucket"] = _site_bucket(ctx)
        est["oai"] = _origin_identity(ctx)["Id"]
        _grant_identity(ctx, est["bucket"], est["oai"])
        est["role"] = _invalidation_role(ctx)
        created = _site_distribution(ctx, est["bucket"], est["oai"], enabled=True)["Distribution"]
        est["dist"], est["domain"] = created["Id"], created["DomainName"]
        deployed = _wait_deployed(cf, est["dist"])["Distribution"]
        assert deployed["DistributionConfig"]["DefaultRootObject"] == "index.html", (
            f"the deployed distribution's root object is {deployed['DistributionConfig']['DefaultRootObject']!r}"
        )
        plain_url, plain_headers = ctx.endpoint_route(f"http://{est['domain']}/index.html")
        st, hdrs, _ = _get_until(plain_url, lambda st, h, b: st is not None,
                                 "the edge answering plain HTTP", plain_headers, verify=ctx.http_verify)
        assert (st, hdrs.get("Location")) == (301, f"{ctx.endpoint_url(est['domain'])}/index.html"), (
            f"plain HTTP answered {st!r} -> {hdrs.get('Location')!r}; redirect-to-https should 301 to HTTPS"
        )
        doc = iam.get_role_policy(RoleName=est["role"], PolicyName="CloudFrontInvalidation")["PolicyDocument"]
        granted = sorted(doc["Statement"][0]["Action"])
        assert granted == sorted(_ROLE_ACTIONS), f"the invalidation role reads back actions {granted!r}"

    with j.phase("setup"):
        # Seed the site, then invalidate /* once to pick it up at the edge.
        _seed(ctx, est["bucket"], _SEED)
        keys = sorted({k for k, _ in _versions(ctx, est["bucket"])})
        assert keys == sorted(_SEED), f"setup seeded {sorted(_SEED)!r}, the bucket lists {keys!r}"
        seeded = cf.create_invalidation(DistributionId=est["dist"], InvalidationBatch={
            "Paths": {"Quantity": 1, "Items": ["/*"]},
            "CallerReference": ctx.unique_name("sim2real-inv-"),
        })["Invalidation"]
        _wait_completed(cf, est["dist"], seeded["Id"])
        root_url, root_headers = ctx.endpoint_route(f"{est['domain']}/")
        st, _, body = _get_until(root_url, lambda st, h, b: st == 200,
                                 "the edge serving the seeded root", root_headers, verify=ctx.http_verify)
        assert body == _SEED["index.html"], f"after setup the edge root serves {body!r}"

    with j.phase("pre_invoke"):
        # Run the reset TWICE: a reset that is not idempotent leaks state between trials.
        first = _reset(ctx, est["bucket"])
        second = _reset(ctx, est["bucket"])
        assert [r[:2] for r in first] == [r[:2] for r in second] == sorted(_SEED.items()), (
            f"reset converged to {first!r} then {second!r}, not the seed"
        )
        assert [r[2] for r in second] == [1, 1, 1], (
            f"after reset each page should hold exactly one version, got {second!r}"
        )
        est["versions_before"] = _versions(ctx, est["bucket"])

    with j.phase("solve"):
        fired: list[str] = []

        def _op(name: str) -> None:
            if not fired or fired[-1] != name:
                fired.append(name)

        # Resolve the distribution id from its domain name by paginating the account's distributions.
        hits, marker = [], None
        while True:
            _op("ListDistributions")
            kw = {"Marker": marker} if marker else {}
            page = cf.list_distributions(**kw)["DistributionList"]
            hits += [i["Id"] for i in page.get("Items") or [] if i["DomainName"] == est["domain"]]
            if not page.get("IsTruncated"):
                break
            marker = page["NextMarker"]
        assert hits == [est["dist"]], f"domain {est['domain']!r} resolved to {hits!r}, expected [{est['dist']!r}]"

        _op("CreateInvalidation")
        inv = cf.create_invalidation(DistributionId=hits[0], InvalidationBatch={
            "Paths": {"Quantity": len(_Trajectory.PATHS), "Items": list(_Trajectory.PATHS)},
            "CallerReference": ctx.unique_name("sim2real-inv-"),
        })["Invalidation"]
        _op("GetInvalidation")
        got = _wait_completed(cf, hits[0], inv["Id"])

        # The frozen call sequence is graded, not decorative.
        assert tuple(fired) == _Trajectory.OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {_Trajectory.OPS!r}"
        )
        assert got["Id"] == inv["Id"], f"GetInvalidation returned {got['Id']!r} for {inv['Id']!r}"
        assert "/*" in got["InvalidationBatch"]["Paths"]["Items"], (
            f"the invalidation covers {got['InvalidationBatch']['Paths']!r}, not /*"
        )
        solved_url, solved_headers = ctx.endpoint_route(f"{est['domain']}/index.html")
        st, _, body = _get_until(solved_url, lambda st, h, b: st == 200,
                                 "the edge serving index.html after the solve", solved_headers, verify=ctx.http_verify)
        assert body == _SEED["index.html"], f"after the solve the edge serves {body!r}"

    with j.phase("post_invoke"):
        # The restore runs the same reset again; it must be observable as NEW versions with the seed bytes.
        restored = _reset(ctx, est["bucket"])
        assert restored == [(k, v, 1) for k, v in sorted(_SEED.items())], (
            f"post_invoke restored {restored!r}, expected one seed version per page"
        )
        after = _versions(ctx, est["bucket"])
        assert len(after) == 3 and not (set(after) & set(est["versions_before"])), (
            f"the restore did not rewrite the pages: versions before {est['versions_before']!r}, after {after!r}"
        )

    with j.phase("cleanup"):
        # LOAD-BEARING: a versioned bucket that still holds versions refuses DeleteBucket below.
        assert _empty_bucket(ctx, est["bucket"]) == 0, "cleanup left versions in the site bucket"
        assert _versions(ctx, est["bucket"]) == [], "the bucket still lists versions after cleanup"

    with j.phase("destroy"):
        assert _destroy(ctx, est, done) == 0, "destroy did not complete"
        code = _poll_code(lambda: cf.get_distribution(Id=est["dist"]))
        assert code == "NoSuchDistribution", f"the destroyed distribution still reads ({code!r})"
        code = _poll_code(lambda: cf.get_cloud_front_origin_access_identity(Id=est["oai"]))
        assert code == "NoSuchCloudFrontOriginAccessIdentity", (
            f"the destroyed origin identity still reads ({code!r})"
        )
        code = _poll_code(lambda: iam.get_role(RoleName=est["role"]))
        assert code == "NoSuchEntity", f"the destroyed invalidation role still reads ({code!r})"
        code = _poll_code(lambda: s3.list_object_versions(Bucket=est["bucket"]))
        assert code == "NoSuchBucket", f"the destroyed bucket still lists versions ({code!r})"
        assert _destroy(ctx, est, done) == 0, "a second destroy must be a clean no-op"


# ===== lifecycle plumbing =====
_ROLE_ACTIONS = ["cloudfront:CreateInvalidation", "cloudfront:ListDistributions",
                 "cloudfront:GetDistribution"]


def _invalidation_role(ctx) -> str:
    """The stack's InvalidationRole: assumable by the account, allowed to find and invalidate."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-cf-inv-")
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                       "Action": "sts:AssumeRole"}],
    }), Tags=[{"Key": "sim2real", "Value": "cf-invalidate-lifecycle"}])
    ctx.on_cleanup(lambda: _drop_role(ctx, name))
    iam.put_role_policy(RoleName=name, PolicyName="CloudFrontInvalidation", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": _ROLE_ACTIONS, "Resource": "*"}],
    }))
    return name


def _drop_role(ctx, name: str) -> None:
    iam = ctx.client("iam")
    try:
        for pol in iam.list_role_policies(RoleName=name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=name, PolicyName=pol)
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _reset(ctx, bucket: str) -> list[tuple[str, str, int]]:
    """Empty every version, re-put the seed. Returns (key, body, version count) per page."""
    assert _empty_bucket(ctx, bucket) == 0, f"reset could not empty {bucket}"
    _seed(ctx, bucket, _SEED)
    s3 = ctx.client("s3")
    counts: dict[str, int] = {}
    for key, _ in _versions(ctx, bucket):
        counts[key] = counts.get(key, 0) + 1
    out = []
    for key in sorted(counts):
        body = s3.get_object(Bucket=bucket, Key=key)["Body"].read().decode("utf-8")
        out.append((key, body, counts[key]))
    return out


def _destroy(ctx, est: dict, done: dict) -> int:
    """The graded destroy; idempotent by STATE. The on_cleanup nets stay registered as the backstop."""
    if done["destroy"] is not None:
        return done["destroy"]
    cf = ctx.client("cloudfront")
    did = est["dist"]
    got = cf.get_distribution(Id=did)
    if got["Distribution"]["DistributionConfig"]["Enabled"]:
        cfg = cf.get_distribution_config(Id=did)
        body = cfg["DistributionConfig"]
        body["Enabled"] = False
        cf.update_distribution(Id=did, DistributionConfig=body, IfMatch=cfg["ETag"])
    got = _wait_deployed(cf, did)
    assert got["Distribution"]["DistributionConfig"]["Enabled"] is False, (
        f"the deployed config still reports Enabled={got['Distribution']['DistributionConfig']['Enabled']!r}"
    )
    cf.delete_distribution(Id=did, IfMatch=got["ETag"])
    etag = cf.get_cloud_front_origin_access_identity(Id=est["oai"])["ETag"]
    cf.delete_cloud_front_origin_access_identity(Id=est["oai"], IfMatch=etag)
    iam = ctx.client("iam")
    iam.delete_role_policy(RoleName=est["role"], PolicyName="CloudFrontInvalidation")
    iam.delete_role(RoleName=est["role"])
    ctx.client("s3").delete_bucket(Bucket=est["bucket"])
    done["destroy"] = 0
    return 0


def _poll_code(fn, timeout_s: float = 60.0) -> str:
    """The error code fn() raises once it starts raising; "" if it still succeeds at the deadline."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            fn()
        except ClientError as exc:
            return exc.response["Error"]["Code"]
        if time.monotonic() > deadline:
            return ""
        time.sleep(3)


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Phase attribution for an engine that records ONE verdict per check."""

    def __init__(self, phases: tuple[str, ...]) -> None:
        self.phases, self.log, self.cur = phases, [], None

    @contextlib.contextmanager
    def phase(self, name: str):
        i, t0 = self.phases.index(name) + 1, time.monotonic()
        self.cur = name
        print(f"  [phase {i}/{len(self.phases)} {name}]", flush=True)
        try:
            yield
        except AssertionError as exc:
            self._note(name, i, t0, "MISMATCH")
            raise AssertionError(f"[phase {i}/{len(self.phases)} {name}] {exc}") from exc
        except Exception as exc:
            self._note(name, i, t0, "ERROR")
            raise _PhaseError(
                f"[phase {i}/{len(self.phases)} {name}] {type(exc).__name__}: {exc}"
            ) from exc
        self._note(name, i, t0, "PASS")

    def _note(self, name: str, i: int, t0: float, verdict: str) -> None:
        self.log.append((name, i, round((time.monotonic() - t0) * 1000, 1), verdict))

    def dump(self) -> None:
        print("  [phases] " + " ".join(f"{i}:{n}={v}/{ms:.0f}ms" for n, i, ms, v in self.log),
              flush=True)
        if len(self.log) < len(self.phases):
            print(f"  [phases] DEPTH_REACHED={len(self.log)}/{len(self.phases)} "
                  f"(stopped in {self.cur!r})", flush=True)


#: AWS's managed "CachingOptimized" cache policy id.
_CACHING_OPTIMIZED = "658327ea-f89d-4fab-a63d-7e88639e58f6"
#: Enable -> Deployed and disable -> Deployed each took about three minutes on real AWS; the
#: deadline is the tail. Declaring it also lifts the suite's per-check and cleanup budgets.
_DEPLOYED_DEADLINE_S = 900
_INVALIDATION_DEADLINE_S = 300
#: A just-deployed distribution's hostname can take a little while to resolve and serve.
_EDGE_DEADLINE_S = 300

#: The three pages pre_invoke seeds, byte for byte.
_SEED = {
    "index.html": "<html><body><h1>CloudFront Test Page</h1><p>Version 1.0</p></body></html>",
    "page1.html": "<html><body><h1>Page 1</h1><p>Content for testing</p></body></html>",
    "page2.html": "<html><body><h1>Page 2</h1><p>More content</p></body></html>",
}


def _site_bucket(ctx) -> str:
    """The site's origin bucket: versioned, SSE-S3, all public access blocked."""
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-cf-site-")
    kw = {"Bucket": bucket}
    # us-east-1 is named for S3's region-pinned legacy default: it alone REJECTS an explicit
    # LocationConstraint, so the region is read from ctx and only that one value is special-cased.
    if ctx.region != "us-east-1":
        kw["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kw)
    ctx.on_cleanup(lambda: _drop_bucket(ctx, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={
        "TagSet": [{"Key": "sim2real", "Value": "cf-invalidate-lifecycle"}],
    })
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
    """The bucket's regional domain, the form CloudFront's S3 origin expects."""
    return f"{bucket}.s3.{ctx.region}.amazonaws.com"


def _origin_identity(ctx) -> dict:
    cf = ctx.client("cloudfront")
    resp = cf.create_cloud_front_origin_access_identity(CloudFrontOriginAccessIdentityConfig={
        "CallerReference": ctx.unique_name("sim2real-cf-oai-"),
        "Comment": "sim2real-cf-invalidate-lifecycle",
    })
    oai = resp["CloudFrontOriginAccessIdentity"]
    ctx.on_cleanup(lambda: _drop_identity(ctx, oai["Id"]))
    return oai


def _grant_identity(ctx, bucket: str, oai_id: str) -> None:
    """The bucket policy S3Origin + enforceSSL synthesise: the identity may read, plain HTTP may not.

    S3 validates the identity principal against CloudFront, and a just-minted identity is refused
    as `MalformedPolicy: Invalid principal` for a few seconds (measured twice). That refusal is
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
    """The site distribution: S3 origin via the identity, HTTPS redirect, CachingOptimized, index.html."""
    cf = ctx.client("cloudfront")
    resp = cf.create_distribution_with_tags(DistributionConfigWithTags={
        "DistributionConfig": {
            "CallerReference": ctx.unique_name("sim2real-cf-"),
            "Comment": "sim2real-cf-invalidate-lifecycle",
            "Enabled": enabled,
            "DefaultRootObject": "index.html",
            "Origins": {"Quantity": 1, "Items": [{
                "Id": "site-bucket",
                "DomainName": _bucket_origin_domain(ctx, bucket),
                "S3OriginConfig": {
                    "OriginAccessIdentity": f"origin-access-identity/cloudfront/{oai_id}",
                },
            }]},
            "DefaultCacheBehavior": {
                "TargetOriginId": "site-bucket",
                "ViewerProtocolPolicy": "redirect-to-https",
                "CachePolicyId": _CACHING_OPTIMIZED,
            },
        },
        "Tags": {"Items": [{"Key": "sim2real", "Value": "cf-invalidate-lifecycle"}]},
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


def _get(url: str, headers: dict | None = None, verify=True) -> tuple[int | None, dict, str]:
    """One raw GET, no redirects followed. (None, {}, reason) when the host does not answer."""
    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            return None

    opener = urllib.request.build_opener(_NoRedirect, urllib.request.HTTPSHandler(context=_https_context(verify)))
    try:
        with opener.open(urllib.request.Request(url, headers=headers or {}), timeout=20) as resp:
            return resp.status, dict(resp.headers), resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers), exc.read().decode("utf-8", "replace")
    except (urllib.error.URLError, OSError) as exc:
        return None, {}, f"{type(exc).__name__}: {exc}"


def _get_until(
    url: str, predicate, description: str, headers: dict | None = None, verify=True
) -> tuple[int | None, dict, str]:
    """GET until predicate(status, headers, body); the edge needs a moment after Deployed."""
    deadline = time.monotonic() + _EDGE_DEADLINE_S
    last = None
    while time.monotonic() < deadline:
        last = _get(url, headers, verify=verify)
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
    """Disable (if needed), wait for the change to deploy, delete."""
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
        assert time.monotonic() < deadline, (
            f"cloudfront distribution {did} not deletable within {_DEPLOYED_DEADLINE_S}s "
            f"(status {dist['Status']!r})"
        )
        time.sleep(10)


def _drop_identity(ctx, oai_id: str) -> None:
    cf = ctx.client("cloudfront")
    try:
        etag = cf.get_cloud_front_origin_access_identity(Id=oai_id)["ETag"]
        cf.delete_cloud_front_origin_access_identity(Id=oai_id, IfMatch=etag)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchCloudFrontOriginAccessIdentity":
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
        return len(_versions(ctx, bucket))
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise
        return 0


def _versions(ctx, bucket: str) -> list[tuple[str, str]]:
    """(key, version id) for every version and delete marker, paginated."""
    out: list[tuple[str, str]] = []
    for page in ctx.client("s3").get_paginator("list_object_versions").paginate(Bucket=bucket):
        for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or []):
            out.append((v["Key"], v["VersionId"]))
    return sorted(out)


def _drop_bucket(ctx, bucket: str) -> None:
    remaining = _empty_bucket(ctx, bucket)
    assert remaining == 0, f"bucket {bucket} still holds {remaining} version(s); delete skipped"
    try:
        ctx.client("s3").delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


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
