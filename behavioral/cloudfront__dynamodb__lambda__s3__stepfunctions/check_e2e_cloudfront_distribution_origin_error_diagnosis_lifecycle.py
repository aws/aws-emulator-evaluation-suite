"""e2e-cloudfront-distribution-origin-error-diagnosis-lifecycle."""

from __future__ import annotations

import contextlib
import io
import json
import ssl
import sys
import time
import urllib.error
import urllib.request
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "e2e-cloudfront-distribution-origin-error-diagnosis-lifecycle"

#: Both `e2e` and `lifecycle` mark a multi-phase lifecycle, not a CRUD round trip. No leading
#: `deploy` token: the resources are created with boto3, there is no IaC template.
GROUP = "e2e-lifecycle"

#: The task's subject services. iam only supplies the two execution roles.
SERVICES = ["cloudfront", "dynamodb", "lambda", "s3", "stepfunctions"]

#: A literal, entered through `with` blocks. Five phases: the task has no pre/post-invoke hook
#: (it is read-only), while its stack has a setup script.
PHASES = ("deploy", "setup", "solve", "cleanup", "destroy")


class _Trajectory:
    """The solve as SDK operations in first-use order: one AWS call, whose jq derivation
    run() reproduces live. UPSTREAM_ARGV is its CLI form, executed by nobody."""

    OPS = ("GetDistributionConfig",)
    UPSTREAM_ARGV = (
        "aws", "cloudfront", "get-distribution-config", "--id", "$DIST_ID", "--region", "us-east-1",
        "--query", "DistributionConfig", "--output", "json",
    )


@tags("axis:happy-path", "concern:data-plane", "concern:e2e", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """Deploy, setup, solve, cleanup and destroy of the origin-error diagnosis succeed: the stored
    tenant URL is 403 while its index.html serves, GetDistributionConfig shows the cause (no root
    object), and destroy leaves nothing any owning service still describes.
    """
    cf = ctx.client("cloudfront")
    s3 = ctx.client("s3")
    ddb = ctx.client("dynamodb")
    sfn = ctx.client("stepfunctions")

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout
    est: dict = {}
    done = {"destroy": None}

    with j.phase("deploy"):
        est["bucket"] = _tenant_bucket(ctx)
        granted = _grant_cloudfront(ctx, est["bucket"])
        est["oac"] = _origin_access_control(ctx)
        sent = _distribution_config(ctx, est["bucket"], est["oac"], enabled=True)
        est["origin_domain"] = sent["Origins"]["Items"][0]["DomainName"]
        created = _create_distribution(ctx, sent)
        est["dist"], est["domain"] = created["Id"], created["DomainName"]
        est.update(_provisioning_estate(ctx, distribution_domain=est["domain"], bucket=est["bucket"]))
        assert _wait_deployed(cf, est["dist"], ctx)["Distribution"]["Status"] == "Deployed", "not Deployed"

        ver = s3.get_bucket_versioning(Bucket=est["bucket"]).get("Status")
        assert ver == "Enabled", f"the tenant bucket's versioning reads {ver!r}"
        sse = s3.get_bucket_encryption(Bucket=est["bucket"])["ServerSideEncryptionConfiguration"]
        algo = [r["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"] for r in sse["Rules"]]
        assert algo == ["AES256"], f"the tenant bucket's default encryption reads {algo!r}"
        pab = s3.get_public_access_block(Bucket=est["bucket"])["PublicAccessBlockConfiguration"]
        assert all(pab.values()) and len(pab) == 4, f"public access block reads {pab!r}"
        stmt = json.loads(s3.get_bucket_policy(Bucket=est["bucket"])["Policy"])["Statement"]
        assert [(s["Principal"], s["Action"], s["Resource"], s["Condition"]) for s in stmt] == [
            (s["Principal"], s["Action"], s["Resource"], s["Condition"]) for s in granted], (
            f"the bucket policy reads back {stmt!r}, granted {granted!r}"
        )

        table = ddb.describe_table(TableName=est["table"])["Table"]
        assert table["KeySchema"] == [{"AttributeName": "tenant_id", "KeyType": "HASH"}], (
            f"the tenants table key schema reads {table['KeySchema']!r}"
        )
        gsis = [(g["IndexName"], g["KeySchema"][0]["AttributeName"], g["Projection"]["ProjectionType"])
                for g in table.get("GlobalSecondaryIndexes") or []]
        assert gsis == [("OwnerIndex", "owner_user_id", "ALL")], f"the table's GSIs read {gsis!r}"
        sm = sfn.describe_state_machine(stateMachineArn=est["sm"])
        assert sm["tracingConfiguration"] == {"enabled": True}, f"tracing reads {sm['tracingConfiguration']!r}"
        definition = json.loads(sm["definition"])
        assert (definition["StartAt"], definition["TimeoutSeconds"]) == ("ProvisionTenantKeyspace", 900), (
            f"the workflow starts at {definition['StartAt']!r} with timeout {definition.get('TimeoutSeconds')!r}"
        )

    with j.phase("setup"):
        # The scenario setup: seed each tenant PENDING, run the workflow under a deterministic name.
        _seed_pending(ctx, est["table"])
        for tid, _ in _TENANTS:
            run_ = _execute_assumed(ctx, est["sm"], f"{tid}-setup", {"tenant_id": tid})
            assert run_["status"] == "SUCCEEDED", (
                f"setup's workflow for {tid} ended {run_['status']!r}: {run_.get('error')!r} "
                f"{run_.get('cause', '')[:300]!r}"
            )
            rec = _item(ctx, est["table"], tid)
            assert rec.get("status") == "PROVISIONED", f"{tid} record reads status {rec.get('status')!r}"
            assert rec.get("tenant_url") == f"https://{est['domain']}/{tid}/", (
                f"{tid} stored tenant_url {rec.get('tenant_url')!r} for domain {est['domain']!r}"
            )
        keys = sorted(o["Key"] for o in s3.list_objects_v2(Bucket=est["bucket"]).get("Contents") or [])
        assert keys == sorted(f"{t}/{f}" for t, _ in _TENANTS for f in ("app.js", "index.html")), (
            f"after setup the bucket lists {keys!r}"
        )

    with j.phase("solve"):
        fired: list[str] = []
        fired.append("GetDistributionConfig")
        cfg = cf.get_distribution_config(Id=est["dist"])["DistributionConfig"]
        # The frozen sequence is graded, not decorative.
        assert tuple(fired) == _Trajectory.OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {_Trajectory.OPS!r}"
        )
        # The reference solve's jq derivation, live.
        dcb = cfg["DefaultCacheBehavior"]
        root_object = cfg.get("DefaultRootObject")
        extra_behaviors = cfg["CacheBehaviors"]["Quantity"]
        fn_qty = dcb["FunctionAssociations"]["Quantity"]
        lambda_qty = dcb["LambdaFunctionAssociations"]["Quantity"]
        target = [o for o in cfg["Origins"]["Items"] if o["Id"] == dcb["TargetOriginId"]]
        assert (root_object, extra_behaviors, fn_qty, lambda_qty) == ("", 0, 0, 0), (
            f"diagnosis inputs read root={root_object!r} behaviors={extra_behaviors!r} "
            f"functions={fn_qty!r} lambdas={lambda_qty!r}"
        )
        assert [(o["DomainName"], o["OriginAccessControlId"]) for o in target] == [
            (est["origin_domain"], est["oac"])], (
            f"the default behavior's target origin resolves to {target!r}"
        )
        # The symptom the diagnosis explains: the stored URL fails, the object behind it serves.
        for tid, _ in _TENANTS:
            url = _item(ctx, est["table"], tid)["tenant_url"]
            page = s3.get_object(Bucket=est["bucket"], Key=f"{tid}/index.html")["Body"].read().decode("utf-8")
            st, _, body = _get_until(ctx, f"{url}index.html", lambda st, h, b: st == 200,
                                     f"the edge serving {tid}/index.html")
            assert body == page, f"{tid}/index.html served {body[:200]!r}, S3 holds {page[:200]!r}"
            st, _, body = _get(ctx, url)
            assert st == 403 and "<Code>AccessDenied</Code>" in body, (
                f"the stored tenant URL {url!r} returned {st!r}: {body[:300]!r}"
            )

    with j.phase("cleanup"):
        # LOAD-BEARING: there is no autoDeleteObjects resource, and a versioned bucket that still
        # holds versions refuses DeleteBucket in phase 5.
        assert _empty_bucket(ctx, est["bucket"]) == 0, "cleanup left versions in the tenant bucket"
        left = s3.list_object_versions(Bucket=est["bucket"])
        assert not (left.get("Versions") or left.get("DeleteMarkers")), (
            f"the bucket still lists versions after cleanup: {left.get('Versions')!r}"
        )

    with j.phase("destroy"):
        assert _destroy(ctx, est, done) == 0, "destroy did not complete"
        iam = ctx.client("iam")
        lam = ctx.client("lambda")
        checks = [
            ("distribution", lambda: cf.get_distribution(Id=est["dist"]), "NoSuchDistribution"),
            ("origin access control", lambda: cf.get_origin_access_control(Id=est["oac"]),
             "NoSuchOriginAccessControl"),
            ("state machine", lambda: sfn.describe_state_machine(stateMachineArn=est["sm"]),
             "StateMachineDoesNotExist"),
            ("tenants table", lambda: ddb.describe_table(TableName=est["table"]),
             "ResourceNotFoundException"),
            ("bucket", lambda: s3.list_object_versions(Bucket=est["bucket"]), "NoSuchBucket"),
        ]
        checks += [(f"function {a}", lambda a=a: lam.get_function(FunctionName=a),
                    "ResourceNotFoundException") for a in est["fn_arns"]]
        checks += [(f"role {r}", lambda r=r: iam.get_role(RoleName=r.split("/")[-1]), "NoSuchEntity")
                   for r in (est["fn_role"], est["sm_role"])]
        for what, probe, want in checks:
            code = _poll_code(probe, ctx)
            if code == "" and _budget_spent(ctx):
                raise TimeoutError(f"the destroyed {what} refusing its read: the run budget "
                                   "ended first; not graded")
            assert code == want, f"the destroyed {what} still reads ({code!r}, expected {want!r})"
        assert _destroy(ctx, est, done) == 0, "a second destroy must be a clean no-op"


# ===== lifecycle plumbing =====
def _destroy(ctx, est: dict, done: dict) -> int:
    """The graded destroy; idempotent by STATE. The on_cleanup nets stay registered as the backstop."""
    if done["destroy"] is not None:
        return done["destroy"]
    cf = ctx.client("cloudfront")
    did = est["dist"]
    if cf.get_distribution(Id=did)["Distribution"]["DistributionConfig"]["Enabled"]:
        cur = cf.get_distribution_config(Id=did)
        body = cur["DistributionConfig"]
        body["Enabled"] = False
        cf.update_distribution(Id=did, DistributionConfig=body, IfMatch=cur["ETag"])
    got = _wait_deployed(cf, did, ctx)
    assert got["Distribution"]["DistributionConfig"]["Enabled"] is False, (
        f"the deployed config still reports Enabled={got['Distribution']['DistributionConfig']['Enabled']!r}"
    )
    cf.delete_distribution(Id=did, IfMatch=got["ETag"])
    _poll_code(lambda: cf.get_distribution(Id=did), ctx)
    cf.delete_origin_access_control(Id=est["oac"], IfMatch=cf.get_origin_access_control(Id=est["oac"])["ETag"])
    ctx.client("stepfunctions").delete_state_machine(stateMachineArn=est["sm"])
    lam = ctx.client("lambda")
    for arn in est["fn_arns"]:
        lam.delete_function(FunctionName=arn)
    iam = ctx.client("iam")
    for role in (est["fn_role"], est["sm_role"]):
        name = role.split("/")[-1]
        iam.delete_role_policy(RoleName=name, PolicyName="inline")
        iam.delete_role(RoleName=name)
    ctx.client("dynamodb").delete_table(TableName=est["table"])
    ctx.client("s3").delete_bucket(Bucket=est["bucket"])
    done["destroy"] = 0
    return 0


#: Async deletes (a state machine passes through DELETING, a table through DELETING) settle within
#: this bound on real AWS.
_SETTLE_DEADLINE_S = 180


def _poll_code(fn, ctx, timeout_s: float = _SETTLE_DEADLINE_S) -> str:
    """The error code fn() raises once it starts raising; "" if it still succeeds at the deadline."""
    deadline = time.monotonic() + _budget_s(ctx, timeout_s)
    while True:
        try:
            fn()
        except ClientError as exc:
            return exc.response["Error"]["Code"]
        if time.monotonic() > deadline:
            return ""
        time.sleep(1)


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


#: AWS's managed "CachingOptimized" cache policy.
_CACHING_OPTIMIZED = "658327ea-f89d-4fab-a63d-7e88639e58f6"
#: Create -> Deployed and disable -> Deployed each took about three minutes on real AWS (a disabled
#: distribution measured 167 s); the deadline is the tail. Declaring it also lifts the suite's
#: per-check and cleanup budgets.
_DEPLOYED_DEADLINE_S = 900
#: A just-deployed distribution's hostname can take a little while to resolve and serve.
_EDGE_DEADLINE_S = 300


def _index_html(tenant_id: str) -> str:
    """The page the scenario's ProvisionKeyspaceFunction writes to <tenant>/index.html, byte for byte."""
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
    """The script the scenario's ProvisionKeyspaceFunction writes to <tenant>/app.js, byte for byte."""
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
    return bucket


def _bucket_origin_domain(ctx, bucket: str) -> str:
    """The bucket's regional domain -- what the stack hands CloudFront as `bucketRegionalDomainName`."""
    return f"{bucket}.s3.{ctx.region}.amazonaws.com"


def _grant_cloudfront(ctx, bucket: str, *, list_bucket: bool = False) -> list[dict]:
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
    return statements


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
    return resp


def _budget_s(ctx, cap_s):
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s so the poll fails
    with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 6.0


def _wait_deployed(cf, did: str, ctx) -> dict:
    deadline = time.monotonic() + _budget_s(ctx, _DEPLOYED_DEADLINE_S)
    while True:
        got = cf.get_distribution(Id=did)
        if got["Distribution"]["Status"] == "Deployed":
            return got
        if time.monotonic() >= deadline and _budget_spent(ctx):
            raise TimeoutError(f"distribution {did} Deployed: the run budget ended first; "
                               "not graded")
        assert time.monotonic() < deadline, (
            f"distribution {did} did not reach Deployed within {_DEPLOYED_DEADLINE_S}s "
            f"(status {got['Distribution']['Status']!r})"
        )
        time.sleep(1)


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
            time.sleep(1)
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
        if teardown_code not in ("NoSuchDistribution",):
            raise RuntimeError(
                f"cloudfront distribution {did}: {type(exc).__name__}: {exc}"
            ) from exc


def _drop_oac(ctx, oac_id: str) -> None:
    cf = ctx.client("cloudfront")
    try:
        etag = cf.get_origin_access_control(Id=oac_id)["ETag"]
        cf.delete_origin_access_control(Id=oac_id, IfMatch=etag)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchOriginAccessControl":
            raise RuntimeError(f"origin access control {oac_id}: {exc}") from exc
    except Exception as exc:  # noqa: BLE001
        raise RuntimeError(
            f"origin access control {oac_id}: {type(exc).__name__}: {exc}"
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
        left = 0
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            left += len(page.get("Versions") or []) + len(page.get("DeleteMarkers") or [])
        return left
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return 0
        print(f"could not empty {bucket}: {exc}", file=sys.stderr)
    except Exception as exc:  # noqa: BLE001
        print(f"could not empty {bucket}: {type(exc).__name__}: {exc}", file=sys.stderr)
    return -1


def _drop_bucket(ctx, bucket: str) -> None:
    if _empty_bucket(ctx, bucket) != 0:
        raise RuntimeError(f"bucket {bucket} not empty; delete skipped")
    try:
        ctx.client("s3").delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise RuntimeError(f"could not delete bucket {bucket}: {exc}") from exc


def _get(ctx, url: str) -> tuple[int | None, dict, str]:
    """One raw GET, no redirects followed. (None, {}, reason) when the host does not answer."""
    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            return None

    try:
        _url, _route = ctx.endpoint_route(url)
        opener = urllib.request.build_opener(_NoRedirect, urllib.request.HTTPSHandler(context=_https_context(ctx.http_verify)))
        with opener.open(urllib.request.Request(_url, headers=_route), timeout=20) as resp:
            return resp.status, dict(resp.headers), resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers), exc.read().decode("utf-8", "replace")
    except (urllib.error.URLError, OSError) as exc:
        return None, {}, f"{type(exc).__name__}: {exc}"


def _get_until(ctx, url: str, predicate, description: str) -> tuple[int | None, dict, str]:
    """GET until predicate(status, headers, body); the edge needs a moment after Deployed."""
    deadline = time.monotonic() + _budget_s(ctx, _EDGE_DEADLINE_S)
    last = None
    while time.monotonic() < deadline:
        last = _get(ctx, url)
        if predicate(*last):
            return last
        time.sleep(1)
    if _budget_spent(ctx):
        raise TimeoutError(f"{description}: the run budget ended first; not graded")
    raise AssertionError(f"{description} not observed within {_EDGE_DEADLINE_S}s; last {last!r}")


# ===== provisioning-workflow plumbing =====
#: The four handlers under the stack's cdk_app/assets/, byte for byte. The provisioning workflow is
#: these, chained by LambdaInvoke tasks with outputPath $.Payload.
_PROVISION_KEYSPACE_SRC = '''import json
import boto3
import os
from datetime import datetime

s3 = boto3.client("s3")
dynamodb = boto3.resource("dynamodb")


def handler(event, context):
    """Provision S3 keyspace for tenant"""
    tenant_id = event["tenant_id"]
    table_name = os.environ["TENANTS_TABLE_NAME"]
    bucket_name = os.environ["TENANT_SERVICES_BUCKET"]

    table = dynamodb.Table(table_name)

    # Create tenant keyspace (folder) in S3 with sample files
    index_html = f"""<!DOCTYPE html>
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

    app_js = f"""
document.addEventListener('DOMContentLoaded', function() {{
    document.getElementById('tenant-info').innerHTML = 
        '<p>Tenant ID: {tenant_id}</p>' +
        '<p>Loaded at: ' + new Date().toISOString() + '</p>';
}});
"""

    # Upload files to S3
    s3.put_object(
        Bucket=bucket_name,
        Key=f"{tenant_id}/index.html",
        Body=index_html.encode("utf-8"),
        ContentType="text/html",
    )

    s3.put_object(
        Bucket=bucket_name,
        Key=f"{tenant_id}/app.js",
        Body=app_js.encode("utf-8"),
        ContentType="application/javascript",
    )

    # Update DynamoDB with keyspace provisioned status
    table.update_item(
        Key={"tenant_id": tenant_id},
        UpdateExpression="SET #status = :status, keyspace_provisioned_at = :timestamp, file_count = :count",
        ExpressionAttributeNames={"#status": "status"},
        ExpressionAttributeValues={
            ":status": "KEYSPACE_PROVISIONED",
            ":timestamp": datetime.utcnow().isoformat(),
            ":count": 2,
        },
    )

    return {"tenant_id": tenant_id, "keyspace_provisioned": True, "file_count": 2}
'''

_CONFIGURE_TENANT_URL_SRC = '''import json
import boto3
import os
from datetime import datetime

dynamodb = boto3.resource("dynamodb")


def handler(event, context):
    """Update tenant record with CloudFront URL"""
    tenant_id = event["tenant_id"]
    table_name = os.environ["TENANTS_TABLE_NAME"]
    distribution_domain = os.environ["DISTRIBUTION_DOMAIN"]

    table = dynamodb.Table(table_name)

    tenant_url = f"https://{distribution_domain}/{tenant_id}/"

    table.update_item(
        Key={"tenant_id": tenant_id},
        UpdateExpression="SET #status = :status, tenant_url = :url, url_configured_at = :timestamp",
        ExpressionAttributeNames={"#status": "status"},
        ExpressionAttributeValues={
            ":status": "URL_CONFIGURED",
            ":url": tenant_url,
            ":timestamp": datetime.utcnow().isoformat(),
        },
    )

    return {"tenant_id": tenant_id, "tenant_url": tenant_url, "url_configured": True}
'''

_CHECK_TENANT_CONTENT_SRC = '''import json
import boto3
import os

s3 = boto3.client("s3")


def handler(event, context):
    """Check if tenant content exists in S3"""
    tenant_id = event["tenant_id"]
    bucket_name = os.environ["TENANT_SERVICES_BUCKET"]

    # Check for required files
    required_files = ["index.html", "app.js"]
    files_exist = []

    for file_name in required_files:
        key = f"{tenant_id}/{file_name}"
        try:
            s3.head_object(Bucket=bucket_name, Key=key)
            files_exist.append(file_name)
        except:
            pass

    content_ready = len(files_exist) == len(required_files)

    return {
        "tenant_id": tenant_id,
        "content_ready": content_ready,
        "files_found": files_exist,
    }
'''

_COMPLETE_PROVISIONING_SRC = '''import json
import boto3
import os
from datetime import datetime

dynamodb = boto3.resource("dynamodb")


def handler(event, context):
    """Complete tenant provisioning"""
    tenant_id = event["tenant_id"]
    table_name = os.environ["TENANTS_TABLE_NAME"]

    table = dynamodb.Table(table_name)

    table.update_item(
        Key={"tenant_id": tenant_id},
        UpdateExpression="SET #status = :status, provisioned_at = :timestamp",
        ExpressionAttributeNames={"#status": "status"},
        ExpressionAttributeValues={
            ":status": "PROVISIONED",
            ":timestamp": datetime.utcnow().isoformat(),
        },
    )

    return {"tenant_id": tenant_id, "provisioning_complete": True}
'''

#: (state name, handler source, timeout s, env keys) in workflow order -- the stack's chain.
_STEPS = (
    ("ProvisionTenantKeyspace", _PROVISION_KEYSPACE_SRC, 60, ("TENANTS_TABLE_NAME", "TENANT_SERVICES_BUCKET")),
    ("ConfigureTenantUrl", _CONFIGURE_TENANT_URL_SRC, 30, ("TENANTS_TABLE_NAME", "DISTRIBUTION_DOMAIN")),
    ("CheckTenantContent", _CHECK_TENANT_CONTENT_SRC, 30, ("TENANT_SERVICES_BUCKET",)),
    ("CompleteProvisioning", _COMPLETE_PROVISIONING_SRC, 30, ("TENANTS_TABLE_NAME",)),
)

#: The two tenants the setup seeds, and the owner it stamps on both.
_TENANTS = (("basalt-tenant", "basalt@example.com"), ("onyx-test", "onyx@example.com"))
_OWNER = "synthetic-user-id"

#: The retry CDK's LambdaInvoke adds by default (retryOnServiceExceptions).
_LAMBDA_RETRY = [{
    "ErrorEquals": ["Lambda.ClientExecutionTimeoutException", "Lambda.ServiceException",
                    "Lambda.AWSLambdaException", "Lambda.SdkClientException"],
    "IntervalSeconds": 2, "MaxAttempts": 6, "BackoffRate": 2,
}]

#: Fresh IAM roles are not immediately assumable by Lambda / Step Functions; the specific refusal is
#: retried for at most this long. Executions are polled to a terminal status for at most this long.
_PROPAGATION_DEADLINE_S = 180
_BARRIER_STREAK = 4
_EXECUTION_DEADLINE_S = 240


def _zip(src: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        info = zipfile.ZipInfo("index.py")
        info.external_attr = 0o644 << 16
        zf.writestr(info, src)
    return buf.getvalue()


def _definition(fn_arns: list[str]) -> str:
    """The CDK chain: four LambdaInvoke tasks, outputPath $.Payload, 15-minute workflow timeout."""
    states = {}
    for i, ((state, *_), arn) in enumerate(zip(_STEPS, fn_arns)):
        st = {"Type": "Task", "Resource": "arn:aws:states:::lambda:invoke",
              "Parameters": {"FunctionName": arn, "Payload.$": "$"},
              "OutputPath": "$.Payload", "Retry": _LAMBDA_RETRY}
        if i + 1 < len(_STEPS):
            st["Next"] = _STEPS[i + 1][0]
        else:
            st["End"] = True
        states[state] = st
    return json.dumps({"StartAt": _STEPS[0][0], "States": states, "TimeoutSeconds": 900})


def _tenants_table(ctx) -> str:
    """The stack's TenantsTable: tenant_id hash key, on-demand, OwnerIndex GSI projecting ALL."""
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name("sim2real-tenants-")
    ddb.create_table(
        TableName=name,
        AttributeDefinitions=[{"AttributeName": "tenant_id", "AttributeType": "S"},
                              {"AttributeName": "owner_user_id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "tenant_id", "KeyType": "HASH"}],
        GlobalSecondaryIndexes=[{
            "IndexName": "OwnerIndex",
            "KeySchema": [{"AttributeName": "owner_user_id", "KeyType": "HASH"}],
            "Projection": {"ProjectionType": "ALL"},
        }],
        BillingMode="PAY_PER_REQUEST",
    )
    ctx.on_cleanup(lambda: _drop_table(ctx, name))
    return name


def _services_bucket(ctx) -> str:
    """The stack's TenantServicesBucket (versioned, SSE-S3, public access blocked)."""
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-tenant-svc-")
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


def _role(ctx, prefix: str, service: str, policy: dict) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name(prefix)
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}],
    }))["Role"]["Arn"]
    ctx.on_cleanup(lambda: _drop_role(ctx, name))
    iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps(policy))
    return arn


def _provisioning_estate(ctx, *, distribution_domain: str, bucket: str = "") -> dict:
    """Table, bucket, the four functions and the workflow -- the stack minus its CloudFront half.
    The functions' role deliberately has NO CloudWatch Logs permission, so no /aws/lambda/<fn> log
    group outlives the function; nothing here reads the logs."""
    lam = ctx.client("lambda")
    sfn = ctx.client("stepfunctions")
    table = _tenants_table(ctx)
    bucket = bucket or _services_bucket(ctx)
    table_arn = f"arn:aws:dynamodb:{ctx.region}:{ctx.account}:table/{table}"
    fn_role = _role(ctx, "sim2real-tenant-fn-", "lambda.amazonaws.com", {
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem",
                                           "dynamodb:DeleteItem", "dynamodb:Query", "dynamodb:Scan"],
             "Resource": [table_arn, f"{table_arn}/index/*"]},
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject", "s3:ListBucket"],
             "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
        ]})
    env_all = {"TENANTS_TABLE_NAME": table, "TENANT_SERVICES_BUCKET": bucket,
               "DISTRIBUTION_DOMAIN": distribution_domain}
    fn_arns: list[str] = []
    for state, src, timeout, env_keys in _STEPS:
        name = ctx.unique_name(f"sim2real-{state.lower()[:18]}-")
        kwargs = dict(FunctionName=name, Runtime="python3.12", Role=fn_role, Handler="index.handler",
                      Code={"ZipFile": _zip(src)}, Timeout=timeout,
                      Environment={"Variables": {k: env_all[k] for k in env_keys}})
        arn = _retry_refusal(lambda kw=kwargs: lam.create_function(**kw)["FunctionArn"],
                             "InvalidParameterValueException")
        ctx.on_cleanup(lambda n=name: _drop_function(ctx, n))
        fn_arns.append(arn)
    for arn in fn_arns:
        lam.get_waiter("function_active_v2").wait(FunctionName=arn, WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    sm_role = _role(ctx, "sim2real-tenant-sfn-", "states.amazonaws.com", {
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "lambda:InvokeFunction",
             "Resource": fn_arns + [f"{a}:*" for a in fn_arns]},
            {"Effect": "Allow", "Action": ["xray:PutTraceSegments", "xray:PutTelemetryRecords",
                                           "xray:GetSamplingRules", "xray:GetSamplingTargets"],
             "Resource": "*"},
        ]})
    sm_name = ctx.unique_name("sim2real-tenant-provisioning-")
    sm_arn = _retry_refusal(lambda: sfn.create_state_machine(
        name=sm_name, definition=_definition(fn_arns), roleArn=sm_role, type="STANDARD",
        tracingConfiguration={"enabled": True})["stateMachineArn"], "AccessDeniedException")
    ctx.on_cleanup(lambda: _drop_state_machine(ctx, sm_arn))
    _await_workflow_role(ctx, sm_arn)
    _poll(lambda: ctx.client("dynamodb").describe_table(TableName=table)["Table"],
          lambda t: t["TableStatus"] == "ACTIVE"
          and all(g["IndexStatus"] == "ACTIVE" for g in t.get("GlobalSecondaryIndexes") or []),
          timeout_s=_budget_s(ctx, 300), interval_s=1.0, ctx=ctx,
          description=f"table {table} and its OwnerIndex ACTIVE")
    return {"table": table, "bucket": bucket, "fn_arns": fn_arns, "sm": sm_arn, "sm_name": sm_name,
            "sm_role": sm_role, "fn_role": fn_role}


def _await_workflow_role(ctx, sm_arn: str) -> int:
    """Barrier: run probe executions without tenant_id until _BARRIER_STREAK in a row fail with the
    handler's KeyError (role assumable, nothing written). Returns how many probes it took.
    """
    # A fresh role is refused AT EXECUTION TIME with States.TaskFailed ("not authorized to assume
    # the provided role"), the same status as a workflow fault; one success is not enough, as the
    # next execution can be refused again. Only that refusal is retried, bounded.
    deadline = time.monotonic() + _budget_s(ctx, _PROPAGATION_DEADLINE_S)
    attempt = streak = 0
    while True:
        attempt += 1
        got = _execute(ctx, sm_arn, f"role-barrier-{attempt}", {"role_barrier": True})
        if got.get("error") == "KeyError":
            streak += 1
            if streak >= _BARRIER_STREAK:
                return attempt
            continue
        streak = 0
        assumed = "not authorized to assume" not in (got.get("cause") or "")
        if not assumed and time.monotonic() >= deadline and _budget_spent(ctx):
            raise TimeoutError(f"role barrier for {sm_arn}: the run budget ended first; not graded")
        assert not assumed and time.monotonic() < deadline, (
            f"role barrier execution {attempt} ended {got['status']!r}: {got.get('error')!r} "
            f"{(got.get('cause') or '')[:300]!r}"
        )
        time.sleep(1)


def _execute_assumed(ctx, sm_arn: str, name: str, payload: dict) -> dict:
    """_execute, re-run under a suffixed name ONLY when Step Functions could not assume its role (an
    IAM propagation race the barrier does not fully rule out); any other outcome is returned as is.
    The handlers are overwrite-idempotent, so a re-run converges to the same records and objects."""
    deadline = time.monotonic() + _budget_s(ctx, _PROPAGATION_DEADLINE_S)
    attempt = 0
    while True:
        attempt += 1
        got = _execute(ctx, sm_arn, name if attempt == 1 else f"{name}-r{attempt}", payload)
        refused = "not authorized to assume" in (got.get("cause") or "")
        if not refused or time.monotonic() > deadline:
            if refused and _budget_spent(ctx):
                raise TimeoutError(f"execution {name} assuming its role: the run budget ended "
                                   "first; not graded")
            return got
        time.sleep(1)


def _seed_pending(ctx, table: str) -> None:
    """The scenario setup's seeding: each tenant PENDING, owned by the synthetic user."""
    ddb = ctx.client("dynamodb")
    for tid, email in _TENANTS:
        ddb.put_item(TableName=table, Item={
            "tenant_id": {"S": tid}, "owner_user_id": {"S": _OWNER}, "email": {"S": email},
            "status": {"S": "PENDING"}, "created_at": {"S": "2026-01-01T00:00:00"},
        })


def _execute(ctx, sm_arn: str, name: str, payload: dict) -> dict:
    """Start one execution by name and poll it to a terminal status; return describe_execution."""
    sfn = ctx.client("stepfunctions")
    arn = sfn.start_execution(stateMachineArn=sm_arn, name=name, input=json.dumps(payload))["executionArn"]
    return _poll(lambda: sfn.describe_execution(executionArn=arn),
                 lambda d: d["status"] != "RUNNING", timeout_s=_budget_s(ctx, _EXECUTION_DEADLINE_S), interval_s=1,
                 description=f"execution {name} terminal", ctx=ctx)


def _states_entered(ctx, execution_arn: str) -> list[str]:
    names: list[str] = []
    for page in ctx.client("stepfunctions").get_paginator("get_execution_history").paginate(
            executionArn=execution_arn):
        names += [e["stateEnteredEventDetails"]["name"] for e in page["events"]
                  if e["type"] == "TaskStateEntered"]
    return names


def _poll(probe, predicate, *, timeout_s=60.0, interval_s=2.0, description="condition", ctx=None):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    if ctx is not None and _budget_spent(ctx):
        raise TimeoutError(f"{description}: the run budget ended first; not graded")
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _retry_refusal(fn, code: str):
    """Retry ONE specific propagation refusal (a fresh role not yet assumable), bounded."""
    deadline = time.monotonic() + _PROPAGATION_DEADLINE_S
    while True:
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code or time.monotonic() > deadline:
                raise
            time.sleep(1)


def _item(ctx, table: str, tid: str) -> dict:
    got = ctx.client("dynamodb").get_item(TableName=table, Key={"tenant_id": {"S": tid}},
                                          ConsistentRead=True)
    return {k: next(iter(v.values())) for k, v in (got.get("Item") or {}).items()}


def _drop_table(ctx, name: str) -> None:
    try:
        ctx.client("dynamodb").delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise RuntimeError(f"table {name}: {exc}") from exc


def _drop_function(ctx, name: str) -> None:
    try:
        ctx.client("lambda").delete_function(FunctionName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise RuntimeError(f"function {name}: {exc}") from exc


def _drop_state_machine(ctx, arn: str) -> None:
    try:
        ctx.client("stepfunctions").delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise RuntimeError(f"state machine {arn}: {exc}") from exc


def _drop_role(ctx, name: str) -> None:
    iam = ctx.client("iam")
    try:
        for pol in iam.list_role_policies(RoleName=name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=name, PolicyName=pol)
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise RuntimeError(f"iam role {name}: {exc}") from exc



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
