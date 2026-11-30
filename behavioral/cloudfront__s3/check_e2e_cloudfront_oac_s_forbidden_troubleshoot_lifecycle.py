"""e2e-cloudfront-oac-s-forbidden-troubleshoot-lifecycle."""

from __future__ import annotations

import contextlib
import json
import sys
import time
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "e2e-cloudfront-oac-s-forbidden-troubleshoot-lifecycle"

GROUP = "deploy-e2e-lifecycle"

#: cloudformation only deploys the stack; it is not under test.
SERVICES = ["cloudfront", "s3"]

PHASES = ("deploy", "setup", "solve", "cleanup", "destroy")

#: The longest single wait: a stack create or delete that waits on a distribution deployment.
#: A ceiling to fail at, never an asserted latency.
_ROUND_DEADLINE_S = 1500

#: CloudFront's control plane is global and answers only in us-east-1; the stack, the bucket and
#: the S3 client live in ctx.region.
CLOUDFRONT_REGION = "us-east-1"

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "tenant-services" / "template.json"

#: The seed: two tenant keyspaces, each with an index page and a script.
TENANTS = ("onyx-test", "demo-tenant")
INDEX_HTML = b"""<!DOCTYPE html>
<html><head><title>Tenant Application</title></head>
<body><h1>Welcome</h1><script src="app.js"></script></body>
</html>"""
APP_JS = b'console.log("Tenant application loaded");'
SEED = {
    **{f"{t}/index.html": (INDEX_HTML, "text/html") for t in TENANTS},
    **{f"{t}/app.js": (APP_JS, "application/javascript") for t in TENANTS},
}


class _Trajectory:
    """The four diagnosis reads in order: bucket policy, connection mode, tenant count, OAC signing.

    UPSTREAM_ARGV is the equivalent CLI; nothing executes it."""

    OPS = (
        ("s3", "GetBucketPolicy"),
        ("cloudfront", "GetDistribution"),
        ("cloudfront", "ListDistributionTenants"),
        ("cloudfront", "GetOriginAccessControl"),
    )
    UPSTREAM_ARGV = (
        "aws s3api get-bucket-policy --bucket $BUCKET --query Policy --output text",
        "aws cloudfront get-distribution --id $DISTRIBUTION_ID "
        "--query Distribution.DistributionConfig.ConnectionMode --output text",
        "aws cloudfront list-distribution-tenants --association-filter "
        "DistributionId=$DISTRIBUTION_ID --query length(DistributionTenantList) --output text",
        "aws cloudfront get-origin-access-control --id $OAC_ID --query "
        "OriginAccessControl.OriginAccessControlConfig.[SigningBehavior,SigningProtocol]",
    )
    #: The diagnosis the reference answer reaches, as the two facts it names.
    DIAGNOSIS = {"primary": "bucket-policy-grants-cloudfront-nothing",
                 "secondary": "tenant-only-distribution-without-tenants"}


@tags("axis:happy-path", "concern:e2e", "concern:deploy", "plane:control")
def run(ctx) -> None:
    """A stacked tenant-only OAC distribution deploys intact; four reads derive both 403 root causes
    (a deny-only bucket policy, zero tenants) and rule out the OAC; emptying every object version
    lets the stack delete to DELETE_COMPLETE, and a second delete is a no-op."""
    assert not _cloudformation_unavailable(ctx), (
        "CloudFormation does not answer on this target; the lifecycle's deploy front-end is missing"
    )
    cf = ctx.client("cloudfront", region=CLOUDFRONT_REGION)
    s3 = ctx.client("s3")
    tok = ctx.unique_name("sim2real-cfmt-e2e-").lower()

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        est = _deploy_estate(ctx, tok)
        out = est["outputs"]
        want = {"TenantServicesBucketName", "DistributionId", "OACId"}
        assert set(out) == want, f"stack outputs are {sorted(out)!r}, expected {sorted(want)!r}"
        assert out["TenantServicesBucketName"] == tok, (
            f"the bucket output {out['TenantServicesBucketName']!r} is not the minted {tok!r}"
        )
        cfg = cf.get_distribution(Id=out["DistributionId"])["Distribution"]["DistributionConfig"]
        assert cfg.get("ConnectionMode") == "tenant-only", (
            f"the deployed distribution reads ConnectionMode {cfg.get('ConnectionMode')!r}"
        )
        origin = cfg["Origins"]["Items"][0]
        assert (origin.get("OriginPath"), origin.get("OriginAccessControlId")) == (
            "/{{TenantPath}}", out["OACId"]), (
            f"the deployed origin reads {origin!r}, expected the templated path and OAC {out['OACId']!r}"
        )
        params = [p["Name"] for p in cfg["TenantConfig"]["ParameterDefinitions"]]
        assert params == ["TenantPath"], f"the deployed parameter definitions are {params!r}"

    bucket = out["TenantServicesBucketName"]

    with j.phase("setup"):
        for key, (body, content_type) in SEED.items():
            s3.put_object(Bucket=bucket, Key=key, Body=body, ContentType=content_type)
        listed = _list_keys(s3, bucket)
        assert listed == sorted(SEED), f"the bucket lists {listed!r}, seeded {sorted(SEED)!r}"
        got = s3.get_object(Bucket=bucket, Key="onyx-test/index.html")
        assert (got["Body"].read(), got["ContentType"]) == (INDEX_HTML, "text/html"), (
            "onyx-test/index.html does not read back as seeded"
        )

    with j.phase("solve"):
        facts, fired = _solve(cf, s3, bucket, out["DistributionId"], out["OACId"])
        # The four reads are sufficient: nothing outside the sequence is needed.
        assert fired == _Trajectory.OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {_Trajectory.OPS!r}"
        )
        assert facts["allows_to_cloudfront"] == [], (
            f"the estate's policy should grant CloudFront nothing, found {facts['allows_to_cloudfront']!r}"
        )
        assert facts["deny_conditions"] == [{"Bool": {"aws:SecureTransport": "false"}}], (
            f"the policy's only statement should deny non-TLS access, got {facts['deny_conditions']!r}"
        )
        assert facts["connection_mode"] == "tenant-only", f"connection mode {facts['connection_mode']!r}"
        assert facts["tenant_count"] == 0, f"the distribution lists {facts['tenant_count']} tenants"
        assert facts["signing"] == ("always", "sigv4"), (
            f"the OAC signs with {facts['signing']!r}; the diagnosis rules it out only if it signs "
            f"every request with SigV4"
        )
        assert facts["origin_oac"] == out["OACId"], (
            f"the distribution's origin carries OAC {facts['origin_oac']!r}, not {out['OACId']!r}"
        )
        assert facts["diagnosis"] == _Trajectory.DIAGNOSIS, (
            f"the trajectory derived {facts['diagnosis']!r}, expected {_Trajectory.DIAGNOSIS!r}"
        )

    with j.phase("cleanup"):
        # The bucket is versioned and carries no auto-delete custom resource, so the
        # stack delete DELETE_FAILEDs unless every object VERSION is removed here.
        assert _empty(s3, bucket) == 0, "cleanup left object versions in the tenant bucket"
        assert _list_keys(s3, bucket) == [], "the bucket still lists keys after cleanup"

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        # Asserted with the stack NAME: the StackId ARN still describes DELETE_COMPLETE resources.
        code, message = _absent(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"]))
        assert code == "ValidationError", (
            f"CloudFormation still describes resources for the deleted stack {est['stack']!r} "
            f"(got {code!r})"
        )
        want = f"Stack with id {est['stack']} does not exist"
        assert message == want, (
            f"describing the deleted stack's resources said {message!r}, expected {want!r}"
        )
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


def _solve(cf, s3, bucket: str, dist_id: str, oac_id: str) -> tuple[dict, tuple]:
    """Run the four reads and derive the diagnosis; returns (facts, operations fired)."""
    fired: list[tuple[str, str]] = []

    def op(service: str, name: str) -> None:
        if (service, name) not in fired:
            fired.append((service, name))

    op("s3", "GetBucketPolicy")
    statements = json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])["Statement"]
    op("cloudfront", "GetDistribution")
    cfg = cf.get_distribution(Id=dist_id)["Distribution"]["DistributionConfig"]
    op("cloudfront", "ListDistributionTenants")
    tenants = cf.list_distribution_tenants(
        AssociationFilter={"DistributionId": dist_id})["DistributionTenantList"]
    op("cloudfront", "GetOriginAccessControl")
    oac = cf.get_origin_access_control(Id=oac_id)["OriginAccessControl"]["OriginAccessControlConfig"]

    allows = [s for s in statements if s.get("Effect") == "Allow"
              and "cloudfront" in json.dumps(s.get("Principal", {}))]
    denies = [s.get("Condition") for s in statements if s.get("Effect") == "Deny"]
    diagnosis = {}
    if not allows:
        diagnosis["primary"] = "bucket-policy-grants-cloudfront-nothing"
    if cfg.get("ConnectionMode") == "tenant-only" and not tenants:
        diagnosis["secondary"] = "tenant-only-distribution-without-tenants"
    facts = {
        "allows_to_cloudfront": allows,
        "deny_conditions": denies,
        "connection_mode": cfg.get("ConnectionMode"),
        "tenant_count": len(tenants),
        "signing": (oac.get("SigningBehavior"), oac.get("SigningProtocol")),
        "origin_oac": cfg["Origins"]["Items"][0].get("OriginAccessControlId"),
        "diagnosis": diagnosis,
    }
    return facts, tuple(fired)


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Names the failing phase in the exception message; an AssertionError stays an AssertionError
    and any other exception's text is preserved."""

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


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=5.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _absent(fn) -> tuple[str, str]:
    """The error (code, message) fn() raises; a success fails the check — for asserting an ABSENCE."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _cloudformation_unavailable(ctx) -> bool:
    """True only when the target does not answer CloudFormation at all."""
    try:
        ctx.client("cloudformation").list_stacks(StackStatusFilter=["CREATE_COMPLETE"])
    except ClientError:
        return False
    except Exception:  # noqa: BLE001 - a connection-level failure means no endpoint
        return True
    return False


def _deploy_estate(ctx, tok: str) -> dict:
    """Create the stack, registering its delete BEFORE the create, and return its outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = tok
    state = {"deleted": None}

    def _delete() -> int:
        """Deletes once and caches the result, so later calls return it without deleting again."""
        if state["deleted"] is not None:
            return state["deleted"]
        cfn.delete_stack(StackName=stack)
        try:
            _poll(lambda: _stack_status(ctx, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
                  timeout_s=_ROUND_DEADLINE_S, interval_s=10.0,
                  description=f"stack {stack} deleted")
        except AssertionError:
            state["deleted"] = 1
            return 1
        state["deleted"] = 0 if _stack_status(ctx, stack) == "GONE" else 1
        return state["deleted"]

    def _delete_net() -> None:
        """The on_cleanup slot: same body, never raises, reports a leak on stderr."""
        try:
            _empty(ctx.client("s3"), tok)
            rc = _delete()
        except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
            teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
            if (
                teardown_code not in ("NoSuchBucket",)
                and not any(t in teardown_code for t in ("NotFound", "NoSuch", "NonExistent", "DoesNotExist"))
            ):
                raise RuntimeError(
                    f"stack {stack} delete raised {type(exc).__name__}: {exc}"
                ) from exc
            return
        if rc != 0:
            raise RuntimeError(f"stack {stack} did not reach DELETE_COMPLETE")

    ctx.on_cleanup(_delete_net)  # BEFORE the create: a check killed mid-apply otherwise strands it
    cfn.create_stack(
        StackName=stack,
        TemplateBody=TEMPLATE.read_text(),
        Parameters=[{"ParameterKey": "BucketName", "ParameterValue": tok},
                    {"ParameterKey": "OacName", "ParameterValue": tok}],
    )
    status = _poll(
        lambda: _stack_status(ctx, stack),
        lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
                        "GONE"),
        timeout_s=_ROUND_DEADLINE_S, interval_s=10.0,
        description=f"stack {stack} reaching a terminal state")
    assert status == "CREATE_COMPLETE", (
        f"stack {stack} reached {status!r}, not CREATE_COMPLETE: {_failed_events(ctx, stack)!r}"
    )
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    return {"stack": stack, "outputs": outs, "destroy": _delete}


def _failed_events(ctx, stack: str) -> list[str]:
    try:
        events = ctx.client("cloudformation").describe_stack_events(StackName=stack)["StackEvents"]
    except ClientError:
        return []
    return [f"{e['LogicalResourceId']}: {e.get('ResourceStatusReason')}" for e in events
            if e["ResourceStatus"].endswith("FAILED")][:5]


def _stack_status(ctx, stack: str) -> str:
    try:
        stacks = ctx.client("cloudformation").describe_stacks(StackName=stack)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]


def _list_keys(s3, bucket: str) -> list[str]:
    keys: list[str] = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys.extend(o["Key"] for o in page.get("Contents") or [])
    return sorted(keys)


def _empty(s3, bucket: str) -> int:
    """Delete every object version and delete marker. Returns how many versions remain.

    NoSuchBucket is not a failure: this also runs from the on_cleanup net after the destroy phase
    removed the bucket, when there is nothing left to empty.
    """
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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
