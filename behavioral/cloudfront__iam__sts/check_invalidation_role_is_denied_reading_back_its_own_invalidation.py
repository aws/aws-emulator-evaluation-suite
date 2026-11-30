"""invalidation-role-is-denied-reading-back-its-own-invalidation."""

from __future__ import annotations

import json
import sys
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invalidation-role-is-denied-reading-back-its-own-invalidation"
GROUP = "invalidation-authorization"
SERVICES = ["cloudfront", "iam", "sts"]

@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A role granted only CreateInvalidation, ListDistributions and GetDistribution can find and
    invalidate the distribution, and gets AccessDenied on GetInvalidation, ListInvalidations and
    GetDistributionConfig, so it cannot read its own invalidation back.
    """
    cf = ctx.client("cloudfront")
    dist = _new_distribution(ctx)["Distribution"]
    role = _role(ctx, [{"Effect": "Allow", "Action": [
        "cloudfront:CreateInvalidation", "cloudfront:ListDistributions", "cloudfront:GetDistribution",
    ], "Resource": "*"}])
    as_role = _as_role(ctx, role)

    def _resolve():
        found, marker = [], None
        while True:
            page = as_role.list_distributions(**({"Marker": marker} if marker else {}))["DistributionList"]
            found += [i["Id"] for i in page.get("Items") or [] if i["DomainName"] == dist["DomainName"]]
            if not page.get("IsTruncated"):
                return found
            marker = page["NextMarker"]

    found = _first_use(_resolve)
    assert found == [dist["Id"]], f"as the role, domain {dist['DomainName']!r} resolved to {found!r}"
    inv = _first_use(lambda: _invalidate(as_role, found[0], ["/*"], ctx.unique_name("sim2real-inv-")))
    iid = inv["Invalidation"]["Id"]
    domain = as_role.get_distribution(Id=found[0])["Distribution"]["DomainName"]
    assert domain == dist["DomainName"], f"as the role, GetDistribution reports domain {domain!r}"

    session = f"arn:aws:sts::{ctx.account}:assumed-role/{role}/{_SESSION_NAME}"
    dist_arn = f"arn:aws:cloudfront::{ctx.account}:distribution/{found[0]}"
    for action, call in (
            ("GetInvalidation", lambda: as_role.get_invalidation(DistributionId=found[0], Id=iid)),
            ("ListInvalidations", lambda: as_role.list_invalidations(DistributionId=found[0])),
            ("GetDistributionConfig", lambda: as_role.get_distribution_config(Id=found[0]))):
        code, message = _error(call)
        expected = (f"User: {session} is not authorized to perform: cloudfront:{action} on "
                    f"resource: {dist_arn} because no identity-based policy allows the "
                    f"cloudfront:{action} action")
        assert (code, message) == ("AccessDenied", expected), (
            f"the role called {action}, which is not granted: expected AccessDenied {expected!r}, "
            f"got {code!r}: {message!r}")

    ids = [i["Id"] for i in _list_invalidations(cf, dist["Id"])]
    assert ids == [iid], f"the account sees invalidations {ids!r}, expected the role's {iid!r}"


#: AWS's managed "CachingOptimized" cache policy -- the id CDK's CachePolicy.CACHING_OPTIMIZED pins.
_CACHING_OPTIMIZED = "658327ea-f89d-4fab-a63d-7e88639e58f6"

#: A distribution can be deleted only once it is disabled AND its last change has deployed, which
#: on real AWS is minutes. The teardown polls for that; declaring it here also lifts the suite's
#: per-check and cleanup budgets above the minutes it costs.
_DEPLOYED_DEADLINE_S = 900
#: An invalidation typically reaches Completed in 15-21 s; the deadline is the tail, not the
#: typical case.
_INVALIDATION_DEADLINE_S = 300


def _new_distribution(ctx, *, enabled: bool = False, caller_reference: str | None = None) -> dict:
    """Create a distribution in front of a reserved-domain custom origin; register its teardown.

    Disabled by default: an invalidation does not need the distribution to serve, and a disabled
    distribution skips the disable step of the teardown.
    """
    cf = ctx.client("cloudfront")
    ref = caller_reference or ctx.unique_name("sim2real-cf-")
    resp = cf.create_distribution(DistributionConfig=_distribution_config(ref, enabled))
    did = resp["Distribution"]["Id"]
    ctx.on_cleanup(lambda: _delete_distribution(ctx, did))
    return resp


def _distribution_config(ref: str, enabled: bool) -> dict:
    return {
        "CallerReference": ref,
        "Comment": "sim2real invalidate-cloudfront-cache",
        "Enabled": enabled,
        "DefaultRootObject": "index.html",
        "Origins": {"Quantity": 1, "Items": [{
            "Id": "site",
            "DomainName": "example.com",
            "CustomOriginConfig": {
                "HTTPPort": 80, "HTTPSPort": 443, "OriginProtocolPolicy": "https-only",
            },
        }]},
        "DefaultCacheBehavior": {
            "TargetOriginId": "site",
            "ViewerProtocolPolicy": "redirect-to-https",
            "CachePolicyId": _CACHING_OPTIMIZED,
        },
    }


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


def _invalidate(cf, did: str, paths: list[str], ref: str, quantity: int | None = None) -> dict:
    resp = cf.create_invalidation(DistributionId=did, InvalidationBatch={
        "Paths": {"Quantity": len(paths) if quantity is None else quantity, "Items": paths},
        "CallerReference": ref,
    })
    return resp


def _wait_completed(cf, did: str, iid: str) -> dict:
    """Poll one invalidation to its terminal state and return it."""
    deadline = time.monotonic() + _INVALIDATION_DEADLINE_S
    last = None
    while time.monotonic() < deadline:
        last = cf.get_invalidation(DistributionId=did, Id=iid)["Invalidation"]
        if last["Status"] == "Completed":
            return last
        time.sleep(5)
    raise AssertionError(
        f"invalidation {iid} on {did} did not reach Completed within "
        f"{_INVALIDATION_DEADLINE_S}s; last read {last!r}"
    )


def _list_invalidations(cf, did: str) -> list[dict]:
    """Every invalidation summary on the distribution, following NextMarker."""
    out: list[dict] = []
    marker = None
    while True:
        kw = {"DistributionId": did}
        if marker:
            kw["Marker"] = marker
        page = cf.list_invalidations(**kw)["InvalidationList"]
        out.extend(page.get("Items") or [])
        if not page.get("IsTruncated"):
            return out
        marker = page["NextMarker"]


def _error(fn) -> tuple[str, str]:
    """The AWS (code, message) fn() raises; raises itself when the call SUCCEEDS, so an accepted
    call is never mistaken for a falsy code that reads like a naming difference.
    """
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


# ===== IAM plumbing =====
#: A fresh role is not assumable at once and a fresh inline policy is not effective at once; no
#: API reports either, so each is a bounded retry of the refusal at FIRST USE.
_IAM_PROPAGATION_DEADLINE_S = 180
_SESSION_NAME = "sim2real-cf-inv"


def _role(ctx, statements: list[dict]) -> str:
    """A role the account root may assume, carrying exactly `statements` inline."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-cf-inv-")
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                       "Action": "sts:AssumeRole"}],
    }))
    ctx.on_cleanup(lambda: _drop_role(ctx, name))
    iam.put_role_policy(RoleName=name, PolicyName="CloudFrontInvalidation", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": statements,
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
            raise RuntimeError(f"iam role {name}: {exc}") from exc


def _as_role(ctx, name: str):
    """A cloudfront client signing as the assumed role (bounded retry while the trust propagates)."""
    sts = ctx.client("sts")
    arn = f"arn:aws:iam::{ctx.account}:role/{name}"
    deadline = time.monotonic() + _IAM_PROPAGATION_DEADLINE_S
    while True:
        try:
            creds = sts.assume_role(RoleArn=arn, RoleSessionName=_SESSION_NAME)["Credentials"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or time.monotonic() > deadline:
                raise
            time.sleep(5)
    return ctx.client("cloudfront", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })


def _first_use(fn):
    """Call fn, retrying ONLY AccessDenied until the inline policy is effective. The positive
    control's success is the barrier every later AccessDenied assertion is measured against."""
    deadline = time.monotonic() + _IAM_PROPAGATION_DEADLINE_S
    while True:
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or time.monotonic() > deadline:
                raise
            time.sleep(5)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
