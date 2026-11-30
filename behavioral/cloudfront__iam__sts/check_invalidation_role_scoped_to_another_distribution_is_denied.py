"""invalidation-role-scoped-to-another-distribution-is-denied."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invalidation-role-scoped-to-another-distribution-is-denied"
GROUP = "invalidation-authorization"
SERVICES = ["cloudfront", "iam", "sts"]

@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A CreateInvalidation grant scoped to one distribution's ARN is denied on a sibling distribution.
    The scoped distribution accepting the invalidation is the positive control and propagation
    barrier; the sibling must end with no invalidation at all.
    """
    cf = ctx.client("cloudfront")
    a = _new_distribution(ctx)["Distribution"]
    b = _new_distribution(ctx)["Distribution"]
    role = _role(ctx, [{"Effect": "Allow", "Action": "cloudfront:CreateInvalidation", "Resource": a["ARN"]}])
    as_role = _as_role(ctx, role)

    ok = _first_use(lambda: _invalidate(as_role, a["Id"], ["/*"], ctx.unique_name("sim2real-inv-")))
    iid = ok["Invalidation"]["Id"]

    code, message = _error(lambda: _invalidate(as_role, b["Id"], ["/*"], ctx.unique_name("sim2real-inv-")))
    session = f"arn:aws:sts::{ctx.account}:assumed-role/{role}/{_SESSION_NAME}"
    expected = (f"User: {session} is not authorized to perform: cloudfront:CreateInvalidation on "
                f"resource: {b['ARN']} because no identity-based policy allows the "
                f"cloudfront:CreateInvalidation action")
    assert (code, message) == ("AccessDenied", expected), (
        f"a grant scoped to the first distribution must not reach the sibling: expected "
        f"AccessDenied {expected!r}, got {code!r}: {message!r}"
    )
    assert [i["Id"] for i in _list_invalidations(cf, a["Id"])] == [iid], (
        f"the scoped distribution does not list the role's invalidation {iid!r}"
    )
    leaked = _list_invalidations(cf, b["Id"])
    assert leaked == [], f"the denied sibling distribution holds invalidations {leaked!r}"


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
    """Disable (if needed), wait for the change to deploy, delete; a teardown failure raises."""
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
            raise AssertionError(f"cloudfront distribution {did} not deletable within "
                                 f"{_DEPLOYED_DEADLINE_S}s (status {dist['Status']!r})")
        time.sleep(10)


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
            raise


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
