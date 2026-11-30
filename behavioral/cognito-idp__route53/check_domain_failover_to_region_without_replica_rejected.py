"""domain-failover-to-region-without-replica-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "domain-failover-to-region-without-replica-rejected"
GROUP = "domain-routing"
SERVICES = ["cognito-idp", "route53"]

_MARK = {"sim2real": "domain-failover-refusal"}


def _gone(undo, *missing: str):
    """Cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _domain(idp, prefix: str) -> dict:
    return idp.describe_user_pool_domain(Domain=prefix)["DomainDescription"]


def _until_active(idp, prefix: str, budget_s: float = 240.0) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        desc = _domain(idp, prefix)
        if desc.get("Status") == "ACTIVE":
            return desc
        if desc.get("Status") == "FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"domain {prefix!r} did not become ACTIVE: {desc.get('Status')!r}")
        time.sleep(2)


def _delete_domain(idp, prefix: str, pool_id: str, budget_s: float = 120.0) -> None:
    """Delete the prefix domain and wait until it no longer describes."""
    try:
        idp.delete_user_pool_domain(Domain=prefix, UserPoolId=pool_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while _domain(idp, prefix):
        if time.monotonic() > deadline:
            raise AssertionError(f"domain {prefix!r} still described {budget_s}s after its delete")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A prefix domain refuses failover routing to a Region holding no replica of its pool, naming
    that Region rather than the absent Route 53 health check, and applies nothing; the same
    update without routing is accepted.

    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_FailoverType.html
    """
    idp = ctx.client("cognito-idp")
    r53 = ctx.client("route53")

    absent_check = str(uuid.uuid4())
    got = _refusal(lambda: r53.get_health_check(HealthCheckId=absent_check))
    expected = ("NoSuchHealthCheck", f"A health check with id {absent_check} does not exist.")
    assert got == expected, f"Route 53 answered {got!r} for a made-up health check, expected {expected!r}"

    pool_id = idp.create_user_pool(PoolName=ctx.unique_name("sim2real-xsvc-fo-pool-"),
                                   UserPoolTags=_MARK)["UserPool"]["Id"]
    ctx.on_cleanup(_gone(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))

    prefix = ctx.unique_name("sim2real-fo-")[:63].lower()
    idp.create_user_pool_domain(Domain=prefix, UserPoolId=pool_id, ManagedLoginVersion=1)
    ctx.on_cleanup(lambda: _delete_domain(idp, prefix, pool_id))
    _until_active(idp, prefix)

    # Any Region other than the pool's own holds no replica of this new pool.
    secondary = "us-east-1" if ctx.region != "us-east-1" else "us-west-2"
    routing = {"Failover": {"SecondaryRegion": secondary, "PrimaryRoute53HealthCheckId": absent_check}}
    got = _refusal(lambda: idp.update_user_pool_domain(
        Domain=prefix, UserPoolId=pool_id, ManagedLoginVersion=2, Routing=routing))
    expected = ("InvalidParameterException", f"Region {secondary} is not active for the user pool")
    assert got == expected, f"failover to a Region without a replica was refused with {got!r}, expected {expected!r}"

    # The refused call also asked for version 2; the domain keeps version 1 and no routing.
    after = _until_active(idp, prefix)
    assert after.get("ManagedLoginVersion") == 1, (
        f"a refused update moved managed login version to {after.get('ManagedLoginVersion')!r}")
    assert "Routing" not in after, f"a refused failover left routing on the domain: {after.get('Routing')!r}"

    # Legal neighbour: the identical update without routing is accepted and takes effect. An
    # accepted failover needs a replica and a live health check, so described routing is not graded.
    idp.update_user_pool_domain(Domain=prefix, UserPoolId=pool_id, ManagedLoginVersion=2)
    moved = _until_active(idp, prefix)
    assert moved.get("ManagedLoginVersion") == 2, (
        f"the update without routing left managed login version {moved.get('ManagedLoginVersion')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
