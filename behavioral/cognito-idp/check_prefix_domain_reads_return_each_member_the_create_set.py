"""prefix-domain-reads-return-each-member-the-create-set."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "prefix-domain-reads-return-each-member-the-create-set"
GROUP = "domains"
SERVICES = ["cognito-idp"]

_POOL_ID = re.compile(r"^[\w-]+_[0-9a-zA-Z]+$")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _describe_settled(idp, domain: str, ctx) -> dict:
    """DescribeUserPoolDomain, polled until the domain leaves its transitional statuses."""
    left = ctx.time_left()
    deadline = time.monotonic() + min(240.0, (left - 60.0) if left is not None else 240.0)
    while True:
        desc = idp.describe_user_pool_domain(Domain=domain)["DomainDescription"]
        status = desc.get("Status")
        if status not in ("CREATING", "UPDATING"):
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"domain still {status!r} at the deadline: {desc!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeUserPoolDomain returns the Domain, UserPoolId and ManagedLoginVersion a
    prefix-domain create set, the pool names the domain, and a version update reads back.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-dom-pool-"),
        UserPoolTier="ESSENTIALS",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(
        lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"
    ))
    assert _POOL_ID.fullmatch(pool_id), f"CreateUserPool returned an Id of unexpected shape: {pool_id!r}"

    prefix = ctx.unique_name("sim2real-dom-").lower()[:63].rstrip("-")
    created = idp.create_user_pool_domain(Domain=prefix, UserPoolId=pool_id, ManagedLoginVersion=2)
    ctx.on_cleanup(_teardown(
        lambda: idp.delete_user_pool_domain(Domain=prefix, UserPoolId=pool_id),
        "ResourceNotFoundException",
    ))
    assert created.get("ManagedLoginVersion") == 2, (
        f"CreateUserPoolDomain answered ManagedLoginVersion {created.get('ManagedLoginVersion')!r}"
    )

    desc = _describe_settled(idp, prefix, ctx)
    seen = {k: desc.get(k) for k in ("Domain", "UserPoolId", "ManagedLoginVersion", "AWSAccountId", "Status")}
    expect = {
        "Domain": prefix, "UserPoolId": pool_id, "ManagedLoginVersion": 2,
        "AWSAccountId": ctx.account, "Status": "ACTIVE",
    }
    assert seen == expect, f"DescribeUserPoolDomain: expected {expect!r}, got {seen!r}"
    assert "CustomDomainConfig" not in desc and "Routing" not in desc, (
        f"a prefix domain created without them describes custom-domain members: {desc!r}"
    )

    pool = idp.describe_user_pool(UserPoolId=pool_id)["UserPool"]
    assert pool.get("Domain") == prefix, f"DescribeUserPool names domain {pool.get('Domain')!r}"

    idp.update_user_pool_domain(Domain=prefix, UserPoolId=pool_id, ManagedLoginVersion=1)
    after = _describe_settled(idp, prefix, ctx)
    moved = {k: after.get(k) for k in ("Domain", "UserPoolId", "ManagedLoginVersion")}
    assert moved == {"Domain": prefix, "UserPoolId": pool_id, "ManagedLoginVersion": 1}, (
        f"after updating to version 1, DescribeUserPoolDomain returned {moved!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
