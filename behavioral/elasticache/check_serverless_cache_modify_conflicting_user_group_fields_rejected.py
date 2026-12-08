"""serverless-cache-modify-conflicting-user-group-fields-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "serverless-cache-modify-conflicting-user-group-fields-rejected"
GROUP = "serverless-modify-validation"
SERVICES = ["elasticache"]

_NOT_FOUND = "ServerlessCacheNotFoundFault"


def _refusal(fn) -> tuple[int, str, str]:
    """(HTTP status, code, message) of the refusal ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return exc.response["ResponseMetadata"]["HTTPStatusCode"], err["Code"], err["Message"]
    raise AssertionError(f"expected the modify to be refused, but it succeeded: {result!r}")


def _describe(ec, name: str):
    """The cache's description record, or None once the service no longer knows the name."""
    try:
        caches = ec.describe_serverless_caches(ServerlessCacheName=name)["ServerlessCaches"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == _NOT_FOUND:
            return None
        raise
    assert len(caches) == 1, f"a describe by name returned {len(caches)} caches"
    return caches[0]


def _deadline(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    budget = cap_s if left is None else max(30.0, min(cap_s, left - 120.0))
    return time.monotonic() + budget


def _wait_until(ctx, ec, name: str, done, what: str, cap_s: float):
    end = _deadline(ctx, cap_s)
    while True:
        cache = _describe(ec, name)
        if done(cache):
            return cache
        if time.monotonic() > end:
            status = cache["Status"] if cache else "absent"
            raise AssertionError(f"serverless cache never became {what}; last status {status!r}")
        time.sleep(2 if cache is None or cache["Status"] == "available" else 10)


def _delete_and_wait(ctx, ec, name: str) -> None:
    try:
        ec.delete_serverless_cache(ServerlessCacheName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != _NOT_FOUND:
            raise
    _wait_until(ctx, ec, name, lambda c: c is None, "deleted", 1200)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ModifyServerlessCache refuses RemoveUserGroup with UserGroupId, removing an absent group and
    two fields at once, each as InvalidParameterCombination; the cache keeps its fields and a
    single-field modify of its description still applies.
    """
    ec = ctx.client("elasticache")
    net = ctx.network(private=True)
    name = ctx.unique_name("sim2real-behav-sc-")
    group_id = ctx.unique_name("sim2real-behav-ug-")
    first = "cache under modify validation"
    second = "description after single field modify"

    created = ec.create_serverless_cache(
        ServerlessCacheName=name,
        Engine="valkey",
        Description=first,
        SubnetIds=net.private_subnet_ids[:2],
        SecurityGroupIds=[net.security_group_id],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _delete_and_wait(ctx, ec, name))
    assert created["ServerlessCache"]["ServerlessCacheName"] == name, (
        f"create echoed name {created['ServerlessCache'].get('ServerlessCacheName')!r}"
    )

    _wait_until(ctx, ec, name, lambda c: c is not None and c["Status"] == "available",
                "available", 1500)

    both = _refusal(lambda: ec.modify_serverless_cache(
        ServerlessCacheName=name, RemoveUserGroup=True, UserGroupId=group_id))
    assert both == (400, "InvalidParameterCombination",
                    "Can't specify user-group-id and remove-user-group at the same time."), (
        f"RemoveUserGroup with UserGroupId was refused as {both!r}"
    )

    absent = _refusal(lambda: ec.modify_serverless_cache(
        ServerlessCacheName=name, RemoveUserGroup=True))
    assert absent == (400, "InvalidParameterCombination",
                      "Serverless cache doesn't have any associated user group."), (
        f"RemoveUserGroup on a cache with no user group was refused as {absent!r}"
    )

    two = _refusal(lambda: ec.modify_serverless_cache(
        ServerlessCacheName=name, RemoveUserGroup=True, Description=second))
    assert two == (400, "InvalidParameterCombination",
                   "Serverless Cache modifications only support modifying one field per request."), (
        f"a modify of Description with RemoveUserGroup was refused as {two!r}"
    )

    unchanged = _describe(ec, name)
    assert unchanged is not None, "the cache disappeared after refused modifies"
    assert unchanged["Description"] == first, (
        f"a refused modify changed Description to {unchanged['Description']!r}"
    )
    assert "UserGroupId" not in unchanged, (
        f"a refused modify attached user group {unchanged.get('UserGroupId')!r}"
    )

    modified = ec.modify_serverless_cache(ServerlessCacheName=name, Description=second)
    assert modified["ServerlessCache"]["ServerlessCacheName"] == name, (
        f"modify echoed name {modified['ServerlessCache'].get('ServerlessCacheName')!r}"
    )
    after = _wait_until(
        ctx, ec, name,
        lambda c: c is not None and c["Status"] == "available" and c["Description"] == second,
        "available with the new description", 900)
    assert "UserGroupId" not in after, f"the cache gained user group {after.get('UserGroupId')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
