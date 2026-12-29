"""memorydb-user-and-acl-listed-by-tag-until-untagged."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "memorydb-user-and-acl-listed-by-tag-until-untagged"
GROUP = "tag-discovery"
SERVICES = ["memorydb", "resourcegroupstaggingapi"]

_SET_KEY = "sim2real-set"


def _teardown(undo, *not_found: str):
    """Run ``undo`` at cleanup; only the resource's own not-found codes count as gone."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return _run


def _poll_budget(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 60.0))


def _tagged(rgt, value: str, types: list[str] | None = None) -> set[str]:
    """Every ARN the tagging API lists under ``_SET_KEY=value``, all pages read."""
    kwargs = {"TagFilters": [{"Key": _SET_KEY, "Values": [value]}]}
    if types:
        kwargs["ResourceTypeFilters"] = types
    found = set()
    for page in rgt.get_paginator("get_resources").paginate(**kwargs):
        found |= {m["ResourceARN"] for m in page["ResourceTagMappingList"]}
    return found


def _until_listed(ctx, rgt, value: str, want: set[str], types: list[str] | None = None):
    """Poll the tagging API until it lists exactly ``want``; the last answer is returned."""
    deadline = time.monotonic() + _poll_budget(ctx, 300.0)
    while True:
        got = _tagged(rgt, value, types)
        if got == want or time.monotonic() > deadline:
            return got
        time.sleep(2.0)


def _acl_settled(mdb, name: str, budget_s: float) -> None:
    """Wait until the ACL leaves its transitional states, so its delete is accepted."""
    deadline = time.monotonic() + budget_s
    while True:
        acl = mdb.describe_acls(ACLName=name)["ACLs"][0]
        if acl["Status"] == "active":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"ACL {name} still {acl['Status']!r} after {budget_s}s")
        time.sleep(2.0)


def _user_settled(mdb, name: str, budget_s: float) -> None:
    """Wait until the user is active again after an ACL or tag change."""
    deadline = time.monotonic() + budget_s
    while True:
        user = mdb.describe_users(UserName=name)["Users"][0]
        if user["Status"] == "active":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"user {name} still {user['Status']!r} after {budget_s}s")
        time.sleep(2.0)


def _delete_user(ctx, mdb, name: str) -> None:
    try:
        _user_settled(mdb, name, _poll_budget(ctx, 120.0))
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "UserNotFoundFault":
            return
        raise
    mdb.delete_user(UserName=name)


def _delete_acl(ctx, mdb, name: str) -> None:
    try:
        _acl_settled(mdb, name, _poll_budget(ctx, 120.0))
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ACLNotFoundFault":
            return
        raise
    mdb.delete_acl(ACLName=name)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Tags set on MemoryDB users and ACLs make them discoverable through the tagging API's
    GetResources, narrowed by resource type, and an untag through MemoryDB withdraws the user.

    Reference: https://docs.aws.amazon.com/memorydb/latest/devguide/tagging-resources.html
    Reference: https://docs.aws.amazon.com/resourcegroupstagging/latest/APIReference/API_GetResources.html
    """
    mdb = ctx.client("memorydb")
    rgt = ctx.client("resourcegroupstaggingapi")
    marker = ctx.unique_name("set-")
    labels = [{"Key": _SET_KEY, "Value": marker}, {"Key": "sim2real", "Value": CHECK}]

    user = ctx.unique_name("sim2real-xsvc-u-")
    made = mdb.create_user(UserName=user, AccessString="on ~app:* +get",
                           AuthenticationMode={"Type": "iam"}, Tags=labels)["User"]
    ctx.on_cleanup(_teardown(lambda n=user: _delete_user(ctx, mdb, n), "UserNotFoundFault"))
    user_arn = made["ARN"]

    acl = ctx.unique_name("sim2real-xsvc-a-")
    made = mdb.create_acl(ACLName=acl, UserNames=[user], Tags=labels)["ACL"]
    ctx.on_cleanup(lambda n=acl: _delete_acl(ctx, mdb, n))
    acl_arn = made["ARN"]
    assert user_arn == f"arn:aws:memorydb:{ctx.region}:{ctx.account}:user/{user}", (
        f"user ARN has an unexpected form: {user_arn!r}")
    assert acl_arn == f"arn:aws:memorydb:{ctx.region}:{ctx.account}:acl/{acl}", (
        f"ACL ARN has an unexpected form: {acl_arn!r}")

    both = {user_arn, acl_arn}
    got = _until_listed(ctx, rgt, marker, both)
    assert got == both, f"GetResources by tag listed {sorted(got)!r}, expected {sorted(both)!r}"

    got = _until_listed(ctx, rgt, marker, {user_arn}, ["memorydb:user"])
    assert got == {user_arn}, f"filtered to memorydb:user it listed {sorted(got)!r}"
    got = _until_listed(ctx, rgt, marker, {acl_arn}, ["memorydb:acl"])
    assert got == {acl_arn}, f"filtered to memorydb:acl it listed {sorted(got)!r}"

    _user_settled(mdb, user, _poll_budget(ctx, 120.0))
    mdb.untag_resource(ResourceArn=user_arn, TagKeys=[_SET_KEY])
    got = _until_listed(ctx, rgt, marker, {acl_arn})
    assert got == {acl_arn}, f"after untagging the user, GetResources listed {sorted(got)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
