"""tag-resources-unknown-memorydb-user-arn-rejected-beside-tagged-resources."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-resources-unknown-memorydb-user-arn-rejected-beside-tagged-resources"
GROUP = "tagging"
SERVICES = ["memorydb", "resourcegroupstaggingapi"]

_LABEL = [{"Key": "sim2real", "Value": CHECK}]


def _gone_ok(undo, *missing: str):
    """A teardown that treats only the resource's own not-found codes as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return run_undo


def _until(ctx, what: str, probe):
    """Poll ``probe()`` until truthy and return it; raise naming ``what`` on timeout."""
    left = ctx.time_left()
    cap = 120.0 if left is None else max(5.0, min(120.0, left - 120.0))
    deadline = time.monotonic() + cap
    while True:
        got = probe()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {cap:.0f}s")
        time.sleep(2)


def _user_status(mdb, user: str):
    """The user's status, or None once MemoryDB no longer knows it."""
    try:
        return mdb.describe_users(UserName=user)["Users"][0]["Status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "UserNotFoundFault":
            return None
        raise


def _drop_user(ctx, mdb, user: str) -> None:
    """Delete the user once a tag change has settled; it is refused while the user is modifying."""
    if _until(ctx, "the user settling", lambda: _user_status(mdb, user) in (None, "active")):
        _gone_ok(lambda: mdb.delete_user(UserName=user), "UserNotFoundFault")()


def _tag_map(mdb, arn: str) -> dict:
    return {t["Key"]: t["Value"] for t in mdb.list_tags(ResourceArn=arn)["TagList"]}


def _listed(tagging, resource_type: str, key: str, value: str) -> set[str]:
    """ARNs of ``resource_type`` the tagging API lists under ``key=value``, every page read."""
    arns: set[str] = set()
    token = ""
    while True:
        page = tagging.get_resources(
            ResourceTypeFilters=[resource_type],
            TagFilters=[{"Key": key, "Values": [value]}],
            PaginationToken=token,
        )
        arns |= {m["ResourceARN"] for m in page["ResourceTagMappingList"]}
        token = page.get("PaginationToken", "")
        if not token:
            return arns


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """TagResources and UntagResources through the tagging API reach MemoryDB's own tags for each
    known resource, while an ARN naming a user MemoryDB never had fails alone with UserNotFoundFault.
    """
    mdb = ctx.client("memorydb")
    tagging = ctx.client("resourcegroupstaggingapi")
    name = ctx.unique_name("sim2real-xsvc-mdbtag-").lower()

    user = f"{name}-u"
    user_arn = mdb.create_user(
        UserName=user, AccessString="on ~app:* +get", AuthenticationMode={"Type": "iam"},
        Tags=_LABEL,
    )["User"]["ARN"]
    ctx.on_cleanup(lambda: _drop_user(ctx, mdb, user))
    pgroup = f"{name}-pg"
    pgroup_arn = mdb.create_parameter_group(
        ParameterGroupName=pgroup, Family="memorydb_redis7", Tags=_LABEL,
    )["ParameterGroup"]["ARN"]
    ctx.on_cleanup(_gone_ok(lambda: mdb.delete_parameter_group(ParameterGroupName=pgroup),
                            "ParameterGroupNotFoundFault"))
    home = rf"arn:[^:]+:memorydb:{re.escape(ctx.region)}:{ctx.account}:"
    assert re.fullmatch(home + rf"user/{re.escape(user)}", user_arn), \
        f"CreateUser returned ARN {user_arn!r}"
    assert re.fullmatch(home + rf"parametergroup/{re.escape(pgroup)}", pgroup_arn), \
        f"CreateParameterGroup returned ARN {pgroup_arn!r}"

    # The same ARN with a user name no create ever used.
    ghost_name = f"{name}-nobody"
    prefix = user_arn[: -len(user)]
    assert prefix.endswith(":user/"), f"the user ARN does not end in user/<name>: {user_arn!r}"
    ghost_arn = prefix + ghost_name
    failure = {
        ghost_arn: {
            "StatusCode": 400,
            "ErrorCode": "UserNotFoundFault",
            "ErrorMessage": f"{ghost_name} is either not present or not available",
        }
    }

    stamp = name[-12:]
    tagged = tagging.tag_resources(
        ResourceARNList=[user_arn, ghost_arn, pgroup_arn], Tags={"team": stamp},
    )
    assert tagged["FailedResourcesMap"] == failure, (
        f"TagResources reported failures {tagged['FailedResourcesMap']!r}"
    )

    # A tag change puts the user in modifying, when ListTags refuses it; read once it is active.
    _until(ctx, "the tagged user settling", lambda: _user_status(mdb, user) == "active")
    for arn in (user_arn, pgroup_arn):
        got = _until(ctx, "the tag reaching MemoryDB", lambda a=arn: (
            t if (t := _tag_map(mdb, a)).get("team") == stamp else None))
        assert got == {"sim2real": CHECK, "team": stamp}, f"MemoryDB ListTags read {got!r}"

    users = _until(ctx, "the tagged user listing", lambda: _listed(
        tagging, "memorydb:user", "team", stamp) or None)
    assert users == {user_arn}, f"GetResources listed {len(users)} user ARN(s), expected the one"

    untagged = tagging.untag_resources(
        ResourceARNList=[user_arn, ghost_arn, pgroup_arn], TagKeys=["team"],
    )
    assert untagged["FailedResourcesMap"] == failure, (
        f"UntagResources reported failures {untagged['FailedResourcesMap']!r}"
    )
    _until(ctx, "the untagged user settling", lambda: _user_status(mdb, user) == "active")
    for arn in (user_arn, pgroup_arn):
        got = _until(ctx, "the tag leaving MemoryDB", lambda a=arn: (
            t if "team" not in (t := _tag_map(mdb, a)) else None))
        assert got == {"sim2real": CHECK}, f"after UntagResources MemoryDB read {got!r}"

    try:
        mdb.list_tags(ResourceArn=ghost_arn)
    except ClientError as exc:
        err = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        raise AssertionError("MemoryDB listed tags for a user it never had")
    assert err == ("UserNotFoundFault", f"{ghost_name} is either not present or not available"), (
        f"ListTags on the unknown user answered {err!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
