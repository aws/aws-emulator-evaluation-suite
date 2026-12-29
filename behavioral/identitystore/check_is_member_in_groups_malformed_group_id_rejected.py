"""is-member-in-groups-malformed-group-id-rejected."""
from __future__ import annotations

import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "is-member-in-groups-malformed-group-id-rejected"
GROUP = "validation"
SERVICES = ["identitystore"]

# An identity-store user or group id: an optional store prefix, then a UUID.
_ID_SHAPE = r"(?:[0-9a-f]{10}-)?[A-Fa-f0-9]{8}(?:-[A-Fa-f0-9]{4}){3}-[A-Fa-f0-9]{12}"

_PATTERN_TAIL = (
    "failed to satisfy constraint: Member must satisfy constraint: [Member must have length less "
    "than or equal to 100, Member must have length greater than or equal to 1, Member must "
    "satisfy regular expression pattern: (arn:aws(-[a-z]{1,5}){0,3}:identitystore:::"
    "(user|group|membership)/)?([0-9a-f]{10}-|)[A-Fa-f0-9]{8}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-"
    "[A-Fa-f0-9]{4}-[A-Fa-f0-9]{12}, Member must not be null]"
)

def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()``; anything but the resource's own not-found code raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _drop_instance(sso, arn: str, deadline_s: float) -> None:
    """Delete the Identity Center instance and wait until ListInstances no longer holds it."""
    sso.delete_instance(InstanceArn=arn)
    end = time.monotonic() + deadline_s
    while True:
        arns = {i["InstanceArn"] for p in sso.get_paginator("list_instances").paginate()
                for i in p["Instances"]}
        if arn not in arns:
            return
        if time.monotonic() > end:
            raise AssertionError(f"instance still listed {deadline_s}s after DeleteInstance")
        time.sleep(2)


def _fresh_store(ctx) -> str:
    """Create this check's own Identity Center instance and return its identity store id."""
    sso = ctx.client("sso-admin")
    name = ctx.unique_name("sim2real-idc-")
    # A just-deleted instance's service-linked role deletion refuses a new instance for a while.
    budget = ctx.time_left()
    give_up = time.monotonic() + max(5.0, min(120.0, (300.0 if budget is None else budget) - 200.0))
    while True:
        try:
            arn = sso.create_instance(
                Name=name, Tags=[{"Key": "sim2real", "Value": CHECK}])["InstanceArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ConflictException" or time.monotonic() > give_up:
                raise
        time.sleep(2)
    ctx.on_cleanup(_teardown(lambda a=arn: _drop_instance(sso, a, 120.0), "ResourceNotFoundException"))
    assert re.fullmatch(r"arn:aws[a-z-]*:sso:::instance/(?:sso)?ins-[a-zA-Z0-9.-]{16}", arn), (
        f"InstanceArn shape: {arn!r}"
    )
    left = ctx.time_left()
    left = 300.0 if left is None else left
    end = time.monotonic() + max(10.0, min(180.0, left - 90.0))
    while True:
        desc = sso.describe_instance(InstanceArn=arn)
        if desc.get("Status") == "ACTIVE" and desc.get("IdentityStoreId"):
            store = desc["IdentityStoreId"]
            assert re.fullmatch(r"d-[0-9a-f]{10}", store), f"identity store id shape: {store!r}"
            return store
        if time.monotonic() > end:
            raise AssertionError(f"instance never became ACTIVE; last status {desc.get('Status')!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control", "resource:account-singleton:identity-center-instance")
def run(ctx) -> None:
    """IsMemberInGroups answers for a group named by its id and by its ARN, and refuses with
    ValidationException a request whose GroupIds holds an entry off the group id pattern.

    Reference: https://docs.aws.amazon.com/singlesignon/latest/IdentityStoreAPIReference/API_IsMemberInGroups.html
    """
    store = _fresh_store(ctx)
    ids = ctx.client("identitystore", config=Config(parameter_validation=False))
    user_id = ids.create_user(IdentityStoreId=store, UserName=ctx.unique_name("sim2real-usr-"),
                              DisplayName="John Doe",
                              Name={"GivenName": "John", "FamilyName": "Doe"})["UserId"]
    ctx.on_cleanup(_teardown(lambda u=user_id: ids.delete_user(IdentityStoreId=store, UserId=u),
                             "ResourceNotFoundException"))
    assert re.fullmatch(_ID_SHAPE, user_id), f"UserId shape: {user_id!r}"
    group_id = ids.create_group(IdentityStoreId=store,
                                DisplayName=ctx.unique_name("sim2real-grp-"))["GroupId"]
    ctx.on_cleanup(_teardown(lambda g=group_id: ids.delete_group(IdentityStoreId=store, GroupId=g),
                             "ResourceNotFoundException"))
    assert re.fullmatch(_ID_SHAPE, group_id), f"GroupId shape: {group_id!r}"
    ids.create_group_membership(IdentityStoreId=store, GroupId=group_id, MemberId={"UserId": user_id})
    group_arn = ids.describe_group(IdentityStoreId=store, GroupId=group_id).get("GroupArn") or ""
    assert re.fullmatch(rf"arn:aws[a-z-]*:identitystore:::group/{re.escape(group_id)}", group_arn), (
        f"DescribeGroup GroupArn shape: {group_arn!r}"
    )

    for form, ref in (("id", group_id), ("arn", group_arn)):
        results = ids.is_member_in_groups(IdentityStoreId=store, MemberId={"UserId": user_id},
                                          GroupIds=[ref])["Results"]
        got = [(r.get("GroupId"), r.get("MembershipExists")) for r in results]
        assert got == [(group_id, True)], f"group named by its {form}: results {got!r}"

    # A non-hex character breaks the UUID part of the pattern while keeping the length.
    malformed = group_id[:-1] + "g"
    for label, gids in (("alone", [malformed]), ("beside a valid id", [group_id, malformed])):
        got = _refusal(lambda g=gids: ids.is_member_in_groups(
            IdentityStoreId=store, MemberId={"UserId": user_id}, GroupIds=g))
        msg = f"1 validation error detected: Value '[{', '.join(gids)}]' at 'groupIds' " + _PATTERN_TAIL
        assert got == ("ValidationException", msg), (
            f"malformed id {label}: expected ValidationException {msg!r}, got {got!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
