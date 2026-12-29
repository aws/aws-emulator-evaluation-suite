"""is-member-in-groups-group-ids-over-limit-rejected."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "is-member-in-groups-group-ids-over-limit-rejected"
GROUP = "validation"
SERVICES = ["identitystore", "sso-admin"]

_STORE_ID = re.compile(
    r"^(d-[0-9a-f]{10}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$"
)
_RESOURCE_ID = re.compile(
    r"^([0-9a-f]{10}-)?[A-Fa-f0-9]{8}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{12}$"
)


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _own_store(ctx, sso) -> str:
    """Create this check's Identity Center instance and return its identity store id once ACTIVE."""
    arn = sso.create_instance(
        Name=ctx.unique_name("sim2real-idc-"), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["InstanceArn"]

    def drop() -> None:
        _teardown(lambda: sso.delete_instance(InstanceArn=arn), "ResourceNotFoundException")()
        deadline = time.monotonic() + 45
        while any(i["InstanceArn"] == arn for i in sso.list_instances()["Instances"]):
            if time.monotonic() > deadline:
                raise AssertionError("the deleted Identity Center instance still lists after 45s")
            time.sleep(2)

    ctx.on_cleanup(drop)
    deadline = time.monotonic() + min(180.0, (ctx.time_left() or 300.0) - 60)
    while True:
        desc = sso.describe_instance(InstanceArn=arn)
        if desc.get("Status") == "ACTIVE" and desc.get("IdentityStoreId"):
            store = desc["IdentityStoreId"]
            assert _STORE_ID.match(store), f"IdentityStoreId is not an identity store id: {store!r}"
            return store
        if time.monotonic() > deadline:
            raise AssertionError(f"own instance never became ACTIVE: status {desc.get('Status')!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control",
      "resource:account-singleton:identity-center-instance")
def run(ctx) -> None:
    """IsMemberInGroups answers one result per group for 100 GroupIds and refuses 101 with a
    ValidationException naming the list; the user's membership still answers True afterwards.
    """
    sso = ctx.client("sso-admin")
    ids = ctx.client("identitystore")
    store = _own_store(ctx, sso)
    uid = ids.create_user(
        IdentityStoreId=store, UserName=ctx.unique_name("sim2real-batch-").lower(),
        DisplayName="Paulo Santos", Name={"GivenName": "Paulo", "FamilyName": "Santos"},
    )["UserId"]
    ctx.on_cleanup(_teardown(lambda: ids.delete_user(IdentityStoreId=store, UserId=uid),
                             "ResourceNotFoundException"))
    assert _RESOURCE_ID.match(uid), f"UserId is not a resource id: {uid!r}"
    gid = ids.create_group(IdentityStoreId=store,
                           DisplayName=ctx.unique_name("sim2real-batch-grp-"))["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ids.delete_group(IdentityStoreId=store, GroupId=gid),
                             "ResourceNotFoundException"))
    assert _RESOURCE_ID.match(gid), f"GroupId is not a resource id: {gid!r}"
    mid = ids.create_group_membership(IdentityStoreId=store, GroupId=gid,
                                      MemberId={"UserId": uid})["MembershipId"]
    ctx.on_cleanup(_teardown(
        lambda: ids.delete_group_membership(IdentityStoreId=store, MembershipId=mid),
        "ResourceNotFoundException"))
    assert _RESOURCE_ID.match(mid), f"MembershipId is not a resource id: {mid!r}"

    # Well-formed ids of groups this store never created fill the batch around the real one.
    unknown = [str(uuid.uuid4()) for _ in range(100)]
    at_limit = [gid] + unknown[:99]
    results = ids.is_member_in_groups(IdentityStoreId=store, MemberId={"UserId": uid},
                                      GroupIds=at_limit)["Results"]
    answered = {r["GroupId"]: r["MembershipExists"] for r in results}
    assert len(results) == 100 and set(answered) == set(at_limit), (
        f"100 GroupIds should get one result each, got {len(results)} covering "
        f"{len(set(answered) & set(at_limit))} of them"
    )
    members_of = sorted(g for g, exists in answered.items() if exists)
    assert members_of == [gid], (
        f"only the group the user joined should report MembershipExists, got {len(members_of)} "
        f"group(s), own group included: {gid in members_of!r}"
    )

    over = [gid] + unknown
    try:
        accepted = ids.is_member_in_groups(IdentityStoreId=store, MemberId={"UserId": uid},
                                           GroupIds=over)
        raise AssertionError(f"101 GroupIds were accepted: {len(accepted['Results'])} results")
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    expected = ("1 validation error detected: Value '[" + ", ".join(over) + "]' at 'groupIds' "
                "failed to satisfy constraint: Member must have length less than or equal to 100")
    assert got == ("ValidationException", expected), (
        f"101 GroupIds gave {got[0]!r} with message {got[1][:160]!r}"
    )

    again = ids.is_member_in_groups(IdentityStoreId=store, MemberId={"UserId": uid},
                                    GroupIds=[gid])["Results"]
    assert [(r["GroupId"], r["MembershipExists"]) for r in again] == [(gid, True)], (
        f"the membership should still answer True after the refused batch, got {again!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
