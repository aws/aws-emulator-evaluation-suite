"""create-group-membership-member-id-length-bounds-rejected."""
from __future__ import annotations

import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-group-membership-member-id-length-bounds-rejected"
GROUP = "validation"
SERVICES = ["identitystore"]

# Identifier forms the model declares for a store id and for a user, group or membership id.
_STORE_ID = re.compile(
    r"d-[0-9a-f]{10}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
)
_RESOURCE_ID = re.compile(
    r"([0-9a-f]{10}-)?[A-Fa-f0-9]{8}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{12}"
)

_MAX = 100
# The user identifier grammar the service reports, which admits at most a short partition suffix.
_ID_PATTERN = (
    "(arn:aws(-[a-z]{1,5}){0,3}:identitystore:::(user|group|membership)/)?([0-9a-f]{10}-|)"
    "[A-Fa-f0-9]{8}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{12}"
)


def _shaped(field: str, value, form: re.Pattern) -> str:
    """``value`` when it has the identifier form the model declares for ``field``."""
    assert isinstance(value, str) and form.fullmatch(value), (
        f"{field} {value!r} does not have the identifier form the model declares"
    )
    return value


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _instance_listed(sso, instance_arn: str) -> bool:
    token = None
    while True:
        page = sso.list_instances(**({"NextToken": token} if token else {}))
        if any(i.get("InstanceArn") == instance_arn for i in page.get("Instances", [])):
            return True
        token = page.get("NextToken")
        if not token:
            return False


def _drop_instance(sso, instance_arn: str) -> None:
    """Delete the Identity Center instance, then wait until ListInstances no longer holds it."""
    try:
        sso.delete_instance(InstanceArn=instance_arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 40
    while _instance_listed(sso, instance_arn):
        if time.monotonic() > deadline:
            raise AssertionError("the Identity Center instance was still listed 40 s after its delete")
        time.sleep(2)


def _create_instance(ctx, sso) -> dict:
    """CreateInstance, retried while an earlier instance's service-linked role is still deleting."""
    name = ctx.unique_name("sim2real-idc-")
    attempt = 0
    while True:
        try:
            return sso.create_instance(Name=name, Tags=[{"Key": "sim2real", "Value": CHECK}])
        except ClientError as exc:
            err = exc.response["Error"]
            attempt += 1
            # Deleting an instance removes its service-linked role in the background; until that
            # finishes a new instance is refused with this conflict and asked to try again later.
            settling = err["Code"] == "ConflictException" and "Service-linked role" in (
                err.get("Message") or ""
            )
            left = ctx.time_left()
            left = 300.0 if left is None else left
            if not settling or attempt >= 10 or left < 150.0:
                raise
        time.sleep(min(20.0, 2.0 * 2 ** (attempt - 1)))


def _own_store(ctx) -> str:
    """Create an Identity Center instance for this check alone and return its identity store id."""
    sso = ctx.client("sso-admin")
    made = _create_instance(ctx, sso)
    instance_arn = made["InstanceArn"]
    ctx.on_cleanup(lambda a=instance_arn: _drop_instance(sso, a))
    left = ctx.time_left()
    left = 300.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(240.0, left - 90.0))
    while True:
        desc = sso.describe_instance(InstanceArn=instance_arn)
        if desc.get("Status") == "ACTIVE" and desc.get("IdentityStoreId"):
            return _shaped("IdentityStoreId", desc["IdentityStoreId"], _STORE_ID)
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the new Identity Center instance never became ACTIVE with an identity store: "
                f"status {desc.get('Status')!r}"
            )
        time.sleep(2)


def _join_refusal(client, store_id: str, group_id: str, member: str):
    """(code, message) of a CreateGroupMembership expected to be refused; success raises."""
    try:
        out = client.create_group_membership(
            IdentityStoreId=store_id, GroupId=group_id, MemberId={"UserId": member}
        )
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    client.delete_group_membership(IdentityStoreId=store_id, MembershipId=out["MembershipId"])
    raise AssertionError(f"CreateGroupMembership was expected to be refused but returned {out!r}")


def _memberships(client, store_id: str, group_id: str) -> list:
    rows, token = [], None
    while True:
        page = client.list_group_memberships(
            IdentityStoreId=store_id, GroupId=group_id, **({"NextToken": token} if token else {})
        )
        rows.extend(page.get("GroupMemberships", []))
        token = page.get("NextToken")
        if not token:
            return rows


def _violation(value: str, constraint: str) -> str:
    return f"Value '{value}' at 'memberId.userId' failed to satisfy constraint: {constraint}"


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
    "resource:account-singleton:identity-center-instance",
)
def run(ctx) -> None:
    """CreateGroupMembership accepts a user given by its ARN and stores the bare id, and refuses an
    empty, a 101-character and a 100-character malformed MemberId.UserId with ValidationException.

    Reference: https://docs.aws.amazon.com/singlesignon/latest/IdentityStoreAPIReference/API_MemberId.html
    """
    store_id = _own_store(ctx)
    ids = ctx.client("identitystore")
    # The empty value is refused by the SDK before sending; this client lets the service decide.
    unchecked = ctx.client("identitystore", config=Config(parameter_validation=False))

    user = ids.create_user(
        IdentityStoreId=store_id,
        UserName=ctx.unique_name("sim2real-mid-user-"),
        DisplayName="Jane Doe",
        Name={"GivenName": "Jane", "FamilyName": "Doe"},
    )
    user_id = user["UserId"]
    ctx.on_cleanup(
        _teardown(
            lambda: ids.delete_user(IdentityStoreId=store_id, UserId=user_id),
            "ResourceNotFoundException",
        )
    )
    _shaped("UserId", user_id, _RESOURCE_ID)
    group = ids.create_group(
        IdentityStoreId=store_id, DisplayName=ctx.unique_name("sim2real-mid-group-")
    )
    group_id = group["GroupId"]
    ctx.on_cleanup(
        _teardown(
            lambda: ids.delete_group(IdentityStoreId=store_id, GroupId=group_id),
            "ResourceNotFoundException",
        )
    )
    _shaped("GroupId", group_id, _RESOURCE_ID)

    pattern = f"Member must satisfy regular expression pattern: {_ID_PATTERN}"
    over = "a" * (_MAX + 1)
    got = _join_refusal(ids, store_id, group_id, over)
    assert got == (
        "ValidationException",
        "2 validation errors detected: "
        + _violation(over, pattern)
        + "; "
        + _violation(over, f"Member must have length less than or equal to {_MAX}"),
    ), f"CreateGroupMembership with a {_MAX + 1}-character UserId returned {got!r}"

    user_arn = f"arn:aws:identitystore:::user/{user_id}"
    # A partition padded until the whole ARN is exactly at the length bound.
    padded = "arn:aws" + "-" * (_MAX - len(user_arn)) + user_arn[len("arn:aws"):]
    assert len(padded) == _MAX, f"the padded ARN was built {len(padded)} characters long"
    got = _join_refusal(ids, store_id, group_id, padded)
    assert got == (
        "ValidationException",
        "1 validation error detected: " + _violation(padded, pattern),
    ), f"CreateGroupMembership with a {_MAX}-character padded ARN returned {got!r}"

    got = _join_refusal(unchecked, store_id, group_id, "")
    assert got == (
        "ValidationException",
        "2 validation errors detected: "
        + _violation("", pattern)
        + "; "
        + _violation("", "Member must have length greater than or equal to 1"),
    ), f"CreateGroupMembership with an empty UserId returned {got!r}"

    held = _memberships(ids, store_id, group_id)
    assert held == [], f"the refused requests left {len(held)} membership(s) in the group"

    joined = ids.create_group_membership(
        IdentityStoreId=store_id, GroupId=group_id, MemberId={"UserId": user_arn}
    )
    membership_id = joined["MembershipId"]
    ctx.on_cleanup(
        _teardown(
            lambda: ids.delete_group_membership(IdentityStoreId=store_id, MembershipId=membership_id),
            "ResourceNotFoundException",
        )
    )
    _shaped("MembershipId", membership_id, _RESOURCE_ID)
    deadline = time.monotonic() + 30
    while True:
        held = _memberships(ids, store_id, group_id)
        if held or time.monotonic() > deadline:
            break
        time.sleep(1)
    seen = [(m.get("MembershipId"), (m.get("MemberId") or {}).get("UserId")) for m in held]
    assert seen == [(membership_id, user_id)], (
        f"ListGroupMemberships holds {len(seen)} membership(s) after one created by ARN; "
        f"member ids are {'bare' if all(u == user_id for _, u in seen) else 'not the bare user id'}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
