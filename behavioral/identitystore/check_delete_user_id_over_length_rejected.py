"""delete-user-id-over-length-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-user-id-over-length-rejected"
GROUP = "validation"
SERVICES = ["identitystore"]

_STORE_ID = r"d-[0-9a-f]{10}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_RESOURCE_ID = r"([0-9a-f]{10}-|)[A-Fa-f0-9]{8}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{12}"
_ID_MAX = 100
_SERVED_PATTERN = (
    "(arn:aws(-[a-z]{1,5}){0,3}:identitystore:::(user|group|membership)/)?([0-9a-f]{10}-|)"
    "[A-Fa-f0-9]{8}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{12}"
)


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; a success raises, quoting what came back."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _remove_instance(sso, arn, budget_s=240.0):
    """Delete the instance, then wait until ListInstances no longer holds it."""
    try:
        sso.delete_instance(InstanceArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        listed = [i["InstanceArn"] for page in sso.get_paginator("list_instances").paginate()
                  for i in page.get("Instances", [])]
        if arn not in listed:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"the deleted instance is still listed after {budget_s}s")
        time.sleep(2)


def _own_store(ctx):
    """A fresh account instance of IAM Identity Center, deleted at the end; its identity store id."""
    sso = ctx.client("sso-admin")
    name = ctx.unique_name("sim2real-idc-")
    pause = 2.0
    for attempt in range(1, 11):
        try:
            arn = sso.create_instance(
                Name=name, Tags=[{"Key": "sim2real", "Value": CHECK}]
            )["InstanceArn"]
            break
        except ClientError as exc:
            # A just-deleted instance's service-linked role is removed in the background, and
            # CreateInstance answers ConflictException until that finishes.
            left = ctx.time_left()
            if exc.response["Error"]["Code"] != "ConflictException" or attempt == 10 or (
                left is not None and left < 120.0
            ):
                raise
            time.sleep(pause)
            pause = min(pause * 2, 20.0)
    ctx.on_cleanup(lambda a=arn: _remove_instance(sso, a))
    left = ctx.time_left()
    deadline = time.monotonic() + (180.0 if left is None else max(5.0, min(180.0, left - 90.0)))
    while True:
        desc = sso.describe_instance(InstanceArn=arn)
        if desc.get("Status") == "ACTIVE" and desc.get("IdentityStoreId"):
            store = desc["IdentityStoreId"]
            assert re.fullmatch(_STORE_ID, store), f"the instance's IdentityStoreId {store!r} is not d-<10 hex> or a UUID"
            return store
        if time.monotonic() > deadline:
            raise AssertionError(f"the new instance reads {desc.get('Status')!r}, never ACTIVE")
        time.sleep(2)


def _padded_arn(user_id, length):
    """The user's ARN form, its partition label padded with letters to ``length`` characters."""
    tail = f":identitystore:::user/{user_id}"
    return "arn:aws" + "x" * (length - len("arn:aws") - len(tail)) + tail


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control", "resource:account-singleton:identity-center-instance")
def run(ctx) -> None:
    """DeleteUser refuses a 101-character UserId with ValidationException naming both its pattern and
    its 100-character bound, and the user remains; the user's ARN form then deletes it. No UserId
    the pattern accepts reaches 100 characters, so the accepted neighbour is the ARN form.
    """
    store = _own_store(ctx)
    ids = ctx.client("identitystore")

    user = ids.create_user(
        IdentityStoreId=store,
        UserName=ctx.unique_name("sim2real-del-"),
        DisplayName="Paulo Santos",
        Name={"GivenName": "Paulo", "FamilyName": "Santos"},
    )["UserId"]
    ctx.on_cleanup(_teardown(lambda u=user: ids.delete_user(IdentityStoreId=store, UserId=u),
                             "ResourceNotFoundException"))
    assert re.fullmatch(_RESOURCE_ID, user), f"CreateUser returned UserId {user!r}, not an identity store resource id"

    over = _padded_arn(user, _ID_MAX + 1)
    got = _refusal(lambda: ids.delete_user(IdentityStoreId=store, UserId=over))
    expected = (
        "ValidationException",
        f"2 validation errors detected: Value '{over}' at 'userId' failed to satisfy constraint: "
        "Member must satisfy regular expression pattern: " + _SERVED_PATTERN
        + f"; Value '{over}' at 'userId' failed to satisfy constraint: "
        f"Member must have length less than or equal to {_ID_MAX}",
    )
    assert got == expected, f"a {len(over)}-character UserId was refused with {got!r}, expected {expected!r}"
    still = ids.describe_user(IdentityStoreId=store, UserId=user)["UserId"]
    assert still == user, "after the refused delete DescribeUser answered for a different user id"

    arn_form = f"arn:aws:identitystore:::user/{user}"
    ids.delete_user(IdentityStoreId=store, UserId=arn_form)
    gone = _refusal(lambda: ids.describe_user(IdentityStoreId=store, UserId=user))
    assert gone == ("ResourceNotFoundException", "User not found"), (
        f"after DeleteUser by the ARN form DescribeUser answered {gone!r}, expected the user gone"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
