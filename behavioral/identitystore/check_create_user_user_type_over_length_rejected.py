"""create-user-user-type-over-length-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-user-user-type-over-length-rejected"
GROUP = "validation"
SERVICES = ["identitystore"]

_STORE_ID = r"d-[0-9a-f]{10}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_RESOURCE_ID = r"([0-9a-f]{10}-|)[A-Fa-f0-9]{8}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{12}"
_TYPE_MAX = 1024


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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control", "resource:account-singleton:identity-center-instance")
def run(ctx) -> None:
    """CreateUser stores a UserType of exactly 1024 characters, read back unchanged, and refuses one
    of 1025 with ValidationException, creating no user under that name.
    """
    store = _own_store(ctx)
    ids = ctx.client("identitystore")

    at_limit = "Contractor " + "x" * (_TYPE_MAX - len("Contractor "))
    kept_name = ctx.unique_name("sim2real-ut-ok-")
    kept = ids.create_user(
        IdentityStoreId=store,
        UserName=kept_name,
        DisplayName="Jane Doe",
        Name={"GivenName": "Jane", "FamilyName": "Doe"},
        UserType=at_limit,
    )["UserId"]
    ctx.on_cleanup(_teardown(lambda u=kept: ids.delete_user(IdentityStoreId=store, UserId=u),
                             "ResourceNotFoundException"))
    assert re.fullmatch(_RESOURCE_ID, kept), f"CreateUser returned UserId {kept!r}, not an identity store resource id"
    stored = ids.describe_user(IdentityStoreId=store, UserId=kept).get("UserType")
    assert stored == at_limit, (
        f"a {_TYPE_MAX}-character UserType read back as {len(stored or '')} characters "
        f"starting {(stored or '')[:20]!r}"
    )

    refused_name = ctx.unique_name("sim2real-ut-long-")
    over = at_limit + "x"
    got = _refusal(lambda: ids.create_user(
        IdentityStoreId=store,
        UserName=refused_name,
        DisplayName="John Doe",
        Name={"GivenName": "John", "FamilyName": "Doe"},
        UserType=over,
    ))
    expected = (
        "ValidationException",
        f"userType: The attribute value of userType is larger than max size {_TYPE_MAX}.",
    )
    assert got == expected, f"a {_TYPE_MAX + 1}-character UserType was refused with {got!r}, expected {expected!r}"

    absent = _refusal(lambda: ids.get_user_id(
        IdentityStoreId=store,
        AlternateIdentifier={"UniqueAttribute": {"AttributePath": "userName", "AttributeValue": refused_name}},
    ))
    assert absent == ("ResourceNotFoundException", "USER not found."), (
        f"looking up the refused user name gave {absent!r}, expected it not found"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
