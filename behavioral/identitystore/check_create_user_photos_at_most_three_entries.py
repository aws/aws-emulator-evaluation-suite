"""create-user-photos-at-most-three-entries."""
from __future__ import annotations

import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-user-photos-at-most-three-entries"
GROUP = "validation"
SERVICES = ["identitystore"]
INSTANCE_ARN = re.compile(r"arn:aws(-[a-z]{1,5}){0,3}:sso:::instance/(sso)?ins-[a-zA-Z0-9-.]{16}")
STORE_ID = re.compile(
    r"(arn:aws[a-z-]*:identitystore::\d{12}:identitystore/)?"
    r"(d-[0-9a-f]{10}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})"
)
RESOURCE_ID = re.compile(
    r"(arn:aws[a-z-]*:identitystore:::(user|group|membership)/)?([0-9a-f]{10}-|)"
    r"[A-Fa-f0-9]{8}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{12}"
)


def _shaped(value, pattern, what):
    """``value`` when it fullmatches the model pattern of ``what``; any other answer fails."""
    assert isinstance(value, str) and pattern.fullmatch(value), (
        f"{what} does not match its model pattern: {value!r}"
    )
    return value


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success is itself a failure."""
    try:
        out = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the request was expected to be refused but returned {out!r}")


def _cap(ctx, wanted):
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 60.0))


def _own_store(ctx):
    """Create this check's own Identity Center instance and return its identity store id."""
    sso = ctx.client("sso-admin")
    arn = _create_instance(ctx, sso, ctx.unique_name("sim2real-idc-photos-"))["InstanceArn"]
    ctx.on_cleanup(lambda a=arn: _remove_instance(ctx, sso, a))
    _shaped(arn, INSTANCE_ARN, "CreateInstance InstanceArn")
    stop = time.monotonic() + _cap(ctx, 180.0)
    while True:
        desc = sso.describe_instance(InstanceArn=arn)
        if desc.get("Status") == "ACTIVE" and desc.get("IdentityStoreId"):
            return _shaped(desc["IdentityStoreId"], STORE_ID, "DescribeInstance IdentityStoreId")
        assert desc.get("Status") in ("CREATE_IN_PROGRESS", "ACTIVE"), (
            f"the new instance reached status {desc.get('Status')!r}"
        )
        assert time.monotonic() < stop, f"the new instance stayed {desc.get('Status')!r}"
        time.sleep(2)


def _create_instance(ctx, sso, name):
    """CreateInstance, retried while an earlier instance's service-linked role is being deleted."""
    stop, pause = time.monotonic() + _cap(ctx, 120.0), 2.0
    while True:
        try:
            return sso.create_instance(Name=name, Tags=[{"Key": "sim2real", "Value": CHECK}])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ConflictException" or time.monotonic() > stop:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 10.0)


def _remove_instance(ctx, sso, arn):
    """Delete the instance and wait until ListInstances no longer shows it."""
    try:
        sso.delete_instance(InstanceArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    stop = time.monotonic() + 45.0
    while True:
        pages = sso.get_paginator("list_instances").paginate()
        if not any(i.get("InstanceArn") == arn for pg in pages for i in pg.get("Instances", [])):
            return
        if time.monotonic() > stop:
            raise AssertionError("the instance was still listed 45 s after its deletion")
        time.sleep(2)


def _drop_user(ids, store, user_id):
    try:
        ids.delete_user(IdentityStoreId=store, UserId=user_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _photos(n):
    return [
        {"Value": f"https://example.com/portrait-{i}.png", "Type": "work", "Display": f"p{i}",
         "Primary": i == 0}
        for i in range(n)
    ]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control", "resource:account-singleton:identity-center-instance")
def run(ctx) -> None:
    """CreateUser stores three Photos and refuses four with ValidationException, creating no user;
    the same user name then succeeds with three.
    """
    ids = ctx.client("identitystore")
    store = _own_store(ctx)

    first = ctx.unique_name("sim2real-ph-a-")
    made = ids.create_user(
        IdentityStoreId=store, UserName=first, DisplayName=first,
        Name={"GivenName": "Jane", "FamilyName": "Doe"}, Photos=_photos(3),
    )
    ctx.on_cleanup(lambda u=made["UserId"]: _drop_user(ids, store, u))
    _shaped(made["UserId"], RESOURCE_ID, "CreateUser UserId")
    stored = ids.describe_user(IdentityStoreId=store, UserId=made["UserId"]).get("Photos", [])
    want = {p["Value"] for p in _photos(3)}
    assert {p.get("Value") for p in stored} == want and len(stored) == 3, (
        f"DescribeUser returned Photos {stored!r}, expected the three sent: {sorted(want)!r}"
    )

    second = ctx.unique_name("sim2real-ph-b-")
    four = _photos(4)
    code, msg = _refusal(lambda: ids.create_user(
        IdentityStoreId=store, UserName=second, DisplayName=second,
        Name={"GivenName": "Jane", "FamilyName": "Doe"}, Photos=four,
    ))
    shown = ", ".join(
        "Photo(value=*** REDACTED ***, type=*** REDACTED ***, display=*** REDACTED ***, "
        f"primary={'true' if p['Primary'] else 'false'})"
        for p in four
    )
    expected = (
        f"1 validation error detected: Value '[{shown}]' at 'photos' failed to satisfy "
        "constraint: Member must have length less than or equal to 3"
    )
    assert (code, msg) == ("ValidationException", expected), (
        f"four Photos gave {code!r} {msg!r}, expected ValidationException {expected!r}"
    )

    # botocore enforces the list minimum itself, so this client sends the empty list as-is.
    raw = ctx.client("identitystore", config=Config(parameter_validation=False))
    code, msg = _refusal(lambda: raw.create_user(
        IdentityStoreId=store, UserName=second, DisplayName=second,
        Name={"GivenName": "Jane", "FamilyName": "Doe"}, Photos=[],
    ))
    floor = (
        "1 validation error detected: Value '[]' at 'photos' failed to satisfy constraint: "
        "Member must have length greater than or equal to 1"
    )
    assert (code, msg) == ("ValidationException", floor), (
        f"an empty Photos list gave {code!r} {msg!r}, expected ValidationException {floor!r}"
    )

    lookup = {"UniqueAttribute": {"AttributePath": "userName", "AttributeValue": second}}
    gone = _refusal(lambda: ids.get_user_id(IdentityStoreId=store, AlternateIdentifier=lookup))
    assert gone == ("ResourceNotFoundException", "USER not found."), (
        f"after both refused creates, GetUserId for their user name gave {gone!r}"
    )

    again = ids.create_user(
        IdentityStoreId=store, UserName=second, DisplayName=second,
        Name={"GivenName": "Jane", "FamilyName": "Doe"}, Photos=_photos(3),
    )
    ctx.on_cleanup(lambda u=again["UserId"]: _drop_user(ids, store, u))
    _shaped(again["UserId"], RESOURCE_ID, "CreateUser UserId")
    assert again["UserId"] != made["UserId"], "two CreateUser calls returned one UserId"
    found = _user_id_by_name(ctx, ids, store, second)
    assert found == again["UserId"], (
        f"GetUserId returned a user id of length {len(found)}, not the one CreateUser returned"
    )


def _user_id_by_name(ctx, ids, store, name):
    """GetUserId by userName, retried while the new user is not yet found."""
    lookup = {"UniqueAttribute": {"AttributePath": "userName", "AttributeValue": name}}
    stop = time.monotonic() + _cap(ctx, 30.0)
    while True:
        try:
            return ids.get_user_id(IdentityStoreId=store, AlternateIdentifier=lookup)["UserId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            if time.monotonic() > stop:
                raise AssertionError(f"GetUserId never found the user created as {name!r}")
        time.sleep(1)

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
