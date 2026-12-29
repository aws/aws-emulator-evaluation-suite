"""create-user-address-formatted-over-max-length-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-user-address-formatted-over-max-length-rejected"
GROUP = "validation"
SERVICES = ["identitystore"]

# Modelled ResourceId pattern (CreateUser UserId) and the account-instance identity store id.
_USER_ID = re.compile(
    r"(arn:aws[a-z-]*:identitystore:::(user|group|membership)/)?([0-9a-f]{10}-|)"
    r"[A-Fa-f0-9]{8}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{12}"
)
_STORE_ID = re.compile(r"d-[0-9a-f]{10}")

_MAX_CHARS = 1024
_ATTRIBUTE = "addresses.formatted"


def _teardown(undo, *not_found):
    """A cleanup that treats only the named not-found codes as already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _own_identity_store(ctx, sso):
    """Creates this check's Identity Center account instance and returns its identity store id."""
    name = ctx.unique_name("sim2real-idc-")
    pause = 2.0
    instance_arn = None
    for attempt in range(10):
        try:
            instance_arn = sso.create_instance(
                Name=name, Tags=[{"Key": "sim2real", "Value": CHECK}]
            )["InstanceArn"]
            ctx.on_cleanup(
                _teardown(
                    lambda arn=instance_arn: sso.delete_instance(InstanceArn=arn),
                    "ResourceNotFoundException",
                )
            )
            break
        except ClientError as exc:
            # An earlier instance's service-linked role removal holds creation back briefly.
            if exc.response["Error"]["Code"] != "ConflictException" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    left = ctx.time_left()
    left = 300.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(180.0, left - 60.0))
    while True:
        described = sso.describe_instance(InstanceArn=instance_arn)
        status = described.get("Status")
        if status == "ACTIVE":
            store_id = described.get("IdentityStoreId")
            assert isinstance(store_id, str) and _STORE_ID.fullmatch(store_id), (
                f"an ACTIVE instance carries IdentityStoreId {store_id!r}, not d- and 10 hex digits"
            )
            return store_id
        assert status in ("CREATE_IN_PROGRESS", None), f"instance reached {status!r}, not ACTIVE"
        if time.monotonic() > deadline:
            raise AssertionError(f"instance still {status!r} at the deadline, never ACTIVE")
        time.sleep(2)


def _refusal(call, undo_acceptance):
    """The (code, message) a refused ``call`` raises; an acceptance is undone, then fails."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    undo_acceptance(result)
    raise AssertionError(f"expected a refusal, but the user was created: {result!r}")


def _resolved_user_id(ids, store_id, user_name):
    """The UserId GetUserId resolves for ``user_name``, polled while the new user becomes visible."""
    lookup = {"UniqueAttribute": {"AttributePath": "userName", "AttributeValue": user_name}}
    deadline = time.monotonic() + 60.0
    while True:
        try:
            return ids.get_user_id(IdentityStoreId=store_id, AlternateIdentifier=lookup)["UserId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            if time.monotonic() > deadline:
                raise AssertionError(f"GetUserId never resolved the stored user: {exc!r}") from exc
        time.sleep(1)


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
    "resource:account-singleton:identity-center-instance",
)
def run(ctx) -> None:
    """An address Formatted value of exactly 1024 characters is stored and read back whole; one of
    1025 characters is refused with ValidationException and creates no user.

    Reference: https://docs.aws.amazon.com/singlesignon/latest/IdentityStoreAPIReference/API_CreateUser.html
    """
    ids = ctx.client("identitystore")
    store_id = _own_identity_store(ctx, ctx.client("sso-admin"))
    kept_name = ctx.unique_name("sim2real-kept-")
    refused_name = ctx.unique_name("sim2real-refused-")
    person = {"DisplayName": "Jane Doe", "Name": {"GivenName": "Jane", "FamilyName": "Doe"}}
    at_max = ("123 Any Street " + "z" * _MAX_CHARS)[:_MAX_CHARS]
    over_max = at_max + "z"
    assert (len(at_max), len(over_max)) == (_MAX_CHARS, _MAX_CHARS + 1)
    created = ids.create_user(
        IdentityStoreId=store_id, UserName=kept_name, **person, Addresses=[{"Formatted": at_max, "Type": "work"}]
    )
    user_id = created["UserId"]
    ctx.on_cleanup(
        _teardown(
            lambda uid=user_id: ids.delete_user(IdentityStoreId=store_id, UserId=uid),
            "ResourceNotFoundException",
        )
    )
    assert isinstance(user_id, str) and _USER_ID.fullmatch(user_id), (
        f"CreateUser returned UserId {user_id!r}, outside the modelled ResourceId pattern"
    )
    resolved = _resolved_user_id(ids, store_id, kept_name)
    assert resolved == user_id, f"GetUserId resolved the stored user to another id (len {len(resolved)})"
    stored = ids.describe_user(IdentityStoreId=store_id, UserId=user_id)
    addresses = stored.get("Addresses") or []
    assert len(addresses) == 1, f"DescribeUser returned {len(addresses)} addresses, expected 1"
    got = addresses[0].get("Formatted")
    assert got == at_max, f"Formatted came back with length {len(got or '')}, expected {_MAX_CHARS}"
    assert addresses[0].get("Type") == "work", f"address Type came back {addresses[0].get('Type')!r}"

    code, message = _refusal(
        lambda: ids.create_user(
            IdentityStoreId=store_id, UserName=refused_name, **person, Addresses=[{"Formatted": over_max, "Type": "work"}]
        ),
        lambda r: ctx.on_cleanup(
            _teardown(
                lambda uid=r["UserId"]: ids.delete_user(IdentityStoreId=store_id, UserId=uid),
                "ResourceNotFoundException",
            )
        ),
    )
    expected = ("ValidationException", f"{_ATTRIBUTE}: The attribute value of {_ATTRIBUTE} is larger than max size {_MAX_CHARS}.")
    assert (code, message) == expected, f"refusal was {(code, message)!r}, expected {expected!r}"

    absent_lookup = {"UniqueAttribute": {"AttributePath": "userName", "AttributeValue": refused_name}}
    try:
        ghost = ids.get_user_id(IdentityStoreId=store_id, AlternateIdentifier=absent_lookup)
    except ClientError as exc:
        missing = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
    else:
        raise AssertionError(f"the refused request still created a user: {ghost!r}")
    assert missing == ("ResourceNotFoundException", "USER not found."), (
        f"lookup of the refused user name answered {missing!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
