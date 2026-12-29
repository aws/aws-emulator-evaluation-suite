"""create-user-birthdate-vertical-tab-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-user-birthdate-vertical-tab-rejected"
GROUP = "validation"
SERVICES = ["identitystore"]

# Modelled ResourceId pattern (CreateUser UserId) and the account-instance identity store id.
_USER_ID = re.compile(
    r"(arn:aws[a-z-]*:identitystore:::(user|group|membership)/)?([0-9a-f]{10}-|)"
    r"[A-Fa-f0-9]{8}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{12}"
)
_STORE_ID = re.compile(r"d-[0-9a-f]{10}")

_LEGAL_DATE = "1990-01-01"
# Vertical tab sits outside the letter, mark, symbol, number, punctuation and tab, newline,
# carriage-return and space classes the Birthdate pattern admits.
_VERTICAL_TAB_DATE = _LEGAL_DATE.replace("-", "\v")
_SERVER_PATTERN = r"[\p{L}\p{M}\p{S}\p{N}\p{P}\p{Cf}\t\n\r" + " \u00a0\u3000]+"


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
    """A Birthdate of 1990-01-01 is stored and read back; the same date with vertical tabs for
    its hyphens fails the Birthdate pattern with ValidationException and creates no user.

    Reference: https://docs.aws.amazon.com/singlesignon/latest/IdentityStoreAPIReference/API_CreateUser.html
    """
    ids = ctx.client("identitystore")
    store_id = _own_identity_store(ctx, ctx.client("sso-admin"))
    kept_name = ctx.unique_name("sim2real-kept-")
    refused_name = ctx.unique_name("sim2real-refused-")
    person = {"DisplayName": "Jane Doe", "Name": {"GivenName": "Jane", "FamilyName": "Doe"}}
    assert _VERTICAL_TAB_DATE.count("\v") == 2, f"refused value is {_VERTICAL_TAB_DATE!r}"
    created = ids.create_user(
        IdentityStoreId=store_id, UserName=kept_name, **person, Birthdate=_LEGAL_DATE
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
    got = stored.get("Birthdate")
    assert got == _LEGAL_DATE, f"DescribeUser returned Birthdate {got!r}, expected {_LEGAL_DATE!r}"

    code, message = _refusal(
        lambda: ids.create_user(
            IdentityStoreId=store_id, UserName=refused_name, **person, Birthdate=_VERTICAL_TAB_DATE
        ),
        lambda r: ctx.on_cleanup(
            _teardown(
                lambda uid=r["UserId"]: ids.delete_user(IdentityStoreId=store_id, UserId=uid),
                "ResourceNotFoundException",
            )
        ),
    )
    expected = ("ValidationException", (
        "1 validation error detected: Value at 'birthdate' failed to satisfy constraint: "
        f"Member must satisfy regular expression pattern: {_SERVER_PATTERN}"
    ))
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
