"""create-user-email-type-length-bounds-rejected."""
from __future__ import annotations

import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-user-email-type-length-bounds-rejected"
GROUP = "validation"
SERVICES = ["identitystore"]

# Identifier forms the model declares for a store id and for a user, group or membership id.
_STORE_ID = re.compile(
    r"d-[0-9a-f]{10}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
)
_RESOURCE_ID = re.compile(
    r"([0-9a-f]{10}-)?[A-Fa-f0-9]{8}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{12}"
)

_MAX = 1024
# The character class the service itself reports for free-text user attributes.
_TEXT_PATTERN = r"[\p{L}\p{M}\p{S}\p{N}\p{P}\p{Cf}\t\n\r" + " \u00a0\u3000]+"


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


def _refusal(ctx, client, store_id: str, **kwargs):
    """(code, message) of a CreateUser expected to be refused; an accepted user is removed, then raised."""
    try:
        made = client.create_user(IdentityStoreId=store_id, **kwargs)
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    ctx.on_cleanup(
        _teardown(
            lambda u=made["UserId"]: client.delete_user(IdentityStoreId=store_id, UserId=u),
            "ResourceNotFoundException",
        )
    )
    raise AssertionError(f"CreateUser was expected to be refused but returned {made!r}")


def _lookup(client, store_id: str, username: str):
    """The UserId GetUserId resolves for ``username``, or the (code, message) it refuses with."""
    try:
        return client.get_user_id(
            IdentityStoreId=store_id,
            AlternateIdentifier={
                "UniqueAttribute": {"AttributePath": "userName", "AttributeValue": username}
            },
        )["UserId"]
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")


def _person(username: str, email_type: str) -> dict:
    return {
        "UserName": username,
        "DisplayName": "Jane Doe",
        "Name": {"GivenName": "Jane", "FamilyName": "Doe"},
        "Emails": [{"Value": f"{username}@example.com", "Type": email_type, "Primary": True}],
    }


def _keep(ctx, client, store_id: str, username: str, email_type: str) -> str:
    """Create a user whose single email carries ``email_type`` and register its delete."""
    made = client.create_user(IdentityStoreId=store_id, **_person(username, email_type))
    ctx.on_cleanup(
        _teardown(
            lambda u=made["UserId"]: client.delete_user(IdentityStoreId=store_id, UserId=u),
            "ResourceNotFoundException",
        )
    )
    return _shaped("UserId", made["UserId"], _RESOURCE_ID)


def _stored_email(client, store_id: str, user_id: str) -> dict:
    emails = _described(client, store_id, user_id).get("Emails") or []
    assert len(emails) == 1, f"DescribeUser returned {len(emails)} emails for a user created with one"
    return emails[0]


def _described(client, store_id: str, user_id: str) -> dict:
    """DescribeUser of a user just created, retried while the new id is not yet readable."""
    attempt = 0
    while True:
        try:
            return client.describe_user(IdentityStoreId=store_id, UserId=user_id)
        except ClientError as exc:
            attempt += 1
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt >= 10:
                raise
        time.sleep(min(2.0, 0.5 * attempt))


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
    "resource:account-singleton:identity-center-instance",
)
def run(ctx) -> None:
    """CreateUser stores an Emails[].Type of 1 and of 1024 characters and refuses an empty or a
    1025-character one with ValidationException, leaving its user name and address unclaimed.

    Reference: https://docs.aws.amazon.com/singlesignon/latest/IdentityStoreAPIReference/API_Email.html
    """
    store_id = _own_store(ctx)
    ids = ctx.client("identitystore")
    # The empty value is refused by the SDK before sending; this client lets the service decide.
    unchecked = ctx.client("identitystore", config=Config(parameter_validation=False))

    short_name = ctx.unique_name("sim2real-etype-one-")
    short_id = _keep(ctx, ids, store_id, short_name, "W")
    email = _stored_email(ids, store_id, short_id)
    assert (email.get("Type"), email.get("Value")) == ("W", f"{short_name}@example.com"), (
        f"DescribeUser returned email type {email.get('Type')!r} for a 1-character type"
    )

    at_limit = "Work" * (_MAX // 4)
    assert len(at_limit) == _MAX, f"the type at the limit was built {len(at_limit)} characters long"
    retry_name = ctx.unique_name("sim2real-etype-max-")
    got = _refusal(ctx, unchecked, store_id, **_person(retry_name, at_limit + "W"))
    assert got == (
        "ValidationException",
        f"emails.type: The attribute value of emails.type is larger than max size {_MAX}.",
    ), f"CreateUser with a {_MAX + 1}-character email type returned {got!r}"

    empty_name = ctx.unique_name("sim2real-etype-empty-")
    got = _refusal(ctx, unchecked, store_id, **_person(empty_name, ""))
    path = "emails.1.member.type"
    assert got == (
        "ValidationException",
        f"2 validation errors detected: Value at '{path}' failed to satisfy constraint: "
        f"Member must have length greater than or equal to 1; Value at '{path}' failed to "
        f"satisfy constraint: Member must satisfy regular expression pattern: {_TEXT_PATTERN}",
    ), f"CreateUser with an empty email type returned {got!r}"
    missing = _lookup(ids, store_id, empty_name)
    assert missing == ("ResourceNotFoundException", "USER not found."), (
        f"GetUserId for the refused user name returned {missing!r}; the refused create left a user"
    )

    # User names and email addresses are unique in a store, so this create succeeds only if the
    # refused one with the same name and address left nothing behind.
    long_id = _keep(ctx, ids, store_id, retry_name, at_limit)
    email = _stored_email(ids, store_id, long_id)
    assert email.get("Type") == at_limit, (
        f"DescribeUser returned an email type of {len(email.get('Type') or '')} characters for "
        f"one written with {_MAX}"
    )
    assert email.get("Value") == f"{retry_name}@example.com", (
        f"DescribeUser returned email {email.get('Value')!r} for the user created at the limit"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
