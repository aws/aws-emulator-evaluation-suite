"""create-user-honorific-prefix-length-bounds-rejected."""
from __future__ import annotations

import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-user-honorific-prefix-length-bounds-rejected"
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


def _resolve(client, store_id: str, username: str):
    """GetUserId for a user just created, retried while the new name is not yet resolvable."""
    deadline = time.monotonic() + 30
    while True:
        found = _lookup(client, store_id, username)
        if isinstance(found, str) or time.monotonic() > deadline:
            return found
        time.sleep(1)


def _person(username: str, prefix: str) -> dict:
    return {
        "UserName": username,
        "DisplayName": "Jane Doe",
        "Name": {"GivenName": "Jane", "FamilyName": "Doe", "HonorificPrefix": prefix},
    }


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
    """CreateUser stores a Name.HonorificPrefix of 1 and of 1024 characters verbatim, and refuses
    an empty one and one of 1025 characters with ValidationException, creating no user.

    Reference: https://docs.aws.amazon.com/singlesignon/latest/IdentityStoreAPIReference/API_Name.html
    """
    store_id = _own_store(ctx)
    ids = ctx.client("identitystore")
    # The empty value is refused by the SDK before sending; this client lets the service decide.
    unchecked = ctx.client("identitystore", config=Config(parameter_validation=False))

    shortest = "D"
    longest = "Dr." * (_MAX // 3) + "D" * (_MAX % 3)
    assert len(longest) == _MAX, f"the longest prefix was built {len(longest)} characters long"

    for value in (shortest, longest):
        username = ctx.unique_name("sim2real-hpfx-ok-")
        made = ids.create_user(IdentityStoreId=store_id, **_person(username, value))
        ctx.on_cleanup(
            _teardown(
                lambda u=made["UserId"]: ids.delete_user(IdentityStoreId=store_id, UserId=u),
                "ResourceNotFoundException",
            )
        )
        _shaped("UserId", made["UserId"], _RESOURCE_ID)
        stored = _described(ids, store_id, made["UserId"])
        prefix = stored.get("Name", {}).get("HonorificPrefix")
        assert prefix == value, (
            f"DescribeUser returned a HonorificPrefix of {len(prefix or '')} characters "
            f"({(prefix or '')[:12]!r}...) for one written with {len(value)}"
        )
        resolved = _resolve(ids, store_id, username)
        assert resolved == made["UserId"], (
            f"GetUserId for the accepted user resolved to {resolved!r}, not the id CreateUser returned"
        )

    empty_name = ctx.unique_name("sim2real-hpfx-empty-")
    got = _refusal(ctx, unchecked, store_id, **_person(empty_name, ""))
    path = "name.honorificPrefix"
    assert got == (
        "ValidationException",
        f"2 validation errors detected: Value at '{path}' failed to satisfy constraint: "
        f"Member must have length greater than or equal to 1; Value at '{path}' failed to "
        f"satisfy constraint: Member must satisfy regular expression pattern: {_TEXT_PATTERN}",
    ), f"CreateUser with an empty HonorificPrefix returned {got!r}"

    over_name = ctx.unique_name("sim2real-hpfx-over-")
    got = _refusal(ctx, unchecked, store_id, **_person(over_name, longest + "D"))
    assert got == (
        "ValidationException",
        f"{path}: The attribute value of {path} is larger than max size {_MAX}.",
    ), f"CreateUser with a {_MAX + 1}-character HonorificPrefix returned {got!r}"

    for username in (empty_name, over_name):
        missing = _lookup(ids, store_id, username)
        assert missing == ("ResourceNotFoundException", "USER not found."), (
            f"GetUserId for a refused user name returned {missing!r}; the refused create left a user"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
