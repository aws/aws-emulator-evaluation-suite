"""create-user-profile-url-length-bounds-rejected."""
from __future__ import annotations

import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-user-profile-url-length-bounds-rejected"
GROUP = "validation"
SERVICES = ["identitystore"]

_URL_HEAD = "https://example.com/profile/"


_EMPTY_MSG = (
    "2 validation errors detected: Value at 'profileUrl' failed to satisfy constraint: Member "
    "must have length greater than or equal to 1; Value at 'profileUrl' failed to satisfy "
    "constraint: Member must satisfy regular expression pattern: "
    "[\\p{L}\\p{M}\\p{S}\\p{N}\\p{P}\\p{Cf}\\t\\n\\r \u00a0\u3000]+"
)
_OVER_MSG = "profileUrl: The attribute value of profileUrl is larger than max size 1024."


def _url_of_length(n: int) -> str:
    return _URL_HEAD + "p" * (n - len(_URL_HEAD))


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
    arn = sso.create_instance(
        Name=ctx.unique_name("sim2real-idc-"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["InstanceArn"]
    ctx.on_cleanup(_teardown(lambda a=arn: _drop_instance(sso, a, 120.0), "ResourceNotFoundException"))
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
    """CreateUser stores a 1024-character ProfileUrl verbatim, and refuses one of 1025 characters
    and an empty one with ValidationException, creating no user for either refused request.

    Reference: https://docs.aws.amazon.com/singlesignon/latest/IdentityStoreAPIReference/API_CreateUser.html
    """
    store = _fresh_store(ctx)
    ids = ctx.client("identitystore", config=Config(parameter_validation=False))

    def create(user_name: str, url: str):
        return ids.create_user(
            IdentityStoreId=store,
            UserName=user_name,
            DisplayName="Jane Doe",
            Name={"GivenName": "Jane", "FamilyName": "Doe"},
            ProfileUrl=url,
        )

    longest = _url_of_length(1024)
    assert len(longest) == 1024
    kept_name = ctx.unique_name("sim2real-url-ok-")
    user_id = create(kept_name, longest)["UserId"]
    ctx.on_cleanup(_teardown(lambda u=user_id: ids.delete_user(IdentityStoreId=store, UserId=u),
                             "ResourceNotFoundException"))
    assert re.fullmatch(r"(?:[0-9a-f]{10}-)?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
                        user_id), f"user id shape: {user_id!r}"
    stored = ids.describe_user(IdentityStoreId=store, UserId=user_id).get("ProfileUrl")
    assert stored == longest, (
        f"DescribeUser returned a ProfileUrl of length {len(stored or '')}, expected the 1024 sent"
    )

    for label, url, msg in (("over", _url_of_length(1025), _OVER_MSG), ("empty", "", _EMPTY_MSG)):
        name = ctx.unique_name(f"sim2real-url-{label}-")
        got = _refusal(lambda n=name, u=url: create(n, u))
        assert got == ("ValidationException", msg), (
            f"{label}: expected ValidationException {msg!r}, got {got!r}"
        )
        absent = _refusal(lambda n=name: ids.get_user_id(
            IdentityStoreId=store,
            AlternateIdentifier={"UniqueAttribute": {"AttributePath": "userName",
                                                     "AttributeValue": n}},
        ))
        assert absent[0] == "ResourceNotFoundException", (
            f"{label}: the refused user should not exist; GetUserId answered {absent!r}"
        )

    again = ids.get_user_id(
        IdentityStoreId=store,
        AlternateIdentifier={"UniqueAttribute": {"AttributePath": "userName",
                                                 "AttributeValue": kept_name}},
    )["UserId"]
    assert again == user_id, f"GetUserId for the accepted user returned {again!r}, expected {user_id!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
