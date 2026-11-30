"""list-users-overlong-attribute-name-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-users-overlong-attribute-name-rejected"
GROUP = "user-listing"
SERVICES = ["cognito-idp"]

_EMAIL = "martha.rivera@example.com"


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success is itself a failure."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _quietly_gone(undo, *gone_codes: str):
    """A cleanup that tolerates only ``gone_codes`` and raises on any other error."""

    def cleanup() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return cleanup


def _listing(idp, pool_id: str, **kw) -> dict[str, list]:
    """Username -> Attributes over every page of ListUsers."""
    found: dict[str, list] = {}
    for page in idp.get_paginator("list_users").paginate(UserPoolId=pool_id, **kw):
        for user in page["Users"]:
            found[user["Username"]] = user["Attributes"]
    return found


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListUsers refuses a 33-character AttributesToGet name as a length violation; a 32-character
    unknown name passes that bound and is refused as unknown, and a real name projects the listing.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-lu-attr-"),
        UserPoolTier="LITE",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_quietly_gone(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                                 "ResourceNotFoundException"))

    username = "martha.rivera"
    idp.admin_create_user(
        UserPoolId=pool_id,
        Username=username,
        MessageAction="SUPPRESS",
        UserAttributes=[{"Name": "email", "Value": _EMAIL}],
    )
    ctx.on_cleanup(_quietly_gone(
        lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=username),
        "UserNotFoundException", "ResourceNotFoundException"))

    want_projection = {username: [{"Name": "email", "Value": _EMAIL}]}
    projected = None
    for n in range(10):
        projected = _listing(idp, pool_id, AttributesToGet=["email"])
        if projected == want_projection:
            break
        time.sleep(min(2**n, 8) * 0.5)
    assert projected == want_projection, (
        f"ListUsers projected to email returned {projected!r}, want {want_projection!r}"
    )

    over = "a" * 33
    got = _refusal(lambda: idp.list_users(UserPoolId=pool_id, AttributesToGet=[over]))
    want = (
        "InvalidParameterException",
        f"1 validation error detected: Value '[{over}]' at 'attributesToGet' failed to satisfy "
        "constraint: Member must satisfy constraint: [Member must have length less than or "
        "equal to 32, Member must have length greater than or equal to 1, Member must satisfy "
        r"regular expression pattern: [\p{L}\p{M}\p{S}\p{N}\p{P}]+]",
    )
    assert got == want, f"a 33-character attribute name answered {got!r}, want {want!r}"

    at_limit = _refusal(lambda: idp.list_users(UserPoolId=pool_id, AttributesToGet=["a" * 32]))
    assert at_limit == ("InvalidParameterException", "Input fails to satisfy the constraints."), (
        f"a 32-character unknown attribute name answered {at_limit!r}"
    )

    full = _listing(idp, pool_id)
    assert set(full) == {username}, f"an unprojected ListUsers returned users {sorted(full)!r}"
    names = {a["Name"] for a in full[username]}
    assert {"email", "sub"} <= names, f"the unprojected listing carries attributes {names!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
