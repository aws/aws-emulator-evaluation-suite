"""required-preferred-username-accepts-past-99-and-refuses-past-2048-characters."""
from __future__ import annotations

import base64
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "required-preferred-username-accepts-past-99-and-refuses-past-2048-characters"
GROUP = "schema-defaults"
SERVICES = ["cognito-idp"]

_SECRET = "Pref-Name-7q!"


def _gone_ok(undo, *not_found: str):
    """Run ``undo``; only the named not-found codes count as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """(code, message) of the refusal ``fn`` raises; an accepted call fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned keys {sorted(out)!r}")


def _claims(jwt: str) -> dict:
    """The decoded payload of a compact JWT."""
    body = jwt.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))


def _users_named(idp, pool_id: str, name: str) -> list:
    """Usernames in the pool whose username is exactly ``name``."""
    found = []
    for page in idp.get_paginator("list_users").paginate(
        UserPoolId=pool_id, Filter=f'username = "{name}"'
    ):
        found.extend(u["Username"] for u in page["Users"])
    return found


def _users_listed(ctx, idp, pool_id: str, name: str) -> list:
    """Poll the username-filtered ListUsers until it lists ``name``, or return the last read."""
    left = ctx.time_left()
    deadline = time.monotonic() + (30.0 if left is None else max(5.0, min(30.0, left - 30.0)))
    while True:
        seen = _users_named(idp, pool_id, name)
        if seen == [name] or time.monotonic() > deadline:
            return seen
        time.sleep(2)


_CEILING = 2048


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "concern:representation", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A required preferred_username reads back as a 0-2048 character string: a 100-character value
    signs in as an alias, 2048 characters are stored and 2049 are refused with no user left behind.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-settings-attributes.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-prefname-"),
        AliasAttributes=["preferred_username"],
        Schema=[{"Name": "preferred_username", "Required": True}],
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_gone_ok(lambda p=pool_id: idp.delete_user_pool(UserPoolId=p),
                            "ResourceNotFoundException"))
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9a-zA-Z]+", pool_id), (
        f"user pool id {pool_id!r} is not <region>_<id>"
    )

    attrs = idp.describe_user_pool(UserPoolId=pool_id)["UserPool"]["SchemaAttributes"]
    entry = next((a for a in attrs if a["Name"] == "preferred_username"), None)
    assert entry is not None, f"preferred_username missing from schema {[a['Name'] for a in attrs]!r}"
    assert entry.get("Required") is True, f"preferred_username schema entry {entry!r} is not required"
    assert entry.get("AttributeDataType") == "String", f"preferred_username type in {entry!r}"
    bounds = entry.get("StringAttributeConstraints")
    assert bounds == {"MinLength": "0", "MaxLength": str(_CEILING)}, (
        f"preferred_username constraints were {bounds!r}; entry {entry!r}"
    )

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="prefname-admin",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    assert re.fullmatch(r"[0-9a-zA-Z]{1,128}", client_id), f"app client id {client_id!r} is malformed"

    past_99 = "p" * 100
    held_user = idp.admin_create_user(
        UserPoolId=pool_id,
        Username="prefname-held",
        UserAttributes=[{"Name": "preferred_username", "Value": past_99}],
        MessageAction="SUPPRESS",
    )["User"]
    held_sub = {a["Name"]: a["Value"] for a in held_user["Attributes"]}.get("sub", "")
    assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", held_sub), (
        f"created user's sub {held_sub!r} is not a UUID"
    )
    idp.admin_set_user_password(
        UserPoolId=pool_id, Username="prefname-held", Password=_SECRET, Permanent=True
    )
    auth = idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=client_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": past_99, "PASSWORD": _SECRET},
    )
    id_token = (auth.get("AuthenticationResult") or {}).get("IdToken")
    assert id_token, f"signing in by the 100-character alias returned {sorted(auth)!r}, not an IdToken"
    claims = _claims(id_token)
    assert claims.get("cognito:username") == "prefname-held", (
        f"the 100-character alias signed in as {claims.get('cognito:username')!r}"
    )
    assert claims.get("sub") == held_sub, "the 100-character alias signed in a subject other than the user's sub"

    at_ceiling = "c" * _CEILING
    idp.admin_create_user(
        UserPoolId=pool_id,
        Username="prefname-ceiling",
        UserAttributes=[{"Name": "preferred_username", "Value": at_ceiling}],
        MessageAction="SUPPRESS",
    )
    held = idp.admin_get_user(UserPoolId=pool_id, Username="prefname-ceiling")
    stored = {a["Name"]: a["Value"] for a in held["UserAttributes"]}.get("preferred_username", "")
    assert stored == at_ceiling, f"stored preferred_username has length {len(stored)}, expected {_CEILING}"

    listed = _users_listed(ctx, idp, pool_id, "prefname-ceiling")
    assert listed == ["prefname-ceiling"], (
        f"ListUsers filtered by an existing user's username read {listed!r}"
    )

    got = _refusal(lambda: idp.admin_create_user(
        UserPoolId=pool_id,
        Username="prefname-over",
        UserAttributes=[{"Name": "preferred_username", "Value": "q" * (_CEILING + 1)}],
        MessageAction="SUPPRESS",
    ))
    assert got == (
        "InvalidParameterException",
        "The value of the attribute preferred_username must have a length less than or equal to "
        f"{_CEILING} characters",
    ), f"a {_CEILING + 1}-character preferred_username gave {got!r}"
    assert _users_named(idp, pool_id, "prefname-over") == [], (
        f"the refused {_CEILING + 1}-character create still left a user behind"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
