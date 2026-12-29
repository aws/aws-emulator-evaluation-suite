"""email-and-phone-alias-pool-signs-in-by-either-alias-and-refuses-a-name-alias-rejected."""
from __future__ import annotations

import base64
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "email-and-phone-alias-pool-signs-in-by-either-alias-and-refuses-a-name-alias-rejected"
GROUP = "alias-sign-in"
SERVICES = ["cognito-idp"]

_SECRET = "Two-Alias-9w#"
_MAIL = "dual.alias@example.com"
_PHONE = "+12065550163"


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


def _create_or_clean(ctx, idp, name: str, aliases: list) -> dict:
    """Create a pool with ``aliases``; a pool that is wrongly created is deleted at cleanup."""
    out = idp.create_user_pool(PoolName=name, AliasAttributes=aliases,
                               UserPoolTags={"sim2real": CHECK})
    ctx.on_cleanup(_gone_ok(lambda p=out["UserPool"]["Id"]: idp.delete_user_pool(UserPoolId=p),
                            "ResourceNotFoundException"))
    return out


def _pool_names(idp, prefix: str) -> list:
    """Names of every user pool in the Region that start with ``prefix``."""
    names = []
    for page in idp.get_paginator("list_user_pools").paginate(MaxResults=60):
        names.extend(p["Name"] for p in page["UserPools"] if p["Name"].startswith(prefix))
    return names


def _pools_listed(ctx, idp, name: str) -> list:
    """Poll ListUserPools until it lists the pool named ``name``, or return the last read."""
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 30.0)))
    while True:
        seen = _pool_names(idp, name)
        if seen == [name] or time.monotonic() > deadline:
            return seen
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A pool aliasing both email and phone_number signs one user in by either verified alias, while
    a pool naming the non-aliasable name attribute beside email is refused and never created.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-settings-attributes.html
    """
    idp = ctx.client("cognito-idp")
    first_name = ctx.unique_name("sim2real-dualalias-")
    pool_id = idp.create_user_pool(
        PoolName=first_name,
        AliasAttributes=["email", "phone_number"],
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_gone_ok(lambda p=pool_id: idp.delete_user_pool(UserPoolId=p),
                            "ResourceNotFoundException"))
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9a-zA-Z]+", pool_id), (
        f"user pool id {pool_id!r} is not <region>_<id>"
    )
    aliases = idp.describe_user_pool(UserPoolId=pool_id)["UserPool"].get("AliasAttributes")
    assert sorted(aliases or []) == ["email", "phone_number"], f"pool aliases read back {aliases!r}"

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="dual-alias-admin",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    assert re.fullmatch(r"[0-9a-zA-Z]{1,128}", client_id), f"app client id {client_id!r} is malformed"
    created = idp.admin_create_user(
        UserPoolId=pool_id,
        Username="dual-alias-user",
        UserAttributes=[
            {"Name": "email", "Value": _MAIL},
            {"Name": "email_verified", "Value": "true"},
            {"Name": "phone_number", "Value": _PHONE},
            {"Name": "phone_number_verified", "Value": "true"},
        ],
        MessageAction="SUPPRESS",
    )["User"]
    sub = {a["Name"]: a["Value"] for a in created["Attributes"]}.get("sub", "")
    assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", sub), (
        f"created user's sub {sub!r} is not a UUID"
    )
    idp.admin_set_user_password(
        UserPoolId=pool_id, Username="dual-alias-user", Password=_SECRET, Permanent=True
    )

    for alias in (_MAIL, _PHONE):
        auth = idp.admin_initiate_auth(
            UserPoolId=pool_id,
            ClientId=client_id,
            AuthFlow="ADMIN_USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": alias, "PASSWORD": _SECRET},
        )
        tokens = auth.get("AuthenticationResult")
        assert tokens, f"signing in by alias {alias!r} returned {sorted(auth)!r}, not tokens"
        claims = _claims(tokens["IdToken"])
        assert claims.get("sub") == sub, (
            f"alias {alias!r} signed in a subject other than the user's own sub"
        )
        assert claims.get("cognito:username") == "dual-alias-user", (
            f"alias {alias!r} resolved to username {claims.get('cognito:username')!r}"
        )

    listed = _pools_listed(ctx, idp, first_name)
    assert listed == [first_name], f"ListUserPools by an existing pool's name read {listed!r}"

    prefix = ctx.unique_name("sim2real-namealias-")
    got = _refusal(lambda: _create_or_clean(ctx, idp, prefix, ["email", "name"]))
    assert got == (
        "InvalidParameterException",
        "1 validation error detected: Value '[email, name]' at 'aliasAttributes' failed to "
        "satisfy constraint: Member must satisfy constraint: "
        "[Member must satisfy enum value set: [preferred_username, phone_number, email]]",
    ), f"aliasing name beside email gave {got!r}"
    assert _pool_names(idp, prefix) == [], "the refused alias list still created a user pool"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
