"""get-open-id-token-merges-a-guest-into-the-signed-in-identity-and-returns-the-owner."""
from __future__ import annotations

import base64
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-open-id-token-merges-a-guest-into-the-signed-in-identity-and-returns-the-owner"
GROUP = "basic-flow"
SERVICES = ["cognito-identity"]

_USER = "paulo.santos"


def _tolerating(code: str, undo):
    """A cleanup that treats only ``code`` as already gone."""

    def _cleanup() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code:
                raise

    return _cleanup


def _body(token: str) -> dict:
    seg = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4)))


def _refusal_of(fn) -> tuple[str, str]:
    """(code, message) of the refused call; a call that succeeds fails the check."""
    try:
        reply = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    reply.pop("ResponseMetadata", None)
    raise AssertionError(f"expected a refusal, the call returned keys {sorted(reply)}")


def _shaped(ctx, identity_id: str) -> str:
    """``identity_id`` once it reads as <region>:<uuid>; any other form fails the check."""
    assert re.fullmatch(rf"{re.escape(ctx.region)}:[0-9a-f-]{{36}}", identity_id), (
        f"an identity id of length {len(identity_id)} is not <region>:<uuid>"
    )
    return identity_id


def _settled_logins(ci, identity_id: str, done) -> list[str]:
    """DescribeIdentity logins re-read until ``done(logins)`` holds; raises after 30 s."""
    deadline = time.monotonic() + 30.0
    while True:
        logins = ci.describe_identity(IdentityId=identity_id).get("Logins", [])
        if done(logins):
            return logins
        if time.monotonic() > deadline:
            raise AssertionError(f"identity logins never settled: last read {logins!r}")
        time.sleep(1.0)


def _enabled_ids(ci, pool_id: str) -> set[str]:
    ids: set[str] = set()
    req = {"IdentityPoolId": pool_id, "MaxResults": 60, "HideDisabled": True}
    while True:
        page = ci.list_identities(**req)
        ids.update(row["IdentityId"] for row in page["Identities"])
        if "NextToken" not in page:
            return ids
        req["NextToken"] = page["NextToken"]


@tags(
    "axis:happy-path",
    "cap:c2",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """GetOpenIdToken for a guest identity with a login another identity already holds merges them
    and returns the owner's IdentityId, not the one passed in; the guest is DISABLED and refused.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/authentication-flow.html
    """
    ci = ctx.client("cognito-identity")
    idp = ctx.client("cognito-idp")

    user_pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-guestmerge-"), UserPoolTags={"sim2real": CHECK}
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _tolerating("ResourceNotFoundException", lambda: idp.delete_user_pool(UserPoolId=user_pool))
    )
    app_client = idp.create_user_pool_client(
        UserPoolId=user_pool,
        ClientName="guest-merge-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    provider = f"cognito-idp.{ctx.region}.amazonaws.com/{user_pool}"

    pool_id = ci.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real-guestmerge-"),
        AllowUnauthenticatedIdentities=True,
        CognitoIdentityProviders=[{"ProviderName": provider, "ClientId": app_client}],
        IdentityPoolTags={"sim2real": CHECK},
    )["IdentityPoolId"]
    ctx.on_cleanup(
        _tolerating("ResourceNotFoundException", lambda: ci.delete_identity_pool(IdentityPoolId=pool_id))
    )

    secret = ctx.unique_name("Gm9!pw-")
    idp.admin_create_user(UserPoolId=user_pool, Username=_USER, MessageAction="SUPPRESS")
    idp.admin_set_user_password(
        UserPoolId=user_pool, Username=_USER, Password=secret, Permanent=True
    )
    id_token = idp.admin_initiate_auth(
        UserPoolId=user_pool,
        ClientId=app_client,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": _USER, "PASSWORD": secret},
    )["AuthenticationResult"]["IdToken"]

    signed_in = ci.get_id(IdentityPoolId=pool_id, Logins={provider: id_token})
    owner_id = _shaped(ctx, signed_in["IdentityId"])
    guest_id = _shaped(ctx, ci.get_id(IdentityPoolId=pool_id)["IdentityId"])
    assert guest_id != owner_id, "a guest GetId returned the signed-in identity"
    guest_token = ci.get_open_id_token(IdentityId=guest_id)
    assert _body(guest_token["Token"])["amr"] == ["unauthenticated"], (
        "before the merge the guest token is not unauthenticated"
    )

    merged = ci.get_open_id_token(IdentityId=guest_id, Logins={provider: id_token})
    assert merged["IdentityId"] == owner_id, (
        "the merge returned the identity passed in, not the identity that owns the login"
    )
    claims = _body(merged["Token"])
    assert claims["sub"] == owner_id, "the merged token names a subject other than the owner"
    assert claims["aud"] == pool_id, f"the merged token has audience {claims['aud']!r}"
    assert claims["amr"][:2] == ["authenticated", provider], (
        f"the merged token carries amr {claims['amr'][:2]!r}"
    )

    owner_logins = _settled_logins(ci, owner_id, lambda logins: logins == [provider])
    assert owner_logins == [provider], f"the owner lists logins {owner_logins!r}"
    guest_logins = _settled_logins(ci, guest_id, lambda logins: "DISABLED" in logins)
    assert "DISABLED" in guest_logins, f"the absorbed guest lists logins {guest_logins!r}"
    assert provider not in guest_logins, "the absorbed guest holds the owner's provider"

    got = _refusal_of(lambda: ci.get_open_id_token(IdentityId=guest_id))
    assert got == ("NotAuthorizedException", f"Access to Identity '{guest_id}' is forbidden."), (
        f"a guest token request for the absorbed identity answered {got!r}"
    )
    again = ci.get_id(IdentityPoolId=pool_id, Logins={provider: id_token})["IdentityId"]
    assert again == owner_id, "after the merge the login resolves to another identity"

    deadline = time.monotonic() + 30.0
    while True:
        enabled = _enabled_ids(ci, pool_id)
        if (owner_id in enabled and guest_id not in enabled) or time.monotonic() > deadline:
            break
        time.sleep(1.0)
    assert owner_id in enabled, "the owner is missing from the enabled identities"
    assert guest_id not in enabled, "the absorbed guest is still listed as enabled"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
