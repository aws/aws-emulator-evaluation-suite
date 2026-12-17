"""get-open-id-token-without-logins-for-an-authenticated-identity-rejected."""
from __future__ import annotations

import base64
import json
import re
import secrets

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-open-id-token-without-logins-for-an-authenticated-identity-rejected"
GROUP = "classic-flow"
SERVICES = ["cognito-identity"]

_ID_FORM = r"[\w-]+:[0-9a-f-]+"
_GUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _refused(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; an answer instead fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


def _undo(delete, *gone_codes: str):
    """Teardown that runs ``delete`` and tolerates only the resource's own not-found codes."""

    def _go() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _go


def _claims(token: str) -> dict:
    """The decoded claim set of a compact JWT."""
    segment = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4)))


def _member_token(ctx, idp) -> tuple[str, str, str]:
    """A user pool with one signed-in member; returns (Logins key, app client id, ID token)."""
    up_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-nolog-"), UserPoolTags={"sim2real": CHECK}
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _undo(lambda: idp.delete_user_pool(UserPoolId=up_id), "ResourceNotFoundException")
    )
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9A-Za-z]+", up_id), (
        f"user pool id {up_id!r} is not '<region>_<suffix>'"
    )
    app_id = idp.create_user_pool_client(
        UserPoolId=up_id, ClientName="classic-member", ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    assert re.fullmatch(r"[\w+]{1,128}", app_id), f"app client id {app_id!r} is malformed"
    secret = "Nl3#" + secrets.token_hex(10)
    idp.admin_create_user(UserPoolId=up_id, Username="classic-member", MessageAction="SUPPRESS")
    idp.admin_set_user_password(
        UserPoolId=up_id, Username="classic-member", Password=secret, Permanent=True
    )
    tokens = idp.admin_initiate_auth(
        UserPoolId=up_id, ClientId=app_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": "classic-member", "PASSWORD": secret},
    )["AuthenticationResult"]
    return f"cognito-idp.{ctx.region}.amazonaws.com/{up_id}", app_id, tokens["IdToken"]


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """GetOpenIdToken with no Logins is refused with NotAuthorizedException for an authenticated
    identity, while a guest identity gets an unauthenticated token and the same identity with its
    own login gets an authenticated one.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/authentication-flow.html
    """
    idp = ctx.client("cognito-idp")
    ci = ctx.client("cognito-identity")
    login_key, app_id, id_token = _member_token(ctx, idp)

    pool_id = ci.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real_nolog_"),
        AllowUnauthenticatedIdentities=True,
        AllowClassicFlow=True,
        CognitoIdentityProviders=[{"ProviderName": login_key, "ClientId": app_id}],
        IdentityPoolTags={"sim2real": CHECK},
    )["IdentityPoolId"]
    ctx.on_cleanup(
        _undo(lambda: ci.delete_identity_pool(IdentityPoolId=pool_id), "ResourceNotFoundException")
    )
    assert re.fullmatch(rf"{re.escape(ctx.region)}:{_GUID}", pool_id), (
        f"identity pool id {pool_id!r} is not '<region>:<guid>'"
    )

    guest_id = ci.get_id(IdentityPoolId=pool_id)["IdentityId"]
    assert re.fullmatch(_ID_FORM, guest_id), f"guest IdentityId {guest_id!r} is malformed"
    guest = ci.get_open_id_token(IdentityId=guest_id)
    assert guest["IdentityId"] == guest_id, "the guest token was issued for another identity"
    guest_claims = _claims(guest["Token"])
    assert guest_claims["sub"] == guest_id, "the guest token names another subject"
    assert guest_claims["amr"] == ["unauthenticated"], (
        f"a guest token carries amr {guest_claims['amr']!r}, expected ['unauthenticated']"
    )

    member_id = ci.get_id(IdentityPoolId=pool_id, Logins={login_key: id_token})["IdentityId"]
    assert re.fullmatch(_ID_FORM, member_id) and member_id != guest_id, (
        f"the member login was given IdentityId {member_id!r}, expected a new identity"
    )

    got = _refused(lambda: ci.get_open_id_token(IdentityId=member_id))
    assert got == ("NotAuthorizedException", f"Access to Identity '{member_id}' is forbidden."), (
        f"GetOpenIdToken without Logins for an authenticated identity answered {got!r}"
    )

    held = ci.describe_identity(IdentityId=member_id).get("Logins", [])
    assert held == [login_key], f"after the refusal the identity holds {len(held)} provider(s)"

    with_login = ci.get_open_id_token(IdentityId=member_id, Logins={login_key: id_token})
    assert with_login["IdentityId"] == member_id, "the identity's own login issued for another"
    member_claims = _claims(with_login["Token"])
    assert member_claims["sub"] == member_id, "the authenticated token names another subject"
    assert "authenticated" in member_claims["amr"] and login_key in member_claims["amr"], (
        f"the authenticated token carries amr {member_claims['amr']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
