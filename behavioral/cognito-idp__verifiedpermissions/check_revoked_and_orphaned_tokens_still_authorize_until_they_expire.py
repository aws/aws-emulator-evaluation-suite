"""revoked-and-orphaned-tokens-still-authorize-until-they-expire."""
from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "revoked-and-orphaned-tokens-still-authorize-until-they-expire"
GROUP = "cognito-token-authorization"
SERVICES = ["cognito-idp", "verifiedpermissions"]

_MEMBER_TYPE = "Ledger::Member"
_OPEN = {"actionType": "Ledger::Action", "actionId": "open"}
_PURGE = {"actionType": "Ledger::Action", "actionId": "purge"}
_FOLDER = {"entityType": "Ledger::Folder", "entityId": "q3-close"}


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Verified Permissions checks neither revocation nor user existence: an access token Cognito
    refuses after RevokeToken, and an ID token of a user AdminDeleteUser removed, still ALLOW as
    the same `<poolId>|<sub>` principal, while an action no policy permits stays DENY.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/amazon-cognito-authorization-with-avp.html
    """
    idp = ctx.client("cognito-idp")
    avp = ctx.client("verifiedpermissions")

    pool_id, pool_arn = _new_pool(ctx, idp, "revoke")
    client_id = _new_client(idp, pool_id)
    password = "Pw-" + secrets.token_urlsafe(18) + "9a"
    clerk_sub = _new_member(idp, pool_id, "ledger-clerk", password)
    leaver_sub = _new_member(idp, pool_id, "ledger-leaver", password)
    clerk = _sign_in(idp, pool_id, client_id, "ledger-clerk", password)
    leaver = _sign_in(idp, pool_id, client_id, "ledger-leaver", password)

    store_id = _new_store(ctx, avp)
    source_id = _settled(lambda: avp.create_identity_source(
        policyStoreId=store_id, principalEntityType=_MEMBER_TYPE,
        configuration=_cognito_config(pool_arn, client_id)))["identitySourceId"]
    ctx.on_cleanup(_teardown(lambda: avp.delete_identity_source(
        policyStoreId=store_id, identitySourceId=source_id), "ResourceNotFoundException"))
    _settled(lambda: avp.create_policy(policyStoreId=store_id, definition={"static": {
        "description": "sim2real open on any folder",
        "statement": 'permit(principal, action == Ledger::Action::"open", resource);',
    }}))

    _until_allowed(avp, store_id, accessToken=clerk["AccessToken"])
    _until_allowed(avp, store_id, identityToken=leaver["IdToken"])
    me = idp.get_user(AccessToken=clerk["AccessToken"])
    assert me["Username"] == "ledger-clerk", f"GetUser before revocation answered {me['Username']!r}"

    idp.revoke_token(Token=clerk["RefreshToken"], ClientId=client_id)
    revoked = _refused_within(lambda: idp.get_user(AccessToken=clerk["AccessToken"]))
    assert revoked == ("NotAuthorizedException", "Access Token has been revoked"), (
        f"Cognito answered the revoked access token with {revoked!r}"
    )

    idp.admin_delete_user(UserPoolId=pool_id, Username="ledger-leaver")
    missing = _refused_within(lambda: idp.admin_get_user(UserPoolId=pool_id,
                                                         Username="ledger-leaver"))
    assert missing == ("UserNotFoundException", "User does not exist."), (
        f"the deleted user still resolves: {missing!r}"
    )

    for _ in range(3):
        still = _ask(avp, store_id, _OPEN, accessToken=clerk["AccessToken"])
        assert still["decision"] == "ALLOW", f"the revoked access token got {still!r}"
        assert still["principal"]["entityId"] == f"{pool_id}|{clerk_sub}", (
            f"the revoked access token mapped to {still['principal']!r}"
        )
        orphan = _ask(avp, store_id, _OPEN, identityToken=leaver["IdToken"])
        assert orphan["decision"] == "ALLOW", f"the deleted user's ID token got {orphan!r}"
        assert orphan["principal"]["entityId"] == f"{pool_id}|{leaver_sub}", (
            f"the deleted user's token mapped to {orphan['principal']!r}"
        )
    unpermitted = _ask(avp, store_id, _PURGE, accessToken=clerk["AccessToken"])
    assert unpermitted["decision"] == "DENY" and unpermitted["determiningPolicies"] == [], (
        f"an action no policy permits got {unpermitted!r}"
    )


def _ask(avp, store_id: str, action: dict, **token) -> dict:
    return _settled(lambda: avp.is_authorized_with_token(
        policyStoreId=store_id, action=action, resource=_FOLDER, **token))


def _until_allowed(avp, store_id: str, budget_s: float = 60.0, **token) -> dict:
    """Poll until the token is ALLOWed: a new policy is eventually consistent."""
    deadline = time.monotonic() + budget_s
    while True:
        last = _ask(avp, store_id, _OPEN, **token)
        if last["decision"] == "ALLOW":
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"the token was never allowed; last answer {last!r}")
        time.sleep(2.0)


def _refused_within(call, budget_s: float = 30.0) -> tuple[str, str]:
    """Poll ``call`` until Cognito refuses it; return (code, message)."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            result = call()
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        if time.monotonic() > deadline:
            raise AssertionError(f"still accepted after {budget_s} s: {result!r}")
        time.sleep(1.0)


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo`` and raises on every failure but the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _new_pool(ctx, idp, label: str) -> tuple[str, str]:
    pool = idp.create_user_pool(
        PoolName=ctx.unique_name(f"sim2real-xsvc-{label}-"),
        UserPoolTags={"sim2real": CHECK},
        Policies={"PasswordPolicy": {"MinimumLength": 12, "RequireUppercase": False,
                                     "RequireLowercase": True, "RequireNumbers": True,
                                     "RequireSymbols": False}},
    )["UserPool"]
    ctx.on_cleanup(_teardown(lambda pid=pool["Id"]: idp.delete_user_pool(UserPoolId=pid),
                             "ResourceNotFoundException"))
    return pool["Id"], pool["Arn"]


def _new_client(idp, pool_id: str) -> str:
    return idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="sim2real-ledger-app", GenerateSecret=False,
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
        EnableTokenRevocation=True,
    )["UserPoolClient"]["ClientId"]


def _new_member(idp, pool_id: str, username: str, password: str) -> str:
    """Create a confirmed user with a permanent password; return its `sub`."""
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=password,
                                Permanent=True)
    attrs = idp.admin_get_user(UserPoolId=pool_id, Username=username)["UserAttributes"]
    return next(a["Value"] for a in attrs if a["Name"] == "sub")


def _sign_in(idp, pool_id: str, client_id: str, username: str, password: str) -> dict:
    out = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": password},
    )
    assert "AuthenticationResult" in out, f"sign-in returned a challenge instead: {out.get('ChallengeName')!r}"
    return out["AuthenticationResult"]


def _new_store(ctx, avp) -> str:
    store_id = avp.create_policy_store(
        validationSettings={"mode": "OFF"}, description=ctx.unique_name("sim2real-xsvc-store-"),
        tags={"sim2real": CHECK},
    )["policyStoreId"]
    ctx.on_cleanup(_teardown(lambda: avp.delete_policy_store(policyStoreId=store_id),
                             "ResourceNotFoundException"))
    return store_id


def _cognito_config(pool_arn: str, client_id: str) -> dict:
    return {"cognitoUserPoolConfiguration": {"userPoolArn": pool_arn, "clientIds": [client_id]}}


def _settled(call, attempts: int = 8):
    """Run ``call``, waiting out the not-found a policy store answers just after it is created."""
    for attempt in range(attempts):
        try:
            return call()
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ResourceNotFoundException" or attempt == attempts - 1:
                raise
            time.sleep(min(2.0, 0.5 * 2 ** attempt))
    raise AssertionError("unreachable")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
