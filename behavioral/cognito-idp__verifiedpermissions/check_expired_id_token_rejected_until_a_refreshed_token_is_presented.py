"""expired-id-token-rejected-until-a-refreshed-token-is-presented."""
from __future__ import annotations

import base64
import json
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "expired-id-token-rejected-until-a-refreshed-token-is-presented"
GROUP = "cognito-token-authorization"
SERVICES = ["cognito-idp", "verifiedpermissions"]

_MEMBER_TYPE = "Ledger::Member"
_OPEN = {"actionType": "Ledger::Action", "actionId": "open"}
_FOLDER = {"entityType": "Ledger::Folder", "entityId": "q3-close"}
_ID_TOKEN_MINUTES = 5


# timing:real-time — ttl: 300 s https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_CreateUserPoolClient.html
@tags("axis:rejection", "cap:c4", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """An ID token Verified Permissions ALLOWs before its `exp` is refused once `exp` has passed,
    and a token reissued through REFRESH_TOKEN_AUTH for the same user is ALLOWed again.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/amazon-cognito-authorization-with-avp.html
    """
    idp = ctx.client("cognito-idp")
    avp = ctx.client("verifiedpermissions")

    pool_id, pool_arn = _new_pool(ctx, idp, "expiry")
    client_id = _new_client(idp, pool_id)
    password = "Pw-" + secrets.token_urlsafe(18) + "9a"
    sub = _new_member(idp, pool_id, "ledger-clerk", password)
    first = _sign_in(idp, pool_id, client_id, "ledger-clerk", password)
    claims = _payload(first["IdToken"])
    assert claims["exp"] - claims["iat"] == _ID_TOKEN_MINUTES * 60, (
        f"ID token lifetime is {claims['exp'] - claims['iat']} s, expected {_ID_TOKEN_MINUTES * 60}"
    )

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
    principal = {"entityType": _MEMBER_TYPE, "entityId": f"{pool_id}|{sub}"}
    fresh = _decision_until(avp, store_id, "ALLOW", identityToken=first["IdToken"])
    assert fresh["principal"] == principal, f"the fresh token mapped to {fresh['principal']!r}"

    # Waiting out the token's own lifetime is the behaviour under test.
    while time.time() <= claims["exp"]:
        time.sleep(min(10.0, max(0.5, claims["exp"] - time.time() + 0.5)))
    expired = _refused_by_then(lambda: avp.is_authorized_with_token(
        policyStoreId=store_id, action=_OPEN, resource=_FOLDER, identityToken=first["IdToken"]))
    assert expired == ("ValidationException",
                       "Failed to verify IdentityToken: Jwt decode internal error: ExpiredSignature"), (
        f"the expired ID token got {expired!r}"
    )

    renewed = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="REFRESH_TOKEN_AUTH",
        AuthParameters={"REFRESH_TOKEN": first["RefreshToken"]},
    )["AuthenticationResult"]["IdToken"]
    assert _payload(renewed)["exp"] > claims["exp"], "the refreshed token does not outlive the first"
    again = _decision_until(avp, store_id, "ALLOW", identityToken=renewed)
    assert again["principal"] == principal, f"the refreshed token mapped to {again['principal']!r}"


def _refused_by_then(call, budget_s: float = 120.0) -> tuple[str, str]:
    """Poll ``call`` until it is refused (clocks may differ by a little); return (code, message)."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            result = call()
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        if time.monotonic() > deadline:
            raise AssertionError(f"the token was still accepted {budget_s} s past exp: {result!r}")
        time.sleep(2.0)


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
    """An app client whose ID tokens live for the 5-minute minimum."""
    return idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="sim2real-ledger-app", GenerateSecret=False,
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
        IdTokenValidity=_ID_TOKEN_MINUTES, TokenValidityUnits={"IdToken": "minutes"},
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


def _payload(jwt: str) -> dict:
    body = jwt.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))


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


def _decision_until(avp, store_id: str, want: str, budget_s: float = 60.0, **token) -> dict:
    """Poll IsAuthorizedWithToken until the decision is ``want``; raise with the last answer."""
    deadline = time.monotonic() + budget_s
    while True:
        last = _settled(lambda: avp.is_authorized_with_token(
            policyStoreId=store_id, action=_OPEN, resource=_FOLDER, **token))
        if last["decision"] == want:
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"decision never became {want}; last answer {last!r}")
        time.sleep(2.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
