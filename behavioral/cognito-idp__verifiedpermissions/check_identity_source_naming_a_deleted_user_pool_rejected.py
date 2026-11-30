"""identity-source-naming-a-deleted-user-pool-rejected."""
from __future__ import annotations

import base64
import json
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "identity-source-naming-a-deleted-user-pool-rejected"
GROUP = "cognito-identity-source"
SERVICES = ["cognito-idp", "verifiedpermissions"]

_MEMBER_TYPE = "Ledger::Member"
_OPEN = {"actionType": "Ledger::Action", "actionId": "open"}
_FOLDER = {"entityType": "Ledger::Folder", "entityId": "q3-close"}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """CreateIdentitySource refuses a cognitoUserPoolConfiguration whose userPoolArn names a deleted
    pool and stores nothing; the same call naming a live pool is stored with the pool's token
    issuer, and that pool's ID tokens then authorize as `<poolId>|<sub>`.

    Reference: https://docs.aws.amazon.com/verifiedpermissions/latest/apireference/API_CreateIdentitySource.html
    """
    idp = ctx.client("cognito-idp")
    avp = ctx.client("verifiedpermissions")

    live_id, live_arn = _new_pool(ctx, idp, "live")
    client_id = _new_client(idp, live_id)
    password = "Pw-" + secrets.token_urlsafe(18) + "9a"
    sub = _new_member(idp, live_id, "ledger-clerk", password)

    gone_id, gone_arn = _new_pool(ctx, idp, "gone")
    idp.delete_user_pool(UserPoolId=gone_id)
    gone = _refusal(lambda: idp.describe_user_pool(UserPoolId=gone_id))
    assert gone == ("ResourceNotFoundException", f"User pool {gone_id} does not exist."), (
        f"the deleted pool still answers DescribeUserPool: {gone!r}"
    )

    store_id = _new_store(ctx, avp)
    refused = _refusal(lambda: _settled(lambda: avp.create_identity_source(
        policyStoreId=store_id, principalEntityType=_MEMBER_TYPE,
        configuration=_cognito_config(gone_arn, client_id))))
    assert refused == ("ValidationException", f"User pool {gone_id} does not exist."), (
        f"an identity source for a deleted user pool got {refused!r}"
    )
    stored = avp.list_identity_sources(policyStoreId=store_id)["identitySources"]
    assert stored == [], f"the refused call left identity sources behind: {stored!r}"

    source_id = _settled(lambda: avp.create_identity_source(
        policyStoreId=store_id, principalEntityType=_MEMBER_TYPE,
        configuration=_cognito_config(live_arn, client_id)))["identitySourceId"]
    ctx.on_cleanup(_teardown(lambda: avp.delete_identity_source(
        policyStoreId=store_id, identitySourceId=source_id), "ResourceNotFoundException"))

    tokens = _sign_in(idp, live_id, client_id, "ledger-clerk", password)
    issuer = _payload(tokens["IdToken"])["iss"]
    got = avp.get_identity_source(policyStoreId=store_id, identitySourceId=source_id)
    cognito = got["configuration"]["cognitoUserPoolConfiguration"]
    assert cognito["userPoolArn"] == live_arn, f"stored userPoolArn is {cognito['userPoolArn']!r}"
    assert cognito["clientIds"] == [client_id], f"stored clientIds are {cognito['clientIds']!r}"
    assert cognito["issuer"] == issuer, (
        f"stored issuer {cognito['issuer']!r} differs from the ID token's iss {issuer!r}"
    )
    assert got["principalEntityType"] == _MEMBER_TYPE, (
        f"principalEntityType came back as {got['principalEntityType']!r}"
    )

    avp.create_policy(policyStoreId=store_id, definition={"static": {
        "description": "sim2real open on any folder",
        "statement": 'permit(principal, action == Ledger::Action::"open", resource);',
    }})
    decision = _decision_until(avp, store_id, "ALLOW", identityToken=tokens["IdToken"])
    assert decision["principal"] == {"entityType": _MEMBER_TYPE, "entityId": f"{live_id}|{sub}"}, (
        f"the live pool's token mapped to principal {decision['principal']!r}"
    )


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


def _refusal(call) -> tuple[str, str]:
    """The (code, message) ``call`` is refused with; a success raises naming what came back."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
