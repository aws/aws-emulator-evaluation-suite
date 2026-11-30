"""access-token-field-holding-an-id-token-rejected."""
from __future__ import annotations

import base64
import json
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "access-token-field-holding-an-id-token-rejected"
GROUP = "cognito-token-authorization"
SERVICES = ["cognito-idp", "verifiedpermissions"]

_MEMBER_TYPE = "Ledger::Member"
_APPROVE = {"actionType": "Ledger::Action", "actionId": "approve"}
_VOID = {"actionType": "Ledger::Action", "actionId": "void"}
_INVOICE = {"entityType": "Ledger::Invoice", "entityId": "inv-0042"}
_OTHER_INVOICE = {"entityType": "Ledger::Invoice", "entityId": "inv-0043"}


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """IsAuthorizedWithToken refuses an ID token passed as `accessToken` (its token_use is not
    access); the user's access token with the same action and resource objects is ALLOWed, and
    changing the actionId or the resource entityId alone turns the decision to DENY.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/amazon-cognito-authorization-with-avp.html
    """
    idp = ctx.client("cognito-idp")
    avp = ctx.client("verifiedpermissions")

    pool_id, pool_arn = _new_pool(ctx, idp, "access")
    client_id = _new_client(idp, pool_id)
    password = "Pw-" + secrets.token_urlsafe(18) + "9a"
    sub = _new_member(idp, pool_id, "ledger-approver", password)
    tokens = _sign_in(idp, pool_id, client_id, "ledger-approver", password)
    access, id_token = tokens["AccessToken"], tokens["IdToken"]
    assert _payload(access)["token_use"] == "access", f"access token claims {_payload(access)!r}"
    assert _payload(id_token)["token_use"] == "id", f"ID token claims {_payload(id_token)!r}"

    store_id = _new_store(ctx, avp)
    source_id = _settled(lambda: avp.create_identity_source(
        policyStoreId=store_id, principalEntityType=_MEMBER_TYPE,
        configuration=_cognito_config(pool_arn, client_id)))["identitySourceId"]
    ctx.on_cleanup(_teardown(lambda: avp.delete_identity_source(
        policyStoreId=store_id, identitySourceId=source_id), "ResourceNotFoundException"))
    policy_id = _settled(lambda: avp.create_policy(policyStoreId=store_id, definition={"static": {
        "description": "sim2real approve one invoice",
        "statement": ('permit(principal, action == Ledger::Action::"approve", '
                      'resource == Ledger::Invoice::"inv-0042");'),
    }}))["policyId"]

    allowed = _ask_until(avp, store_id, "ALLOW", _APPROVE, _INVOICE, accessToken=access)
    assert [p["policyId"] for p in allowed["determiningPolicies"]] == [policy_id], (
        f"the access token was allowed by {allowed['determiningPolicies']!r}"
    )
    assert allowed["principal"] == {"entityType": _MEMBER_TYPE, "entityId": f"{pool_id}|{sub}"}, (
        f"the access token mapped to {allowed['principal']!r}"
    )
    for action, resource in ((_VOID, _INVOICE), (_APPROVE, _OTHER_INVOICE)):
        other = _ask(avp, store_id, action, resource, accessToken=access)
        assert other["decision"] == "DENY" and other["determiningPolicies"] == [], (
            f"{action['actionId']} on {resource['entityId']} got {other!r}, expected DENY"
        )

    refused = _refusal(lambda: _ask(avp, store_id, _APPROVE, _INVOICE, accessToken=id_token))
    assert refused == ("ValidationException",
                       "Expected AccessToken in the AccessToken parameter but received IdentityToken"), (
        f"an ID token in the accessToken field got {refused!r}"
    )
    as_identity = _ask(avp, store_id, _APPROVE, _INVOICE, identityToken=id_token)
    assert as_identity["decision"] == "ALLOW", (
        f"the same ID token in the identityToken field got {as_identity!r}"
    )
    again = _ask(avp, store_id, _APPROVE, _INVOICE, accessToken=access)
    assert again["decision"] == "ALLOW", f"the access token after the refusal got {again!r}"


def _ask(avp, store_id: str, action: dict, resource: dict, **token) -> dict:
    return _settled(lambda: avp.is_authorized_with_token(
        policyStoreId=store_id, action=action, resource=resource, **token))


def _ask_until(avp, store_id: str, want: str, action: dict, resource: dict,
               budget_s: float = 60.0, **token) -> dict:
    """Poll the decision until it is ``want``: a new policy is eventually consistent."""
    deadline = time.monotonic() + budget_s
    while True:
        last = _ask(avp, store_id, action, resource, **token)
        if last["decision"] == want:
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"decision never became {want}; last answer {last!r}")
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
