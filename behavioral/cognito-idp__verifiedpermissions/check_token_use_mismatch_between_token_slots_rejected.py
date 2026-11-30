"""token-use-mismatch-between-token-slots-rejected."""
from __future__ import annotations

import base64
import json
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "token-use-mismatch-between-token-slots-rejected"
GROUP = "token-authorization"
SERVICES = ["cognito-idp", "verifiedpermissions"]

_USER_TYPE = "Shop::Customer"
_TEAM_TYPE = "Shop::Team"
_VIEW = {"actionType": "Shop::Action", "actionId": "viewOrder"}
_ORDER = {"entityType": "Shop::Order", "entityId": "order-17"}


def _jwt_body(token):
    """The decoded JSON payload of a compact JWT."""
    segments = token.split(".")
    assert len(segments) == 3, f"expected a three-segment JWT, got {len(segments)} segments"
    pad = "=" * (-len(segments[1]) % 4)
    return json.loads(base64.urlsafe_b64decode(segments[1] + pad))


def _while_store_settles(call, budget_s=60.0):
    """Run ``call``; a fresh policy store answers ResourceNotFoundException for a few seconds."""
    stop = time.monotonic() + budget_s
    while True:
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            if time.monotonic() > stop:
                raise
            time.sleep(2.0)


def _until_decision(avp, store_id, want, budget_s=60.0, **token):
    """IsAuthorizedWithToken until it returns ``want``; a new policy is eventually consistent."""
    stop = time.monotonic() + budget_s
    while True:
        answer = _while_store_settles(lambda: avp.is_authorized_with_token(
            policyStoreId=store_id, action=_VIEW, resource=_ORDER, **token))
        if answer["decision"] == want:
            return answer
        if time.monotonic() > stop:
            raise AssertionError(f"decision stayed {answer['decision']!r}, wanted {want!r}")
        time.sleep(2.0)


def _refused(call):
    """(code, message) of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"the token in the wrong slot was accepted: {answer!r}")


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """IsAuthorizedWithToken takes a token only in the slot its token_use claim names: an ID token
    sent as accessToken and an access token sent as identityToken are each refused, while the
    same two tokens in their own slots are ALLOWed as the same principal.

    Reference: https://docs.aws.amazon.com/verifiedpermissions/latest/apireference/API_IsAuthorizedWithToken.html
    """
    idp = ctx.client("cognito-idp")
    avp = ctx.client("verifiedpermissions")

    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-tokuse-"),
        DeletionProtection="INACTIVE",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]
    pool_id, pool_arn = pool["Id"], pool["Arn"]
    ctx.on_cleanup(lambda: idp.delete_user_pool(UserPoolId=pool_id))

    app = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name("sim2real-xsvc-tokuse-app-"),
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=app))

    secret = "Zq7#" + secrets.token_hex(12)
    idp.admin_create_user(UserPoolId=pool_id, Username="carol", MessageAction="SUPPRESS")
    ctx.on_cleanup(lambda: idp.admin_delete_user(UserPoolId=pool_id, Username="carol"))
    idp.admin_set_user_password(UserPoolId=pool_id, Username="carol", Password=secret,
                                Permanent=True)
    issued = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=app, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": "carol", "PASSWORD": secret},
    )["AuthenticationResult"]
    id_token, access_token = issued["IdToken"], issued["AccessToken"]
    id_claims, access_claims = _jwt_body(id_token), _jwt_body(access_token)
    assert id_claims["token_use"] == "id", f"ID token token_use is {id_claims['token_use']!r}"
    assert access_claims["token_use"] == "access", (
        f"access token token_use is {access_claims['token_use']!r}"
    )
    assert id_claims["sub"] == access_claims["sub"], "the two tokens name different subjects"

    store_id = avp.create_policy_store(
        validationSettings={"mode": "OFF"},
        description=ctx.unique_name("sim2real-xsvc-tokuse-store-"),
        deletionProtection="DISABLED",
        tags={"sim2real": CHECK},
    )["policyStoreId"]
    ctx.on_cleanup(lambda: avp.delete_policy_store(policyStoreId=store_id))

    source_id = _while_store_settles(lambda: avp.create_identity_source(
        policyStoreId=store_id,
        principalEntityType=_USER_TYPE,
        configuration={"cognitoUserPoolConfiguration": {
            "userPoolArn": pool_arn,
            "clientIds": [app],
            "groupConfiguration": {"groupEntityType": _TEAM_TYPE},
        }},
    ))["identitySourceId"]
    ctx.on_cleanup(lambda: avp.delete_identity_source(
        policyStoreId=store_id, identitySourceId=source_id))

    rule = (f'permit(principal, action == {_VIEW["actionType"]}::"{_VIEW["actionId"]}", '
            f'resource == {_ORDER["entityType"]}::"{_ORDER["entityId"]}");')
    policy_id = _while_store_settles(lambda: avp.create_policy(
        policyStoreId=store_id, definition={"static": {"statement": rule}}))["policyId"]
    ctx.on_cleanup(lambda: avp.delete_policy(policyStoreId=store_id, policyId=policy_id))

    expected_principal = {"entityType": _USER_TYPE, "entityId": f"{pool_id}|{id_claims['sub']}"}
    by_id = _until_decision(avp, store_id, "ALLOW", identityToken=id_token)
    assert by_id["principal"] == expected_principal, (
        f"ID token in identityToken mapped to {by_id['principal']!r}"
    )
    assert [p["policyId"] for p in by_id["determiningPolicies"]] == [policy_id], (
        f"ID token ALLOW cited {by_id['determiningPolicies']!r}"
    )
    by_access = _until_decision(avp, store_id, "ALLOW", accessToken=access_token)
    assert by_access["principal"] == expected_principal, (
        f"access token in accessToken mapped to {by_access['principal']!r}"
    )

    swapped_id = _refused(lambda: avp.is_authorized_with_token(
        policyStoreId=store_id, accessToken=id_token, action=_VIEW, resource=_ORDER))
    assert swapped_id == (
        "ValidationException",
        "Expected AccessToken in the AccessToken parameter but received IdentityToken",
    ), (
        f"an ID token sent as accessToken answered {swapped_id!r}"
    )
    swapped_access = _refused(lambda: avp.is_authorized_with_token(
        policyStoreId=store_id, identityToken=access_token, action=_VIEW, resource=_ORDER))
    assert swapped_access == (
        "ValidationException",
        "Expected IdentityToken in the IdentityToken parameter but received AccessToken",
    ), (
        f"an access token sent as identityToken answered {swapped_access!r}"
    )

    again = _until_decision(avp, store_id, "ALLOW", identityToken=id_token)
    assert again["principal"] == expected_principal, (
        f"after the refusals the ID token mapped to {again['principal']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
