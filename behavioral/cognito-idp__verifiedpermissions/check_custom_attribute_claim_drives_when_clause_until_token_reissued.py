"""custom-attribute-claim-drives-when-clause-until-token-reissued."""
from __future__ import annotations

import base64
import json
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "custom-attribute-claim-drives-when-clause-until-token-reissued"
GROUP = "token-authorization"
SERVICES = ["cognito-idp", "verifiedpermissions"]

_GUEST = "Hotel::Guest"
_ENTER = {"actionType": "Hotel::Action", "actionId": "enterLounge"}
_LOUNGE = {"entityType": "Hotel::Lounge", "entityId": "rooftop"}
_CLAIM = "custom:tier"


def _payload(token):
    part = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))


def _when_ready(call, budget_s=60.0):
    """``call()``, retried only while a new policy store is not yet visible to its own calls."""
    stop = time.monotonic() + budget_s
    while True:
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or (
                    time.monotonic() > stop):
                raise
            time.sleep(2.0)


def _verdict(avp, store_id, token):
    return _when_ready(lambda: avp.is_authorized_with_token(
        policyStoreId=store_id, identityToken=token, action=_ENTER, resource=_LOUNGE))


def _settle_on(avp, store_id, token, want, budget_s=60.0):
    """The answer for ``token`` once it is ``want``; a new policy is visible eventually."""
    stop = time.monotonic() + budget_s
    while True:
        answer = _verdict(avp, store_id, token)
        if answer["decision"] == want:
            return answer
        if time.monotonic() > stop:
            raise AssertionError(f"decision stayed {answer['decision']!r}, wanted {want!r}")
        time.sleep(2.0)


def _sign_in(idp, pool_id, app, user, word):
    return idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=app, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": user, "PASSWORD": word},
    )["AuthenticationResult"]["IdToken"]


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "concern:e2e", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A Cedar when clause reads a custom user-pool attribute from the ID token's claims: only the
    matching value is ALLOWed, and after the attribute changes only a reissued token carries the
    new decision while the earlier token keeps the old one.

    Reference: https://docs.aws.amazon.com/verifiedpermissions/latest/userguide/cognito-map-token-to-schema.html
    """
    idp = ctx.client("cognito-idp")
    avp = ctx.client("verifiedpermissions")

    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-tierclaim-"),
        DeletionProtection="INACTIVE",
        Schema=[{"Name": "tier", "AttributeDataType": "String", "Mutable": True,
                 "StringAttributeConstraints": {"MinLength": "1", "MaxLength": "16"}}],
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(lambda: idp.delete_user_pool(UserPoolId=pool_id))
    app = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name("sim2real-xsvc-tierclaim-app-"),
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=app))

    words = {}
    for user, tier in (("gwen", "gold"), ("hugo", "silver")):
        words[user] = "Tr9@" + secrets.token_hex(12)
        idp.admin_create_user(
            UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS",
            UserAttributes=[{"Name": _CLAIM, "Value": tier}],
        )
        ctx.on_cleanup(lambda u=user: idp.admin_delete_user(UserPoolId=pool_id, Username=u))
        idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=words[user],
                                    Permanent=True)
    gold_token = _sign_in(idp, pool_id, app, "gwen", words["gwen"])
    silver_token = _sign_in(idp, pool_id, app, "hugo", words["hugo"])
    assert _payload(silver_token).get(_CLAIM) == "silver", (
        f"hugo's ID token carries {_CLAIM}={_payload(silver_token).get(_CLAIM)!r}"
    )

    store_id = avp.create_policy_store(
        validationSettings={"mode": "OFF"},
        description=ctx.unique_name("sim2real-xsvc-tierclaim-store-"),
        deletionProtection="DISABLED",
        tags={"sim2real": CHECK},
    )["policyStoreId"]
    ctx.on_cleanup(lambda: avp.delete_policy_store(policyStoreId=store_id))
    source_id = _when_ready(lambda: avp.create_identity_source(
        policyStoreId=store_id,
        principalEntityType=_GUEST,
        configuration={"cognitoUserPoolConfiguration": {
            "userPoolArn": pool["Arn"], "clientIds": [app]}},
    ))["identitySourceId"]
    ctx.on_cleanup(lambda: avp.delete_identity_source(
        policyStoreId=store_id, identitySourceId=source_id))

    statement = (
        f'permit(principal, action == {_ENTER["actionType"]}::"{_ENTER["actionId"]}", resource) '
        f'when {{ principal has "{_CLAIM}" && principal["{_CLAIM}"] == "gold" }};'
    )
    policy_id = _when_ready(lambda: avp.create_policy(
        policyStoreId=store_id, definition={"static": {"statement": statement}}))["policyId"]
    ctx.on_cleanup(lambda: avp.delete_policy(policyStoreId=store_id, policyId=policy_id))

    gold = _settle_on(avp, store_id, gold_token, "ALLOW")
    assert [p["policyId"] for p in gold["determiningPolicies"]] == [policy_id], (
        f"the gold guest's ALLOW cited {gold['determiningPolicies']!r}"
    )
    silver = _verdict(avp, store_id, silver_token)
    assert silver["decision"] == "DENY", f"the silver guest got {silver['decision']!r}"
    assert silver["determiningPolicies"] == [] and silver["errors"] == [], (
        f"the silver DENY cited {silver['determiningPolicies']!r} with errors {silver['errors']!r}"
    )

    idp.admin_update_user_attributes(
        UserPoolId=pool_id, Username="hugo", UserAttributes=[{"Name": _CLAIM, "Value": "gold"}])
    stored = {a["Name"]: a["Value"] for a in
              idp.admin_get_user(UserPoolId=pool_id, Username="hugo")["UserAttributes"]}
    assert stored.get(_CLAIM) == "gold", f"hugo's stored {_CLAIM} is {stored.get(_CLAIM)!r}"

    reissued = _sign_in(idp, pool_id, app, "hugo", words["hugo"])
    assert _payload(reissued).get(_CLAIM) == "gold", (
        f"the reissued ID token carries {_CLAIM}={_payload(reissued).get(_CLAIM)!r}"
    )
    upgraded = _verdict(avp, store_id, reissued)
    assert upgraded["decision"] == "ALLOW", (
        f"hugo's reissued gold token got {upgraded['decision']!r}"
    )
    stale = _verdict(avp, store_id, silver_token)
    assert stale["decision"] == "DENY", (
        f"hugo's earlier silver token got {stale['decision']!r} after the attribute changed"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
