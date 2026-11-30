"""identity-source-without-client-ids-admits-every-pool-client."""
from __future__ import annotations

import base64
import json
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "identity-source-without-client-ids-admits-every-pool-client"
GROUP = "token-authorization"
SERVICES = ["cognito-idp", "verifiedpermissions"]

_READER = "Wiki::Reader"
_READ = {"actionType": "Wiki::Action", "actionId": "readPage"}
_PAGE = {"entityType": "Wiki::Page", "entityId": "home"}


def _aud(token):
    """The ``aud`` claim of an ID token."""
    body = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))["aud"]


def _store_ready(call, budget_s=60.0):
    """``call()``; retried only while a fresh policy store still answers not found."""
    stop = time.monotonic() + budget_s
    while True:
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or (
                    time.monotonic() > stop):
                raise
            time.sleep(2.0)


def _ask(avp, store_id, token):
    return _store_ready(lambda: avp.is_authorized_with_token(
        policyStoreId=store_id, identityToken=token, action=_READ, resource=_PAGE))


def _allowed(avp, store_id, token, budget_s=60.0):
    """The answer once ``token`` is ALLOWed; policy and identity-source writes settle eventually."""
    stop = time.monotonic() + budget_s
    last = None
    while True:
        try:
            last = _ask(avp, store_id, token)
            if last["decision"] == "ALLOW":
                return last
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException":
                raise
            last = exc.response["Error"]
        if time.monotonic() > stop:
            raise AssertionError(f"the token was never ALLOWed; last answer {last!r}")
        time.sleep(2.0)


def _refusal_after_update(avp, store_id, token, budget_s=60.0):
    """(code, message) once ``token`` is refused; an identity-source update settles eventually."""
    stop = time.monotonic() + budget_s
    while True:
        try:
            answer = _ask(avp, store_id, token)
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        if time.monotonic() > stop:
            answer.pop("ResponseMetadata", None)
            raise AssertionError(f"the token was still accepted after the update: {answer!r}")
        time.sleep(2.0)


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "concern:e2e",
      "concern:representation", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A Cognito identity source created with only a userPoolArn stores an empty clientIds list
    and accepts ID tokens from every app client of the pool as one principal; listing one client
    later refuses the other client's same token.

    Reference: https://docs.aws.amazon.com/verifiedpermissions/latest/apireference/API_CognitoUserPoolConfiguration.html
    """
    idp = ctx.client("cognito-idp")
    avp = ctx.client("verifiedpermissions")

    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-noclients-"),
        DeletionProtection="INACTIVE",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(lambda: idp.delete_user_pool(UserPoolId=pool_id))

    apps = []
    for label in ("web", "mobile"):
        cid = idp.create_user_pool_client(
            UserPoolId=pool_id,
            ClientName=ctx.unique_name(f"sim2real-xsvc-noclients-{label}-"),
            ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
        )["UserPoolClient"]["ClientId"]
        ctx.on_cleanup(lambda c=cid: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=c))
        apps.append(cid)
    web, mobile = apps

    phrase = "Wm2&" + secrets.token_hex(12)
    idp.admin_create_user(UserPoolId=pool_id, Username="farah", MessageAction="SUPPRESS")
    ctx.on_cleanup(lambda: idp.admin_delete_user(UserPoolId=pool_id, Username="farah"))
    idp.admin_set_user_password(UserPoolId=pool_id, Username="farah", Password=phrase,
                                Permanent=True)
    sub = next(a["Value"] for a in idp.admin_get_user(UserPoolId=pool_id, Username="farah")
               ["UserAttributes"] if a["Name"] == "sub")
    tokens = {}
    for cid in apps:
        tokens[cid] = idp.admin_initiate_auth(
            UserPoolId=pool_id, ClientId=cid, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": "farah", "PASSWORD": phrase},
        )["AuthenticationResult"]["IdToken"]
        assert _aud(tokens[cid]) == cid, "an ID token's aud is not the client that issued it"

    store_id = avp.create_policy_store(
        validationSettings={"mode": "OFF"},
        description=ctx.unique_name("sim2real-xsvc-noclients-store-"),
        deletionProtection="DISABLED",
        tags={"sim2real": CHECK},
    )["policyStoreId"]
    ctx.on_cleanup(lambda: avp.delete_policy_store(policyStoreId=store_id))

    source_id = _store_ready(lambda: avp.create_identity_source(
        policyStoreId=store_id,
        principalEntityType=_READER,
        configuration={"cognitoUserPoolConfiguration": {"userPoolArn": pool["Arn"]}},
    ))["identitySourceId"]
    ctx.on_cleanup(lambda: avp.delete_identity_source(
        policyStoreId=store_id, identitySourceId=source_id))

    stored = avp.get_identity_source(policyStoreId=store_id, identitySourceId=source_id)
    cognito_cfg = stored["configuration"]["cognitoUserPoolConfiguration"]
    assert cognito_cfg["userPoolArn"] == pool["Arn"], "the stored userPoolArn is not the pool's"
    assert cognito_cfg["clientIds"] == [], (
        f"an identity source created without clientIds stored {cognito_cfg['clientIds']!r}"
    )

    action_ref = f'{_READ["actionType"]}::"{_READ["actionId"]}"'
    policy_id = _store_ready(lambda: avp.create_policy(policyStoreId=store_id, definition={
        "static": {"statement": f"permit(principal, action == {action_ref}, resource);"}}
    ))["policyId"]
    ctx.on_cleanup(lambda: avp.delete_policy(policyStoreId=store_id, policyId=policy_id))

    principal = {"entityType": _READER, "entityId": f"{pool_id}|{sub}"}
    for cid in apps:
        answer = _allowed(avp, store_id, tokens[cid])
        assert answer["principal"] == principal, (
            f"a token from one of the pool's clients mapped to {answer['principal']!r}"
        )

    avp.update_identity_source(
        policyStoreId=store_id,
        identitySourceId=source_id,
        principalEntityType=_READER,
        updateConfiguration={"cognitoUserPoolConfiguration": {
            "userPoolArn": pool["Arn"], "clientIds": [web]}},
    )
    narrowed = avp.get_identity_source(policyStoreId=store_id, identitySourceId=source_id)
    listed = narrowed["configuration"]["cognitoUserPoolConfiguration"]["clientIds"]
    assert listed == [web], f"after the update clientIds read back as a list of {len(listed)}"

    refused = _refusal_after_update(avp, store_id, tokens[mobile])
    assert refused == ("ValidationException", "Token audience claim contains no valid audience"), (
        f"the unlisted client's token answered {refused!r}"
    )
    still = _ask(avp, store_id, tokens[web])
    assert still["decision"] == "ALLOW" and still["principal"] == principal, (
        f"the listed client's token got {still['decision']!r} as {still.get('principal')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
