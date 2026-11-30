"""cedar-principal-named-by-pool-and-sub-permits-only-that-user."""
from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cedar-principal-named-by-pool-and-sub-permits-only-that-user"
GROUP = "cognito-token-authorization"
SERVICES = ["cognito-idp", "verifiedpermissions"]

_MEMBER_TYPE = "Ledger::Member"
_OPEN = {"actionType": "Ledger::Action", "actionId": "open"}
_FOLDER = {"entityType": "Ledger::Folder", "entityId": "q3-close"}


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Cedar policy whose principal is `Ledger::Member::"<poolId>|<sub>"` matches exactly that
    Cognito user's token; a policy naming the bare sub matches an entity with that literal id but
    not the user's token until the same user is named in the `<poolId>|<sub>` form.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/amazon-cognito-authorization-with-avp.html
    """
    idp = ctx.client("cognito-idp")
    avp = ctx.client("verifiedpermissions")

    pool_id, pool_arn = _new_pool(ctx, idp, "named")
    client_id = _new_client(idp, pool_id)
    password = "Pw-" + secrets.token_urlsafe(18) + "9a"
    clerk_sub = _new_member(idp, pool_id, "ledger-clerk", password)
    auditor_sub = _new_member(idp, pool_id, "ledger-auditor", password)
    assert clerk_sub != auditor_sub, "two users were given the same sub"
    clerk = _sign_in(idp, pool_id, client_id, "ledger-clerk", password)["IdToken"]
    auditor = _sign_in(idp, pool_id, client_id, "ledger-auditor", password)["IdToken"]

    store_id = _new_store(ctx, avp)
    source_id = _settled(lambda: avp.create_identity_source(
        policyStoreId=store_id, principalEntityType=_MEMBER_TYPE,
        configuration=_cognito_config(pool_arn, client_id)))["identitySourceId"]
    ctx.on_cleanup(_teardown(lambda: avp.delete_identity_source(
        policyStoreId=store_id, identitySourceId=source_id), "ResourceNotFoundException"))

    bare = _policy(avp, store_id, f'Ledger::Member::"{auditor_sub}"')
    full = _policy(avp, store_id, f'Ledger::Member::"{pool_id}|{clerk_sub}"')

    allowed = _decision_until(avp, store_id, "ALLOW", identityToken=clerk)
    assert [p["policyId"] for p in allowed["determiningPolicies"]] == [full], (
        f"the clerk was allowed by {allowed['determiningPolicies']!r}, expected only the named policy"
    )
    assert allowed["principal"] == {"entityType": _MEMBER_TYPE,
                                    "entityId": f"{pool_id}|{clerk_sub}"}, (
        f"the clerk's token mapped to {allowed['principal']!r}"
    )

    # The bare-sub policy is live: it decides an ALLOW for the entity id it literally names.
    literal = _literal_until_allowed(avp, store_id, auditor_sub)
    assert [p["policyId"] for p in literal["determiningPolicies"]] == [bare], (
        f"the bare entity id was allowed by {literal['determiningPolicies']!r}, expected only {bare!r}"
    )

    # The same live policy does not match the auditor's token, whose principal is pool|sub.
    denied = _settled(lambda: avp.is_authorized_with_token(
        policyStoreId=store_id, action=_OPEN, resource=_FOLDER, identityToken=auditor))
    assert denied["decision"] == "DENY" and denied["determiningPolicies"] == [], (
        f"a policy naming only the sub matched the auditor's token: {denied!r}"
    )
    assert denied["principal"] == {"entityType": _MEMBER_TYPE,
                                   "entityId": f"{pool_id}|{auditor_sub}"}, (
        f"the auditor's token mapped to {denied['principal']!r}"
    )

    named = _policy(avp, store_id, f'Ledger::Member::"{pool_id}|{auditor_sub}"')
    granted = _decision_until(avp, store_id, "ALLOW", identityToken=auditor)
    assert [p["policyId"] for p in granted["determiningPolicies"]] == [named], (
        f"the auditor was allowed by {granted['determiningPolicies']!r}, expected only {named!r}"
    )


def _policy(avp, store_id: str, principal: str) -> str:
    """Store `permit(principal == <principal>, open, any folder)` and return its id."""
    return _settled(lambda: avp.create_policy(policyStoreId=store_id, definition={"static": {
        "description": "sim2real named-principal grant",
        "statement": f'permit(principal == {principal}, action == Ledger::Action::"open", resource);',
    }}))["policyId"]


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


def _literal_until_allowed(avp, store_id: str, entity_id: str, budget_s: float = 60.0) -> dict:
    """Poll IsAuthorized for an explicit `Ledger::Member` entity id until it is ALLOWed."""
    deadline = time.monotonic() + budget_s
    while True:
        last = _settled(lambda: avp.is_authorized(
            policyStoreId=store_id, action=_OPEN, resource=_FOLDER,
            principal={"entityType": _MEMBER_TYPE, "entityId": entity_id}))
        if last["decision"] == "ALLOW":
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"the entity id was never allowed; last answer {last!r}")
        time.sleep(2.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
