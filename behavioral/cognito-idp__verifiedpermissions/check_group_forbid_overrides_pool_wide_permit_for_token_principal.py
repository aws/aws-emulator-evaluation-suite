"""group-forbid-overrides-pool-wide-permit-for-token-principal."""
from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "group-forbid-overrides-pool-wide-permit-for-token-principal"
GROUP = "token-authorization"
SERVICES = ["cognito-idp", "verifiedpermissions"]

_MEMBER = "Lab::Member"
_CREW = "Lab::Crew"
_OPEN = {"actionType": "Lab::Action", "actionId": "openLocker"}
_AUDIT = {"actionType": "Lab::Action", "actionId": "auditLocker"}
_LOCKER = {"entityType": "Lab::Locker", "entityId": "locker-4"}
_SUSPENDED = "suspended"


def _settled(call, budget_s=60.0):
    """``call()``, retried while a just-created policy store still reads as not found."""
    stop = time.monotonic() + budget_s
    while True:
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or (
                    time.monotonic() > stop):
                raise
            time.sleep(2.0)


def _unless_gone(undo):
    """A cleanup running ``undo``; only ResourceNotFoundException means it is already gone."""
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    return run_undo


def _decide(avp, store_id, token, action):
    return _settled(lambda: avp.is_authorized_with_token(
        policyStoreId=store_id, identityToken=token, action=action, resource=_LOCKER))


def _await(avp, store_id, token, action, want, budget_s=60.0):
    """The decision once it equals ``want``; policy writes become visible eventually."""
    stop = time.monotonic() + budget_s
    while True:
        answer = _decide(avp, store_id, token, action)
        if answer["decision"] == want:
            return answer
        if time.monotonic() > stop:
            raise AssertionError(
                f"{action['actionId']} stayed {answer['decision']!r} (wanted {want!r}); "
                f"determining {answer['determiningPolicies']!r}"
            )
        time.sleep(2.0)


def _cited(answer):
    return sorted(p["policyId"] for p in answer["determiningPolicies"])


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "concern:e2e", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A token principal is ALLOWed only by a matching permit no forbid matches: a forbid on a
    user-pool group turns a pool-wide permit into DENY for its member alone, an unpermitted action
    is DENY with no determining policy, and deleting the forbid restores ALLOW for the same token.

    Reference: https://docs.aws.amazon.com/verifiedpermissions/latest/userguide/terminology.html
    """
    idp = ctx.client("cognito-idp")
    avp = ctx.client("verifiedpermissions")

    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-forbid-"),
        DeletionProtection="INACTIVE",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(lambda: idp.delete_user_pool(UserPoolId=pool_id))
    app = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name("sim2real-xsvc-forbid-app-"),
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=app))
    idp.create_group(UserPoolId=pool_id, GroupName=_SUSPENDED)
    ctx.on_cleanup(lambda: idp.delete_group(UserPoolId=pool_id, GroupName=_SUSPENDED))

    tokens = {}
    for name in ("dana", "eli"):
        word = "Kp4%" + secrets.token_hex(12)
        idp.admin_create_user(UserPoolId=pool_id, Username=name, MessageAction="SUPPRESS")
        ctx.on_cleanup(lambda n=name: idp.admin_delete_user(UserPoolId=pool_id, Username=n))
        idp.admin_set_user_password(UserPoolId=pool_id, Username=name, Password=word,
                                    Permanent=True)
        if name == "dana":
            idp.admin_add_user_to_group(UserPoolId=pool_id, Username=name,
                                        GroupName=_SUSPENDED)
            ctx.on_cleanup(lambda n=name: idp.admin_remove_user_from_group(
                UserPoolId=pool_id, Username=n, GroupName=_SUSPENDED))
        tokens[name] = idp.admin_initiate_auth(
            UserPoolId=pool_id, ClientId=app, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": name, "PASSWORD": word},
        )["AuthenticationResult"]["IdToken"]

    store_id = avp.create_policy_store(
        validationSettings={"mode": "OFF"},
        description=ctx.unique_name("sim2real-xsvc-forbid-store-"),
        deletionProtection="DISABLED",
        tags={"sim2real": CHECK},
    )["policyStoreId"]
    ctx.on_cleanup(lambda: avp.delete_policy_store(policyStoreId=store_id))
    source_id = _settled(lambda: avp.create_identity_source(
        policyStoreId=store_id,
        principalEntityType=_MEMBER,
        configuration={"cognitoUserPoolConfiguration": {
            "userPoolArn": pool["Arn"],
            "clientIds": [app],
            "groupConfiguration": {"groupEntityType": _CREW},
        }},
    ))["identitySourceId"]
    ctx.on_cleanup(lambda: avp.delete_identity_source(
        policyStoreId=store_id, identitySourceId=source_id))

    open_ref = f'{_OPEN["actionType"]}::"{_OPEN["actionId"]}"'
    permit_id = _settled(lambda: avp.create_policy(policyStoreId=store_id, definition={
        "static": {"statement": f"permit(principal, action == {open_ref}, resource);"}}))["policyId"]
    ctx.on_cleanup(lambda: avp.delete_policy(policyStoreId=store_id, policyId=permit_id))

    # Before any forbid exists both members are ALLOWed by the permit alone.
    for name in ("dana", "eli"):
        before = _await(avp, store_id, tokens[name], _OPEN, "ALLOW")
        assert _cited(before) == [permit_id], f"{name} ALLOW cited {_cited(before)!r}"

    crew_ref = f'{_CREW}::"{pool_id}|{_SUSPENDED}"'
    forbid_id = _settled(lambda: avp.create_policy(policyStoreId=store_id, definition={
        "static": {"statement": f"forbid(principal in {crew_ref}, action == {open_ref}, resource);"}}
    ))["policyId"]
    ctx.on_cleanup(_unless_gone(
        lambda: avp.delete_policy(policyStoreId=store_id, policyId=forbid_id)))

    denied = _await(avp, store_id, tokens["dana"], _OPEN, "DENY")
    assert _cited(denied) == [forbid_id], (
        f"the suspended member's DENY cited {_cited(denied)!r}, expected only the forbid"
    )
    assert denied["errors"] == [], f"the DENY carried evaluation errors {denied['errors']!r}"

    kept = _decide(avp, store_id, tokens["eli"], _OPEN)
    assert kept["decision"] == "ALLOW" and _cited(kept) == [permit_id], (
        f"the member outside the group got {kept['decision']!r} citing {_cited(kept)!r}"
    )

    unpermitted = _decide(avp, store_id, tokens["eli"], _AUDIT)
    assert unpermitted["decision"] == "DENY" and _cited(unpermitted) == [], (
        f"an action no policy permits got {unpermitted['decision']!r} citing "
        f"{_cited(unpermitted)!r}"
    )

    avp.delete_policy(policyStoreId=store_id, policyId=forbid_id)
    restored = _await(avp, store_id, tokens["dana"], _OPEN, "ALLOW")
    assert _cited(restored) == [permit_id], (
        f"with the forbid deleted the same token's ALLOW cited {_cited(restored)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
