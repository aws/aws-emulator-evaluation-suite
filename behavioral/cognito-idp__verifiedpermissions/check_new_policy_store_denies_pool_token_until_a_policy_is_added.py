"""new-policy-store-denies-pool-token-until-a-policy-is-added."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "new-policy-store-denies-pool-token-until-a-policy-is-added"
GROUP = "empty-policy-store"
SERVICES = ["cognito-idp", "verifiedpermissions"]

_NS = "Library"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _settled(call, *, attempts: int = 10):
    """``call()``, retried with backoff while the store's new children are not yet visible."""
    for attempt in range(attempts):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == attempts - 1:
                raise
            time.sleep(min(1.5 ** attempt, 8))
    raise AssertionError("unreachable")


def _signed_in_reader(ctx, idp, pool_id: str) -> tuple[str, str, str]:
    """A confirmed user signed in through a fresh app client; (client id, ID token, sub)."""
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="catalog-reader",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    username = ctx.unique_name("reader-")
    secret = "Rd7#" + ctx.unique_name("x")
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=secret,
                                Permanent=True)
    token = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": secret},
    )["AuthenticationResult"]["IdToken"]
    sub = next(a["Value"] for a in idp.admin_get_user(UserPoolId=pool_id, Username=username)
               ["UserAttributes"] if a["Name"] == "sub")
    return client_id, token, sub


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A new policy store holds no schema, policies, templates or identity sources, so a user pool's
    ID token is denied by default until a permit policy is added, which then decides the request.

    Reference: https://docs.aws.amazon.com/verifiedpermissions/latest/userguide/policy-stores-create.html
    """
    idp = ctx.client("cognito-idp")
    avp = ctx.client("verifiedpermissions")
    pool = idp.create_user_pool(PoolName=ctx.unique_name("sim2real-xsvc-avpempty-"),
                                UserPoolTags={"sim2real": CHECK})["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    client_id, id_token, sub = _signed_in_reader(ctx, idp, pool_id)

    store_id = avp.create_policy_store(validationSettings={"mode": "OFF"},
                                       description=CHECK)["policyStoreId"]
    ctx.on_cleanup(_teardown(lambda: avp.delete_policy_store(policyStoreId=store_id),
                             "ResourceNotFoundException"))

    schema = _settled(lambda: avp.get_schema(policyStoreId=store_id))
    assert (json.loads(schema["schema"]), schema["namespaces"]) == ({}, []), (
        f"a new store's schema reads {schema.get('schema')!r} with namespaces "
        f"{schema.get('namespaces')!r}, expected an empty document and none"
    )
    policies = avp.list_policies(policyStoreId=store_id)["policies"]
    assert policies == [], f"a new store lists {len(policies)} policies, expected none"
    templates = avp.list_policy_templates(policyStoreId=store_id)["policyTemplates"]
    assert templates == [], f"a new store lists {len(templates)} policy templates, expected none"
    sources = _settled(lambda: avp.list_identity_sources(policyStoreId=store_id))["identitySources"]
    assert sources == [], f"a new store lists {len(sources)} identity sources, expected none"

    _settled(lambda: avp.create_identity_source(
        policyStoreId=store_id, principalEntityType=f"{_NS}::User",
        configuration={"cognitoUserPoolConfiguration": {"userPoolArn": pool["Arn"],
                                                        "clientIds": [client_id]}},
    ))
    request = {"policyStoreId": store_id, "identityToken": id_token,
               "action": {"actionType": f"{_NS}::Action", "actionId": "read"},
               "resource": {"entityType": f"{_NS}::Book", "entityId": "atlas"}}
    denied = _settled(lambda: avp.is_authorized_with_token(**request))
    assert (denied["decision"], denied["determiningPolicies"]) == ("DENY", []), (
        f"with no policies the token was decided {denied.get('decision')!r} by "
        f"{len(denied.get('determiningPolicies') or [])} policies, expected DENY by none"
    )

    statement = (f'permit(principal, action == {_NS}::Action::"read", '
                 f'resource == {_NS}::Book::"atlas");')
    policy_id = avp.create_policy(policyStoreId=store_id,
                                  definition={"static": {"statement": statement}})["policyId"]
    for _ in range(20):
        allowed = avp.is_authorized_with_token(**request)
        if allowed["decision"] == "ALLOW":
            break
        time.sleep(1.5)
    assert allowed["decision"] == "ALLOW", (
        f"after a permit policy was added the token stays {allowed.get('decision')!r}"
    )
    assert allowed["determiningPolicies"] == [{"policyId": policy_id}], (
        f"the ALLOW was decided by {len(allowed.get('determiningPolicies') or [])} policies, "
        "expected only the one added"
    )
    assert allowed["principal"] == {"entityType": f"{_NS}::User", "entityId": f"{pool_id}|{sub}"}, (
        f"the decided principal is of type {allowed.get('principal', {}).get('entityType')!r}, "
        "expected the identity source's user named by pool id and sub"
    )
    for _ in range(20):
        listed = avp.list_policies(policyStoreId=store_id)["policies"]
        if listed:
            break
        time.sleep(1.5)
    assert [p["policyId"] for p in listed] == [policy_id], (
        f"the store lists {len(listed)} policies after one was added"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
