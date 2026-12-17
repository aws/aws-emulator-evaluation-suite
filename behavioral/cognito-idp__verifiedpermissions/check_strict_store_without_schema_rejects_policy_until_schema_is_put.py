"""strict-store-without-schema-rejects-policy-until-schema-is-put."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "strict-store-without-schema-rejects-policy-until-schema-is-put"
GROUP = "strict-validation"
SERVICES = ["cognito-idp", "verifiedpermissions"]

_NS = "Library"
_NO_SCHEMA = "No schema present - automatically failing all validation."
_SCHEMA = {_NS: {
    "entityTypes": {"User": {"shape": {"type": "Record", "attributes": {}}}, "Book": {}},
    "actions": {"read": {"appliesTo": {"principalTypes": ["User"], "resourceTypes": ["Book"]}}},
}}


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


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A STRICT policy store with no schema refuses a static policy that names no principal and one
    naming a user pool user; once a schema is put the latter is stored and permits that user's token.

    Reference: https://docs.aws.amazon.com/verifiedpermissions/latest/userguide/policy-stores-create.html
    """
    idp = ctx.client("cognito-idp")
    avp = ctx.client("verifiedpermissions")
    pool = idp.create_user_pool(PoolName=ctx.unique_name("sim2real-xsvc-avpstrict-"),
                                UserPoolTags={"sim2real": CHECK})["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    client_id, id_token, sub = _signed_in_reader(ctx, idp, pool_id)

    store_id = avp.create_policy_store(validationSettings={"mode": "STRICT"},
                                       description=CHECK)["policyStoreId"]
    ctx.on_cleanup(_teardown(lambda: avp.delete_policy_store(policyStoreId=store_id),
                             "ResourceNotFoundException"))
    _settled(lambda: avp.get_schema(policyStoreId=store_id))

    statement = (f'permit(principal == {_NS}::User::"{pool_id}|{sub}", '
                 f'action == {_NS}::Action::"read", resource == {_NS}::Book::"atlas");')
    definition = {"static": {"statement": statement}}
    unscoped = {"static": {"statement": "permit(principal, action, resource);"}}
    for label, refused in (("unscoped", unscoped), ("user-scoped", definition)):
        try:
            stored = avp.create_policy(policyStoreId=store_id, definition=refused)
        except ClientError as exc:
            refusal = (exc.response["Error"]["Code"], exc.response["Error"]["Message"],
                       exc.response.get("fieldList"))
        else:
            raise AssertionError(f"a STRICT store with no schema stored the {label} policy: "
                                 f"{stored!r}")
        assert refusal == ("ValidationException", "Invalid input",
                           [{"path": "/definition", "message": _NO_SCHEMA}]), (
            f"the {label} policy for a STRICT store with no schema answered {refusal!r}"
        )
    policies = avp.list_policies(policyStoreId=store_id)["policies"]
    assert policies == [], f"the refused policies left {len(policies)} policies in the store"

    avp.put_schema(policyStoreId=store_id, definition={"cedarJson": json.dumps(_SCHEMA)})
    # The schema just put can take a moment to reach validation; the same policy is resent.
    for attempt in range(10):
        try:
            policy_id = avp.create_policy(policyStoreId=store_id,
                                          definition=definition)["policyId"]
            break
        except ClientError as exc:
            if exc.response.get("fieldList") != [{"path": "/definition", "message": _NO_SCHEMA}] \
                    or attempt == 9:
                raise
            time.sleep(min(1.5 ** attempt, 8))

    _settled(lambda: avp.create_identity_source(
        policyStoreId=store_id, principalEntityType=f"{_NS}::User",
        configuration={"cognitoUserPoolConfiguration": {"userPoolArn": pool["Arn"],
                                                        "clientIds": [client_id]}},
    ))
    request = {"policyStoreId": store_id, "identityToken": id_token,
               "action": {"actionType": f"{_NS}::Action", "actionId": "read"},
               "resource": {"entityType": f"{_NS}::Book", "entityId": "atlas"}}
    for _ in range(20):
        try:
            verdict = avp.is_authorized_with_token(**request)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            verdict = {"decision": "PENDING"}
        if verdict["decision"] == "ALLOW":
            break
        time.sleep(1.5)
    assert verdict["decision"] == "ALLOW", (
        f"the stored policy left the named user's token at {verdict.get('decision')!r}, "
        f"errors {verdict.get('errors')!r}"
    )
    assert verdict["determiningPolicies"] == [{"policyId": policy_id}], (
        f"the ALLOW was decided by {len(verdict.get('determiningPolicies') or [])} policies, "
        "expected only the one stored after the schema"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
