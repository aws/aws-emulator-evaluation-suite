"""cimd-policy-for-another-pools-app-client-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cimd-policy-for-another-pools-app-client-rejected"
GROUP = "cimd-policies"
SERVICES = ["cognito-idp"]

_PATTERN = "https://*.example.com/tools/metadata.json"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success fails the check, quoting the answer."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _pool_with_client(ctx, idp, label: str) -> tuple[str, str]:
    """A fresh Essentials pool and one authorization-code app client inside it."""
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name(f"sim2real-behav-cimd-{label}-"),
        UserPoolTier="ESSENTIALS",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name(f"sim2real-behav-{label}-app-"),
        AllowedOAuthFlowsUserPoolClient=True,
        AllowedOAuthFlows=["code"],
        AllowedOAuthScopes=["openid"],
        CallbackURLs=["https://example.com"],
        SupportedIdentityProviders=["COGNITO"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_teardown(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
        "ResourceNotFoundException"))
    return pool_id, client_id


def _policies(idp, pool_id: str) -> list[dict]:
    pages = idp.get_paginator("list_cimd_policies").paginate(UserPoolId=pool_id)
    return [p for page in pages for p in page["CIMDPolicies"]]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A CIMD policy maps URL patterns to an app client of its own user pool: naming a client of
    another pool is refused and stores nothing, while the pool's own client is accepted.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/cognito-user-pools-client-id-metadata.html
    """
    idp = ctx.client("cognito-idp")
    pool_id, own_client = _pool_with_client(ctx, idp, "home")
    _other_pool, foreign_client = _pool_with_client(ctx, idp, "away")
    name = ctx.unique_name("sim2real-cimd-")[:32]

    code, message = _refusal(lambda: idp.create_cimd_policy(
        UserPoolId=pool_id, ClientId=foreign_client, PolicyName=name, URLPatterns=[_PATTERN]))
    assert code == "ResourceNotFoundException", (
        f"a policy naming another pool's app client was refused with {code!r}: {message!r}"
    )
    assert message == (
        f"User pool client {foreign_client} does not exist in user pool {pool_id}."
    ), (
        f"refusal message was {message!r}"
    )
    assert _policies(idp, pool_id) == [], "the refused create left a policy in the pool"

    created = idp.create_cimd_policy(
        UserPoolId=pool_id, ClientId=own_client, PolicyName=name, URLPatterns=[_PATTERN]
    )["CIMDPolicy"]
    policy_id = created["CIMDPolicyId"]
    ctx.on_cleanup(_teardown(
        lambda: idp.delete_cimd_policy(UserPoolId=pool_id, CIMDPolicyId=policy_id),
        "ResourceNotFoundException"))
    assert policy_id.isalnum() and policy_id == policy_id.lower() and len(policy_id) <= 64, (
        f"CIMDPolicyId {policy_id!r} is not 1-64 lowercase letters and digits"
    )

    described = idp.describe_cimd_policy(UserPoolId=pool_id, CIMDPolicyId=policy_id)["CIMDPolicy"]
    assert described["ClientId"] == own_client, "the stored policy names a different app client"
    assert described["URLPatterns"] == [_PATTERN], (
        f"stored URL patterns are {described['URLPatterns']!r}"
    )
    listed = [(p["CIMDPolicyId"], p["PolicyName"]) for p in _policies(idp, pool_id)]
    assert listed == [(policy_id, name)], (
        f"the pool lists {len(listed)} policies after one refused and one accepted create"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
