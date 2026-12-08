"""workload-token-for-cognito-jwt-reads-stored-api-key."""
from __future__ import annotations

import secrets

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "workload-token-for-cognito-jwt-reads-stored-api-key"
GROUP = "identity-tokens"
SERVICES = ["bedrock-agentcore"]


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


def _signed_in_access_token(ctx, idp) -> str:
    """An access token the check's own user pool issues to its own user."""
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-jwtwl-pool-"),
        DeletionProtection="INACTIVE",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="jwt-workload-client",
        GenerateSecret=False,
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    username = ctx.unique_name("jwtwl-user-")
    user_password = "Aa1!" + secrets.token_urlsafe(18)
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username,
                                Password=user_password, Permanent=True)
    auth = idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=client_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": user_password},
    )["AuthenticationResult"]
    return auth["AccessToken"]


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetWorkloadAccessTokenForJWT accepts a user pool access token for a workload identity and
    returns a workload access token that GetResourceApiKey honours, returning the key stored for
    that identity's API key credential provider.
    """
    idp = ctx.client("cognito-idp")
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")

    user_jwt = _signed_in_access_token(ctx, idp)
    assert user_jwt.count(".") == 2, (
        f"the user pool access token has {user_jwt.count('.') + 1} segments, expected a 3-segment JWT"
    )

    workload = ctx.unique_name("sim2real-jwtwl-")
    created = control.create_workload_identity(name=workload, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: control.delete_workload_identity(name=workload),
                             "ResourceNotFoundException"))
    assert created["name"] == workload, f"CreateWorkloadIdentity echoed name {created['name']!r}"

    provider = ctx.unique_name("sim2real-jwtwl-key-")
    stored = secrets.token_hex(20)
    control.create_api_key_credential_provider(name=provider, apiKey=stored,
                                               tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: control.delete_api_key_credential_provider(name=provider),
                             "ResourceNotFoundException"))

    issued = data.get_workload_access_token_for_jwt(workloadName=workload, userToken=user_jwt)
    token = issued["workloadAccessToken"]
    assert isinstance(token, str) and len(token) > 0, (
        f"workloadAccessToken is {type(token).__name__} of length {len(token or '')}"
    )
    assert token != user_jwt, "the workload access token is the user JWT passed in, not a new token"

    fetched = data.get_resource_api_key(workloadIdentityToken=token,
                                        resourceCredentialProviderName=provider)
    assert fetched["apiKey"] == stored, (
        f"GetResourceApiKey with the JWT-derived workload token returned a key of length "
        f"{len(fetched['apiKey'])} that differs from the stored key of length {len(stored)}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
