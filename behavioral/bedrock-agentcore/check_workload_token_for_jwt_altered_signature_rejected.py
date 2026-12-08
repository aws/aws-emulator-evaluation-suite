"""workload-token-for-jwt-altered-signature-rejected."""
from __future__ import annotations

import base64
import secrets

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "workload-token-for-jwt-altered-signature-rejected"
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


def _refusal(fn):
    """The (code, message) of the ClientError ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded with keys {sorted(result)!r}")


def _with_flipped_signature(jwt: str) -> str:
    """The same header and claims with the first signature byte inverted."""
    header, claims, sig = jwt.split(".")
    raw = bytearray(base64.urlsafe_b64decode(sig + "=" * (-len(sig) % 4)))
    raw[0] ^= 0xFF
    return ".".join([header, claims, base64.urlsafe_b64encode(bytes(raw)).rstrip(b"=").decode()])


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """GetWorkloadAccessTokenForJWT refuses a user pool access token whose signature was altered,
    while the unaltered token mints a workload access token that GetResourceApiKey redeems.
    """
    idp = ctx.client("cognito-idp")
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-jwtsig-pool-"),
        DeletionProtection="INACTIVE",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    app_client = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="altered-signature-client",
        GenerateSecret=False,
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    username = ctx.unique_name("jwtsig-user-")
    user_password = "Zq7#" + secrets.token_urlsafe(18)
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username,
                                Password=user_password, Permanent=True)
    genuine = idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=app_client,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": user_password},
    )["AuthenticationResult"]["AccessToken"]

    workload = ctx.unique_name("sim2real-jwtsig-")
    control.create_workload_identity(name=workload, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: control.delete_workload_identity(name=workload),
                             "ResourceNotFoundException"))
    key_provider = ctx.unique_name("sim2real-jwtsig-key-")
    key_value = secrets.token_hex(16)
    control.create_api_key_credential_provider(name=key_provider, apiKey=key_value,
                                               tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: control.delete_api_key_credential_provider(name=key_provider),
                             "ResourceNotFoundException"))

    altered = _with_flipped_signature(genuine)
    assert altered != genuine and altered.split(".")[:2] == genuine.split(".")[:2], (
        "the altered token must differ from the genuine one in its signature segment only"
    )
    got = _refusal(lambda: data.get_workload_access_token_for_jwt(workloadName=workload,
                                                                  userToken=altered))
    assert got == ("UnauthorizedException", "Invalid Signature for bearerToken"), (
        f"an altered-signature JWT was refused with {got!r}"
    )

    minted = data.get_workload_access_token_for_jwt(workloadName=workload,
                                                    userToken=genuine)["workloadAccessToken"]
    assert isinstance(minted, str) and minted not in (genuine, altered), (
        f"the unaltered JWT yielded a {type(minted).__name__} workloadAccessToken that is not a "
        "new token distinct from the JWTs sent"
    )
    redeemed = data.get_resource_api_key(workloadIdentityToken=minted,
                                         resourceCredentialProviderName=key_provider)["apiKey"]
    assert redeemed == key_value, (
        f"redeeming the token minted from the unaltered JWT returned a {len(redeemed)}-character "
        f"key, not the {len(key_value)}-character key stored in the provider"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
