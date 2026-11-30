"""complete-resource-token-auth-unconsented-session-rejected."""
from __future__ import annotations

import urllib.parse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "complete-resource-token-auth-unconsented-session-rejected"
GROUP = "identity"
SERVICES = ["bedrock-agentcore"]

_RETURN_URL = "https://example.com/oauth2/return"
_REFUSED = ("AccessDeniedException", "Invalid or expired session")


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call returned {answer!r}")


def _gone_ok(undo, *codes):
    """Cleanup that runs ``undo`` and tolerates only the resource's not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_undo


def _own_identity_provider(ctx, idp):
    """A user pool with a prefix domain and a confidential app client: the OAuth2 server."""
    pool_id = idp.create_user_pool(PoolName=ctx.unique_name("sim2real-uncons-pool"))["UserPool"]["Id"]
    ctx.on_cleanup(_gone_ok(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))
    prefix = ctx.unique_name("sim2real-uncons").lower()[:60]
    idp.create_user_pool_domain(Domain=prefix, UserPoolId=pool_id)
    ctx.on_cleanup(
        _gone_ok(lambda: idp.delete_user_pool_domain(Domain=prefix, UserPoolId=pool_id), "ResourceNotFoundException")
    )
    app = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="sim2real-uncons-app",
        GenerateSecret=True,
        AllowedOAuthFlows=["code"],
        AllowedOAuthScopes=["openid"],
        AllowedOAuthFlowsUserPoolClient=True,
        CallbackURLs=["https://example.com"],
        SupportedIdentityProviders=["COGNITO"],
    )["UserPoolClient"]
    host = f"https://{prefix}.auth.{ctx.region}.amazoncognito.com"
    metadata = {
        "issuer": f"https://cognito-idp.{ctx.region}.amazonaws.com/{pool_id}",
        "authorizationEndpoint": f"{host}/oauth2/authorize",
        "tokenEndpoint": f"{host}/oauth2/token",
        "responseTypes": ["code"],
    }
    return metadata, app["ClientId"], app["ClientSecret"]


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A USER_FEDERATION session GetResourceOauth2Token really issued cannot be completed before the
    user consents: CompleteResourceTokenAuth refuses it for every user, and it stays IN_PROGRESS.
    """
    idp = ctx.client("cognito-idp")
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")

    metadata, client_id, client_secret = _own_identity_provider(ctx, idp)
    provider = ctx.unique_name("sim2real-uncons-provider")[:100]
    control.create_oauth2_credential_provider(
        name=provider,
        credentialProviderVendor="CustomOauth2",
        oauth2ProviderConfigInput={
            "customOauth2ProviderConfig": {
                "oauthDiscovery": {"authorizationServerMetadata": metadata},
                "clientId": client_id,
                "clientSecret": client_secret,
            }
        },
    )
    ctx.on_cleanup(
        _gone_ok(lambda: control.delete_oauth2_credential_provider(name=provider), "ResourceNotFoundException")
    )
    workload = ctx.unique_name("sim2real-uncons-wl")[:60]
    control.create_workload_identity(name=workload, allowedResourceOauth2ReturnUrls=[_RETURN_URL])
    ctx.on_cleanup(_gone_ok(lambda: control.delete_workload_identity(name=workload), "ResourceNotFoundException"))

    user = ctx.unique_name("sim2real-uncons-user")
    token = data.get_workload_access_token_for_user_id(workloadName=workload, userId=user)["workloadAccessToken"]

    def federate(**extra):
        return data.get_resource_oauth2_token(
            workloadIdentityToken=token,
            resourceCredentialProviderName=provider,
            scopes=["openid"],
            oauth2Flow="USER_FEDERATION",
            resourceOauth2ReturnUrl=_RETURN_URL,
            **extra,
        )

    # Positive: the flow starts, handing back a session and the URL the user would consent at.
    started = federate()
    session_uri = started["sessionUri"]
    assert "accessToken" not in started, "no token may be issued before the user consents"
    url = urllib.parse.urlsplit(started["authorizationUrl"])
    query = urllib.parse.parse_qs(url.query)
    assert (url.scheme, url.path) == ("https", "/identities/oauth2/authorize"), (
        f"the consent URL should be the https /identities/oauth2/authorize page, got {(url.scheme, url.path)!r}"
    )
    assert query == {"request_uri": [session_uri]}, (
        f"the consent URL should carry exactly request_uri=<the issued sessionUri>, got keys {sorted(query)!r}"
    )

    # Nobody has consented, so completing the issued session is refused, for its own user and another.
    own = _refusal(lambda: data.complete_resource_token_auth(sessionUri=session_uri, userIdentifier={"userId": user}))
    assert own == _REFUSED, f"completing an unconsented session should be refused as {_REFUSED!r}, got {own!r}"
    other = _refusal(
        lambda: data.complete_resource_token_auth(sessionUri=session_uri, userIdentifier={"userId": user + "-other"})
    )
    assert other == _REFUSED, f"completing it as another user should be refused as {_REFUSED!r}, got {other!r}"

    # The refusals bound nothing: resuming the session still reports it pending, with no token.
    resumed = federate(sessionUri=session_uri)
    assert resumed.get("sessionStatus") == "IN_PROGRESS", (
        f"the unconsented session should stay IN_PROGRESS, got {resumed.get('sessionStatus')!r}"
    )
    assert "accessToken" not in resumed, "a refused completion must not leave a token behind"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
