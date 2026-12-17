"""get-oauth-token-client-credentials-caches-until-forced."""
from __future__ import annotations

import base64
import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-oauth-token-client-credentials-caches-until-forced"
GROUP = "oauth-token"
SERVICES = ["credentialbroker"]

_RESOURCE_SERVER = "ledger-api"
_SCOPE = f"{_RESOURCE_SERVER}/entries.read"


def _left(ctx, default_s: float) -> float:
    """The check's time left in seconds, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on anything but the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _await_status(ctx, read, want: str, what: str) -> dict:
    """Poll ``read()`` until its status is ``want``; a FAILED status or the deadline raises."""
    deadline = time.monotonic() + max(30.0, _left(ctx, 300.0) - 120.0)
    while True:
        body = read()
        status = body["status"]
        if status == want:
            return body
        if status == "FAILED":
            raise AssertionError(f"{what} reached FAILED instead of {want}")
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still {status!r} at the deadline, expected {want!r}")
        time.sleep(2)


def _await_gone(read, budget_s: float, what: str) -> None:
    """Poll ``read()`` until it raises ResourceNotFoundException, within ``budget_s``."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still readable {budget_s:.0f}s after its delete")
        time.sleep(2)


def _await_domain_active(ctx, idp, domain: str) -> None:
    """Poll the user pool domain until Cognito reports it ACTIVE."""
    deadline = time.monotonic() + max(30.0, _left(ctx, 300.0) - 150.0)
    while True:
        status = idp.describe_user_pool_domain(Domain=domain)["DomainDescription"].get("Status")
        if status == "ACTIVE":
            return
        if status == "FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"user pool domain status {status!r}, expected 'ACTIVE'")
        time.sleep(2)


def _first_token(broker, provider_arn: str, domain_host: str, attempts: int = 8) -> dict:
    """The first token request, retried with backoff while the new domain's DNS name spreads."""
    unresolved = f"Failed to resolve hostname: {domain_host}"
    for attempt in range(attempts):
        try:
            return broker.get_o_auth_token(
                credentialProviderArn=provider_arn, grantType="CLIENT_CREDENTIALS", scopes=[_SCOPE]
            )
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"], err.get("Message")) != ("ValidationException", unresolved):
                raise
            if attempt == attempts - 1:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _claims(token: str) -> dict:
    """The JSON payload of a JWS compact token, decoded locally; the token itself is never shown."""
    parts = token.split(".")
    assert len(parts) == 3, f"the access token has {len(parts)} dot-separated parts, not a JWS's 3"
    body = parts[1] + "=" * (-len(parts[1]) % 4)
    return json.loads(base64.urlsafe_b64decode(body))


def _machine_client(ctx, idp, sm) -> tuple[str, str, str, str]:
    """A user pool with a prefix domain, a resource server scope and a confidential app client
    allowed the client credentials grant; the client secret goes into the check's own secret."""
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-cb-m2m-"), UserPoolTags={"sim2real": CHECK}
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )
    domain = ctx.unique_name("sim2real-cbm-").lower()
    idp.create_user_pool_domain(Domain=domain, UserPoolId=pool_id)
    ctx.on_cleanup(
        _teardown(
            lambda: idp.delete_user_pool_domain(Domain=domain, UserPoolId=pool_id),
            "ResourceNotFoundException",
        )
    )
    _await_domain_active(ctx, idp, domain)
    idp.create_resource_server(
        UserPoolId=pool_id,
        Identifier=_RESOURCE_SERVER,
        Name="ledger",
        Scopes=[{"ScopeName": "entries.read", "ScopeDescription": "read ledger entries"}],
    )
    app = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="ledger-worker",
        GenerateSecret=True,
        AllowedOAuthFlowsUserPoolClient=True,
        AllowedOAuthFlows=["client_credentials"],
        AllowedOAuthScopes=[_SCOPE],
    )["UserPoolClient"]
    secret_arn = sm.create_secret(
        Name=ctx.unique_name("sim2real-cb-m2m-"),
        SecretString=json.dumps({"clientSecret": app["ClientSecret"]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ARN"]
    ctx.on_cleanup(
        _teardown(
            lambda: sm.delete_secret(SecretId=secret_arn, ForceDeleteWithoutRecovery=True),
            "ResourceNotFoundException",
        )
    )
    return pool_id, app["ClientId"], secret_arn, f"{domain}.auth.{ctx.region}.amazoncognito.com"


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A client-credentials provider backed by a user pool returns that pool's access token for
    the app client and scope, serves the same token again from its cache, and fetches a new token
    when forceAuthentication is set.
    """
    idp = ctx.client("cognito-idp")
    sm = ctx.client("secretsmanager")
    control = ctx.client("credentialbroker-control")
    broker = ctx.client("credentialbroker")

    user_pool_id, client_id, secret_arn, domain_host = _machine_client(ctx, idp, sm)

    pool_id = control.create_credential_provider_pool(
        name=ctx.unique_name("sim2real-cb-pool-"), tags={"sim2real": CHECK}
    )["credentialProviderPoolId"]
    ctx.on_cleanup(
        _teardown(
            lambda: (
                control.delete_credential_provider_pool(credentialProviderPoolIdentifier=pool_id),
                _await_gone(
                    lambda: control.get_credential_provider_pool(
                        credentialProviderPoolIdentifier=pool_id
                    ),
                    120.0,
                    "credential provider pool",
                ),
            ),
            "ResourceNotFoundException",
        )
    )
    _await_status(
        ctx,
        lambda: control.get_credential_provider_pool(credentialProviderPoolIdentifier=pool_id),
        "READY",
        "credential provider pool",
    )

    provider = control.create_credential_provider(
        credentialProviderPoolIdentifier=pool_id,
        name=ctx.unique_name("sim2real-cb-m2m-"),
        providerConfigurationInput={
            "oauthConfiguration": {
                "allowedGrantTypes": ["CLIENT_CREDENTIALS"],
                "vendorConfigurationInput": {
                    "cognitoConfiguration": {
                        "userPoolId": user_pool_id,
                        "cognitoRegion": ctx.region,
                        "clientAuthenticationConfiguration": {
                            "clientId": client_id,
                            "clientAuthenticationMethod": "CLIENT_SECRET_BASIC",
                            "clientSecret": {
                                "clientSecretReference": {
                                    "secretId": secret_arn,
                                    "jsonKey": "clientSecret",
                                }
                            },
                        },
                    }
                },
            }
        },
        tags={"sim2real": CHECK},
    )
    provider_id = provider["credentialProviderId"]
    provider_arn = provider["credentialProviderArn"]
    ctx.on_cleanup(
        _teardown(
            lambda: (
                control.delete_credential_provider(
                    credentialProviderPoolIdentifier=pool_id,
                    credentialProviderIdentifier=provider_id,
                ),
                _await_gone(
                    lambda: control.get_credential_provider(
                        credentialProviderPoolIdentifier=pool_id,
                        credentialProviderIdentifier=provider_id,
                    ),
                    120.0,
                    "credential provider",
                ),
            ),
            "ResourceNotFoundException",
        )
    )
    _await_status(
        ctx,
        lambda: control.get_credential_provider(
            credentialProviderPoolIdentifier=pool_id, credentialProviderIdentifier=provider_id
        ),
        "READY",
        "credential provider",
    )

    first = _first_token(broker, provider_arn, domain_host)
    token = first.get("accessToken")
    assert token, f"GetOAuthToken returned no accessToken; keys {sorted(first)!r}"
    claims = _claims(token)
    assert claims.get("client_id") == client_id, (
        f"token client_id claim is {claims.get('client_id')!r}, expected the provider's app client"
    )
    assert claims.get("scope") == _SCOPE, f"token scope claim {claims.get('scope')!r} != {_SCOPE!r}"
    assert claims.get("token_use") == "access", f"token_use claim is {claims.get('token_use')!r}"
    assert str(claims.get("iss", "")).endswith(f"/{user_pool_id}"), (
        "token issuer does not name the provider's user pool"
    )
    expires_at = first.get("expiresAt")
    assert isinstance(expires_at, datetime.datetime), f"expiresAt is {expires_at!r}"
    assert abs(expires_at.timestamp() - float(claims["exp"])) <= 5, (
        f"expiresAt {expires_at.isoformat()} differs from the token's exp claim {claims['exp']!r}"
    )

    cached = broker.get_o_auth_token(
        credentialProviderArn=provider_arn, grantType="CLIENT_CREDENTIALS", scopes=[_SCOPE]
    )
    assert cached.get("accessToken") == token, (
        "a second request while the token is valid did not return the cached token"
    )

    forced = broker.get_o_auth_token(
        credentialProviderArn=provider_arn,
        grantType="CLIENT_CREDENTIALS",
        scopes=[_SCOPE],
        forceAuthentication=True,
    )
    fresh = forced.get("accessToken")
    assert fresh and fresh != token, (
        "forceAuthentication returned the cached token instead of a newly issued one"
    )
    fresh_claims = _claims(fresh)
    assert (fresh_claims.get("client_id"), fresh_claims.get("scope")) == (client_id, _SCOPE), (
        "the forced token names a different client or scope than the provider's"
    )
    assert fresh_claims.get("jti") != claims.get("jti"), "the forced token reuses the first jti"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
