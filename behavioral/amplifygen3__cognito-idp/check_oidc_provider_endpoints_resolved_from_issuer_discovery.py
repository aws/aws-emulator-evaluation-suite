"""oidc-provider-endpoints-resolved-from-issuer-discovery."""
from __future__ import annotations

import json
import re
import ssl
import time
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "oidc-provider-endpoints-resolved-from-issuer-discovery"
GROUP = "identity-provider"
SERVICES = ["amplifygen3", "cognito-idp"]

_POOL_ID = re.compile(r"^[a-z]{2}(-[a-z]+)+-\d+_[0-9A-Za-z]+$")
_CLIENT_ID = re.compile(r"^[0-9a-z]{20,128}$")
_ROLE_ARN = re.compile(r"^arn:aws[a-z-]*:iam::\d{12}:role/sim2real-behav-amp-[0-9a-f]+$")


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _gone_ok(undo, *not_found):
    """Run ``undo``; only the named not-found codes count as already deleted."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _cap(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 30.0))


def _remove_access_log_group(logs, name: str, budget_s: float) -> None:
    """Delete the app's access-log group until three reads in a row find it absent."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(2)


def _delete_app(amp, app: str, budget_s: float) -> None:
    amp.delete_app(AppName=app)
    deadline = time.monotonic() + budget_s
    while True:
        try:
            amp.get_app(AppName=app)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"app {app} still readable {budget_s}s after DeleteApp")
        time.sleep(2)


def _create_app(amp, app: str, role_arn: str) -> str:
    """Create a frontend-only app, retrying while the new environment role propagates."""
    envs = [
        {"EnvironmentType": kind, "EnvironmentPermissionsConfig": {"ExecutionRoleArn": role_arn}}
        for kind in ("PRODUCTION", "PREVIEW")
    ]
    for attempt in range(8):
        try:
            return amp.create_app(
                AppName=app, DefaultEnvironmentsConfiguration=envs, Tags={"sim2real": CHECK}
            )["AppArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _put_provider(amp, app: str, oidc: dict) -> dict:
    """Store the OIDC provider, retrying while a new hosted domain is not yet routable."""
    for attempt in range(8):
        try:
            return amp.put_identity_provider_config(
                AppName=app, IdentityProviderName="pooled", IdentityProviderConfig={"Oidc": oidc}
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(min(2 ** (attempt + 1), 20))
    raise AssertionError("unreachable")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """An app's OIDC provider set from a user pool issuer stores the authorization and token
    endpoints the pool's discovery document publishes, never returns the client secret,
    and reads as not found once deleted.
    """
    amp = ctx.client("amplifygen3")
    idp = ctx.client("cognito-idp")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-amp-"), UserPoolTags={"sim2real": CHECK}
    )["UserPool"]["Id"]
    ctx.on_cleanup(_gone_ok(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                            "ResourceNotFoundException"))
    assert _POOL_ID.match(pool_id), f"user pool id {pool_id!r} is not region_suffix shaped"

    domain = ctx.unique_name("sim2real-behav-").lower()
    idp.create_user_pool_domain(UserPoolId=pool_id, Domain=domain)
    ctx.on_cleanup(_gone_ok(lambda: idp.delete_user_pool_domain(UserPoolId=pool_id, Domain=domain),
                            "ResourceNotFoundException", "InvalidParameterException"))

    client = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="site-gate", GenerateSecret=True,
        AllowedOAuthFlows=["code"], AllowedOAuthScopes=["openid", "email"],
        AllowedOAuthFlowsUserPoolClient=True, CallbackURLs=["https://example.com"],
        SupportedIdentityProviders=["COGNITO"],
    )["UserPoolClient"]
    client_id = client["ClientId"]
    assert _CLIENT_ID.match(client_id), f"app client id {client_id!r} is not lowercase alphanumeric"
    assert client.get("ClientSecret"), "the app client was created without a client secret"

    deadline = time.monotonic() + _cap(ctx, 120.0)
    while True:
        status = idp.describe_user_pool_domain(Domain=domain)["DomainDescription"].get("Status")
        if status == "ACTIVE":
            break
        assert time.monotonic() < deadline, f"hosted domain stayed {status!r}, never ACTIVE"
        time.sleep(2)

    base = ctx.service_url(f"https://cognito-idp.{ctx.region}.amazonaws.com")
    issuer = f"https://cognito-idp.{ctx.region}.amazonaws.com/{pool_id}"
    with urllib.request.urlopen(
        f"{base}/{pool_id}/.well-known/openid-configuration", timeout=30,
        context=_ssl_context(ctx.http_verify),
    ) as resp:
        discovery = json.loads(resp.read())
    assert discovery.get("authorization_endpoint") and discovery.get("token_endpoint"), (
        f"discovery document lacks its endpoints: {sorted(discovery)!r}"
    )

    role = ctx.unique_name("sim2real-behav-amp-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "amplifygen3.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert _ROLE_ARN.match(role_arn), f"role ARN {role_arn!r} does not name the created role"

    app = ctx.unique_name("sim2real-behav-amp-").lower()
    log_group = f"/aws/amplifygen3/{app}/production/access-logs"
    ctx.on_cleanup(lambda: _remove_access_log_group(logs, log_group, _cap(ctx, 60.0)))
    app_arn = _create_app(amp, app, role_arn)
    ctx.on_cleanup(_gone_ok(lambda: _delete_app(amp, app, _cap(ctx, 90.0)),
                            "ResourceNotFoundException"))
    assert app_arn == f"arn:aws:amplifygen3:{ctx.region}:{ctx.account}:app/{app}", (
        f"CreateApp returned {app_arn!r}, not the ARN of app {app}"
    )

    put = _put_provider(amp, app, {"IssuerUrl": issuer, "ClientId": client_id,
                                   "ClientSecret": client["ClientSecret"]})
    assert put["Status"] in ("ACTIVE", "UPDATING"), f"PutIdentityProviderConfig gave {put!r}"

    deadline = time.monotonic() + _cap(ctx, 120.0)
    while True:
        got = amp.get_identity_provider_config(AppName=app)
        if got["Status"] != "UPDATING":
            break
        assert time.monotonic() < deadline, "identity provider stayed UPDATING"
        time.sleep(2)
    assert got["Status"] == "ACTIVE", f"identity provider settled as {got['Status']!r}"
    assert got["IdentityProviderName"] == "pooled", (
        f"stored provider name is {got['IdentityProviderName']!r}"
    )
    oidc = got["IdentityProviderConfig"]["Oidc"]
    assert "ClientSecret" not in oidc, "GetIdentityProviderConfig returned the client secret"
    assert (oidc["IssuerUrl"], oidc["ClientId"]) == (issuer, client_id), (
        f"stored issuer/client are {(oidc['IssuerUrl'], oidc['ClientId'])!r}"
    )
    assert oidc["AuthorizationEndpoint"] == discovery["authorization_endpoint"], (
        f"stored authorization endpoint {oidc['AuthorizationEndpoint']!r} differs from discovery "
        f"{discovery['authorization_endpoint']!r}"
    )
    assert oidc["TokenEndpoint"] == discovery["token_endpoint"], (
        f"stored token endpoint {oidc['TokenEndpoint']!r} differs from discovery "
        f"{discovery['token_endpoint']!r}"
    )
    defaults = (oidc.get("TokenType"), oidc.get("GrantType"), oidc.get("RefreshTokenStrategy"))
    assert defaults == ("ID", "CODE_WITH_PKCE", "NO_SCOPE"), (
        f"unset token type, grant type and refresh strategy read back as {defaults!r}"
    )

    amp.delete_identity_provider_config(AppName=app)
    deadline = time.monotonic() + _cap(ctx, 90.0)
    while True:
        try:
            left = amp.get_identity_provider_config(AppName=app)
        except ClientError as exc:
            err = exc.response["Error"]
            break
        assert time.monotonic() < deadline, f"provider still readable after delete: {left['Status']!r}"
        time.sleep(2)
    assert err["Code"] == "ResourceNotFoundException", f"deleted provider read gave {err['Code']!r}"
    assert err["Message"] == (
        f"No identity provider configured for app '{app}'. Call PutIdentityProviderConfig first."
    ), f"deleted provider message was {err['Message']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
