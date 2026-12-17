"""provider-replacement-with-deleted-pool-issuer-rejected."""
from __future__ import annotations

import json
import re
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "provider-replacement-with-deleted-pool-issuer-rejected"
GROUP = "identity-provider"
SERVICES = ["amplifygen3", "cognito-idp"]

_POOL = re.compile(r"^[a-z]{2}(-[a-z]+)+-\d+_[0-9A-Za-z]+$")
_APP_CLIENT = re.compile(r"^[0-9a-z]{20,128}$")


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _undo(fn, *missing):
    """A teardown that treats only the resource's own not-found codes as done."""

    def go():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return go


def _budget(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 30.0))


def _refusal(fn) -> dict:
    """The error ``fn`` is refused with; a success fails the check with what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]
    raise AssertionError(f"the request was accepted: {result!r}")


def _drop_log_group(logs, name: str, budget_s: float) -> None:
    """Delete ``name`` and keep deleting until it stays absent for three reads."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < 3:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"{name} still came back after {budget_s}s")
            time.sleep(2)


def _remove_app(amp, app: str, budget_s: float) -> None:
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
            raise AssertionError(f"app {app} survived DeleteApp for {budget_s}s")
        time.sleep(2)


def _discovery_status(ctx, pool_id: str) -> int:
    base = ctx.service_url(f"https://cognito-idp.{ctx.region}.amazonaws.com")
    try:
        with urllib.request.urlopen(f"{base}/{pool_id}/.well-known/openid-configuration",
                                    timeout=30, context=_ssl_context(ctx.http_verify)) as resp:
            return resp.status
    except urllib.error.HTTPError as exc:
        return exc.code


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:representation",
      "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """Replacing an app's OIDC provider with the issuer of a deleted user pool is refused and the
    stored provider keeps the live pool's issuer, so a broken issuer never takes over sign-in.
    """
    amp = ctx.client("amplifygen3")
    idp = ctx.client("cognito-idp")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    live = idp.create_user_pool(PoolName=ctx.unique_name("sim2real-behav-amp-"),
                                UserPoolTags={"sim2real": CHECK})["UserPool"]["Id"]
    ctx.on_cleanup(_undo(lambda: idp.delete_user_pool(UserPoolId=live),
                         "ResourceNotFoundException"))
    assert _POOL.match(live), f"user pool id {live!r} is not region_suffix shaped"
    prefix = ctx.unique_name("sim2real-behav-").lower()
    idp.create_user_pool_domain(UserPoolId=live, Domain=prefix)
    ctx.on_cleanup(_undo(lambda: idp.delete_user_pool_domain(UserPoolId=live, Domain=prefix),
                         "ResourceNotFoundException", "InvalidParameterException"))
    app_client = idp.create_user_pool_client(
        UserPoolId=live, ClientName="site-gate", GenerateSecret=True,
        AllowedOAuthFlows=["code"], AllowedOAuthScopes=["openid"],
        AllowedOAuthFlowsUserPoolClient=True, CallbackURLs=["https://example.com"],
        SupportedIdentityProviders=["COGNITO"],
    )["UserPoolClient"]
    assert _APP_CLIENT.match(app_client["ClientId"]), (
        f"app client id {app_client['ClientId']!r} is not lowercase alphanumeric"
    )

    gone = idp.create_user_pool(PoolName=ctx.unique_name("sim2real-behav-amp-"),
                                UserPoolTags={"sim2real": CHECK})["UserPool"]["Id"]
    ctx.on_cleanup(_undo(lambda: idp.delete_user_pool(UserPoolId=gone),
                         "ResourceNotFoundException"))
    assert _POOL.match(gone), f"user pool id {gone!r} is not region_suffix shaped"
    idp.delete_user_pool(UserPoolId=gone)
    deadline = time.monotonic() + _budget(ctx, 90.0)
    while _discovery_status(ctx, gone) == 200:
        assert time.monotonic() < deadline, "a deleted pool's discovery document kept serving"
        time.sleep(2)

    deadline = time.monotonic() + _budget(ctx, 120.0)
    while (state := idp.describe_user_pool_domain(Domain=prefix)["DomainDescription"]
           .get("Status")) != "ACTIVE":
        assert time.monotonic() < deadline, f"hosted domain stayed {state!r}"
        time.sleep(2)

    role = ctx.unique_name("sim2real-behav-amp-")
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "amplifygen3.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(policy),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert role_arn == f"arn:aws:iam::{ctx.account}:role/{role}", f"role ARN was {role_arn!r}"

    app = ctx.unique_name("sim2real-behav-amp-").lower()
    access_logs = f"/aws/amplifygen3/{app}/production/access-logs"
    ctx.on_cleanup(lambda: _drop_log_group(logs, access_logs, _budget(ctx, 60.0)))
    envs = [{"EnvironmentType": t, "EnvironmentPermissionsConfig": {"ExecutionRoleArn": role_arn}}
            for t in ("PRODUCTION", "PREVIEW")]
    for attempt in range(8):
        try:
            amp.create_app(AppName=app, DefaultEnvironmentsConfiguration=envs,
                           Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            # the environment role can take a few seconds to become assumable
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_undo(lambda: _remove_app(amp, app, _budget(ctx, 90.0)),
                         "ResourceNotFoundException"))

    live_issuer = f"https://cognito-idp.{ctx.region}.amazonaws.com/{live}"
    for attempt in range(8):
        try:
            amp.put_identity_provider_config(
                AppName=app, IdentityProviderName="pooled",
                IdentityProviderConfig={"Oidc": {
                    "IssuerUrl": live_issuer, "ClientId": app_client["ClientId"],
                    "ClientSecret": app_client["ClientSecret"]}})
            break
        except ClientError as exc:
            # a new hosted domain is refused until it resolves publicly
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(min(2 ** (attempt + 1), 20))
    deadline = time.monotonic() + _budget(ctx, 120.0)
    while (before := amp.get_identity_provider_config(AppName=app))["Status"] == "UPDATING":
        assert time.monotonic() < deadline, "the live provider never left UPDATING"
        time.sleep(2)
    assert before["Status"] == "ACTIVE", f"the live provider settled as {before['Status']!r}"

    dead_issuer = f"https://cognito-idp.{ctx.region}.amazonaws.com/{gone}"
    err = _refusal(lambda: amp.put_identity_provider_config(
        AppName=app, IdentityProviderName="pooled",
        IdentityProviderConfig={"Oidc": {
            "IssuerUrl": dead_issuer, "ClientId": app_client["ClientId"],
            "ClientSecret": app_client["ClientSecret"]}}))
    assert err["Code"] == "ValidationException", f"the deleted pool's issuer gave {err['Code']!r}"
    assert err["Message"] == (
        f"OIDC discovery failed for issuer '{dead_issuer}'. Ensure the issuer URL responds to "
        ".well-known/openid-configuration within 3 seconds."
    ), f"refusal message was {err['Message']!r}"

    after = amp.get_identity_provider_config(AppName=app)
    kept = after["IdentityProviderConfig"]["Oidc"]
    assert after["Status"] == "ACTIVE", f"after the refusal the provider is {after['Status']!r}"
    assert kept["IssuerUrl"] == live_issuer, (
        f"the refused issuer replaced the stored one: {kept['IssuerUrl']!r}"
    )
    assert kept["ClientId"] == app_client["ClientId"], "the stored client id changed"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
