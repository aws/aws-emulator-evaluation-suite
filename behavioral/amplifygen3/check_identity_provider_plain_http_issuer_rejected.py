"""identity-provider-plain-http-issuer-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'identity-provider-plain-http-issuer-rejected'
GROUP = 'access-control'
SERVICES = ['amplifygen3']

_NAME = "PoolSignIn"
_NOT_ROUTABLE = ("The OIDC authorizationEndpoint is not allowed. Provide a publicly routable HTTPS "
                 "endpoint that is not a private, link-local, or internal address.")


def _undo(fn, *gone_codes: str):
    """Wrap a delete so only the listed not-found codes count as already deleted."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _refused(fn) -> tuple[str, str]:
    """Code and message of the refusal ``fn`` meets; raises when the call is accepted."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the call was accepted instead of refused: {answer!r}")


def _wait(ctx, probe, ok, label: str, budget: float = 300.0):
    """Re-read ``probe()`` until ``ok`` accepts it, bounded by the check's remaining time."""
    left = ctx.time_left()
    span = budget if left is None else max(10.0, min(budget, left - 60.0))
    stop = time.monotonic() + span
    while True:
        seen = probe()
        if ok(seen):
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"timed out waiting for {label}; last saw {seen!r}")
        time.sleep(2)


def _missing(fn) -> bool:
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return True
    return False


def _remove_app(ctx, ag3, app: str) -> None:
    ag3.delete_app(AppName=app)
    _wait(ctx, lambda: _missing(lambda: ag3.get_app(AppName=app)), bool, f"app {app} removal", 20.0)


def _purge_logs(ctx, logs, app: str) -> None:
    """Remove every log group under the app's prefix; three empty reads in a row end it."""
    prefix = f"/aws/amplifygen3/{app}/"
    quiet = 0
    stop = time.monotonic() + 20.0
    while quiet < 3:
        groups = [g["logGroupName"] for page in logs.get_paginator("describe_log_groups").paginate(
            logGroupNamePrefix=prefix) for g in page["logGroups"]]
        quiet = quiet + 1 if not groups else 0
        for group in groups:
            _undo(lambda g=group: logs.delete_log_group(logGroupName=g), "ResourceNotFoundException")()
        if quiet < 3:
            if time.monotonic() > stop:
                raise AssertionError(f"log groups under {prefix} still present: {groups!r}")
            time.sleep(2)


def _remove_pool(cog, pool_id: str, domain: str) -> None:
    cog.delete_user_pool_domain(Domain=domain, UserPoolId=pool_id)
    cog.delete_user_pool(UserPoolId=pool_id)


def _accepted_put(ag3, app: str, settings: dict) -> dict:
    """Put the provider, waiting out the refusal a freshly created pool domain meets."""
    for attempt in range(8):
        try:
            return ag3.put_identity_provider_config(
                AppName=app, IdentityProviderName=_NAME, IdentityProviderConfig={"Oidc": settings})
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"], err.get("Message")) != ("ValidationException", _NOT_ROUTABLE):
                raise
            time.sleep(min(2 ** (attempt + 1), 30))
    raise AssertionError(f"the https issuer was still refused after retries: {_NOT_ROUTABLE!r}")


def _active(ag3, app: str) -> dict:
    cfg = ag3.get_identity_provider_config(AppName=app)
    assert cfg["Status"] != "ROLLED_BACK", f"provider rolled back: {cfg.get('StatusReason')!r}"
    return cfg


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An OIDC issuer given over plain http is refused and stores no provider, while the same
    issuer over https is accepted for the app.

    Reference: https://docs.aws.amazon.com/amplify/latest/userguide/access-control.html
    """
    ag3 = ctx.client("amplifygen3")
    iam = ctx.client("iam")
    cog = ctx.client("cognito-idp")
    logs = ctx.client("logs")
    app = ctx.unique_name("sim2real-ag3-http-")
    role = ctx.unique_name("sim2real-ag3-run-")
    domain = ctx.unique_name("sim2real-ag3-")

    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "amplifygen3.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    made = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(policy),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    role_arn = made["Arn"]
    assert re.fullmatch(rf"arn:aws[-a-z]*:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        f"CreateRole returned an ARN of {len(role_arn)} characters not naming {role!r}")

    pool = cog.create_user_pool(PoolName=domain, UserPoolTags={"sim2real": CHECK})["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(_undo(lambda: _remove_pool(cog, pool_id, domain), "ResourceNotFoundException"))
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9a-zA-Z]+", pool_id), (
        f"user pool id {pool_id!r} is not region-prefixed")
    cog.create_user_pool_domain(Domain=domain, UserPoolId=pool_id)
    _wait(ctx, lambda: cog.describe_user_pool_domain(Domain=domain)["DomainDescription"],
          lambda d: d.get("Status") == "ACTIVE", f"pool domain {domain} serving")
    app_client = cog.create_user_pool_client(
        UserPoolId=pool_id, ClientName=domain, GenerateSecret=True,
        AllowedOAuthFlows=["code"], AllowedOAuthScopes=["openid"],
        AllowedOAuthFlowsUserPoolClient=True, SupportedIdentityProviders=["COGNITO"],
        CallbackURLs=["https://example.com"],
    )["UserPoolClient"]

    # Access-log groups of the app's environments are left behind by its delete.
    ctx.on_cleanup(lambda: _purge_logs(ctx, logs, app))
    ag3.create_app(
        AppName=app, Tags={"sim2real": CHECK},
        DefaultEnvironmentsConfiguration=[
            {"EnvironmentType": "PRODUCTION", "EnvironmentPermissionsConfig": {"ExecutionRoleArn": role_arn}},
            {"EnvironmentType": "PREVIEW", "EnvironmentPermissionsConfig": {"ExecutionRoleArn": role_arn}},
        ],
    )
    ctx.on_cleanup(_undo(lambda: _remove_app(ctx, ag3, app), "ResourceNotFoundException"))

    host_path = f"cognito-idp.{ctx.region}.amazonaws.com/{pool_id}"
    settings = {"ClientId": app_client["ClientId"], "ClientSecret": app_client["ClientSecret"]}
    code, msg = _refused(lambda: ag3.put_identity_provider_config(
        AppName=app, IdentityProviderName=_NAME,
        IdentityProviderConfig={"Oidc": {**settings, "IssuerUrl": f"http://{host_path}"}},
    ))
    ctx.on_cleanup(_undo(
        lambda: ag3.delete_identity_provider_config(AppName=app), "ResourceNotFoundException"))
    assert code == "ValidationException", f"a plain http issuer was refused with {code!r}: {msg!r}"
    assert msg == (
        f"1 validation error detected: Value 'http://{host_path}' at "
        "'identityProviderConfig.oidc.issuerUrl' failed to satisfy constraint: "
        "Member must satisfy regular expression pattern: https://.*"
    ), f"a plain http issuer was refused with message {msg!r}"

    unset = f"No identity provider configured for app '{app}'. Call PutIdentityProviderConfig first."
    code, msg = _refused(lambda: ag3.get_identity_provider_config(AppName=app))
    assert (code, msg) == ("ResourceNotFoundException", unset), (
        f"after the refused put the provider read as {code!r}: {msg!r}")

    put = _accepted_put(ag3, app, {**settings, "IssuerUrl": f"https://{host_path}"})
    assert put["Status"] in ("ACTIVE", "UPDATING"), f"https issuer put answered {put['Status']!r}"
    stored = _wait(ctx, lambda: _active(ag3, app), lambda c: c["Status"] == "ACTIVE",
                   "the https provider to become ACTIVE")
    issuer = (stored["IdentityProviderConfig"].get("Oidc") or {}).get("IssuerUrl")
    assert issuer == f"https://{host_path}", f"the accepted provider's issuer read back as {issuer!r}"
    assert stored["IdentityProviderName"] == _NAME, (
        f"the accepted provider's name read back as {stored['IdentityProviderName']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
