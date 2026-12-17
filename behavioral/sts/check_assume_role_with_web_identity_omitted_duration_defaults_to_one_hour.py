"""assume-role-with-web-identity-omitted-duration-defaults-to-one-hour."""
from __future__ import annotations

import json
import time
from email.utils import parsedate_to_datetime

from botocore import UNSIGNED
from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "assume-role-with-web-identity-omitted-duration-defaults-to-one-hour"
GROUP = "web-identity-federation"
SERVICES = ["sts"]

_ISSUER = "cognito-identity.amazonaws.com"
# The role allows two hours, so a one-hour session without DurationSeconds is the default, not the cap.
_ROLE_MAX_S = 7200
_SLACK_S = 5


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _assume(sts_anon, **kwargs) -> dict:
    """AssumeRoleWithWebIdentity, retried only while the new role's trust is not yet visible."""
    delay = 2.0
    for attempt in range(10):
        try:
            return sts_anon.assume_role_with_web_identity(**kwargs)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)
    raise AssertionError("unreachable")


def _lifetime_s(resp: dict) -> float:
    """Seconds from the response's own Date header to the credentials' Expiration."""
    issued = parsedate_to_datetime(resp["ResponseMetadata"]["HTTPHeaders"]["date"])
    return (resp["Credentials"]["Expiration"] - issued).total_seconds()


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """With DurationSeconds omitted the web identity session lasts one hour, though the role allows
    two; an explicit 900 or 7200 is honoured, so the hour is the default rather than a ceiling.

    Reference: https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRoleWithWebIdentity.html
    """
    ci = ctx.client("cognito-identity")
    iam = ctx.client("iam")
    sts_anon = ctx.client("sts", config=Config(signature_version=UNSIGNED))

    provider = ctx.unique_name("sim2real-dflt-dev-")
    pool_id = ci.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real_dflt_pool_").replace("-", "_"),
        AllowUnauthenticatedIdentities=False,
        DeveloperProviderName=provider,
        IdentityPoolTags={"sim2real": CHECK},
    )["IdentityPoolId"]
    ctx.on_cleanup(_teardown(lambda p=pool_id: ci.delete_identity_pool(IdentityPoolId=p),
                             "ResourceNotFoundException"))

    trust = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Federated": _ISSUER},
            "Action": "sts:AssumeRoleWithWebIdentity",
            "Condition": {"StringEquals": {f"{_ISSUER}:aud": pool_id}},
        }],
    })
    role_name = ctx.unique_name("sim2real-dflt-role-")[:64]
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=trust,
        MaxSessionDuration=_ROLE_MAX_S,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=role_name: iam.delete_role(RoleName=n), "NoSuchEntity"))

    read_max = iam.get_role(RoleName=role_name)["Role"]["MaxSessionDuration"]
    assert read_max == _ROLE_MAX_S, f"role MaxSessionDuration should read {_ROLE_MAX_S}, got {read_max!r}"

    token = ci.get_open_id_token_for_developer_identity(
        IdentityPoolId=pool_id, Logins={provider: ctx.unique_name("user-")}, TokenDuration=900,
    )["Token"]

    def lifetime(label: str, **extra) -> float:
        resp = _assume(sts_anon, RoleArn=role_arn, RoleSessionName=ctx.unique_name(label)[:64],
                       WebIdentityToken=token, **extra)
        return _lifetime_s(resp)

    default_s = lifetime("dflt-")
    assert abs(default_s - 3600) <= _SLACK_S, (
        f"with DurationSeconds omitted the session should last 3600 s, got {default_s:.0f} s"
    )

    short_s = lifetime("short-", DurationSeconds=900)
    assert abs(short_s - 900) <= _SLACK_S, (
        f"DurationSeconds=900 should yield a 900 s session, got {short_s:.0f} s"
    )

    long_s = lifetime("long-", DurationSeconds=_ROLE_MAX_S)
    assert abs(long_s - _ROLE_MAX_S) <= _SLACK_S, (
        f"DurationSeconds={_ROLE_MAX_S} should yield a {_ROLE_MAX_S} s session, got {long_s:.0f} s"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
