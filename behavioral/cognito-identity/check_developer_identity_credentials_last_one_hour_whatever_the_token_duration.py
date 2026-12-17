"""developer-identity-credentials-last-one-hour-whatever-the-token-duration."""
from __future__ import annotations

import base64
import json
import re
import time
import uuid
from datetime import datetime, timezone
from urllib.parse import urlparse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "developer-identity-credentials-last-one-hour-whatever-the-token-duration"
GROUP = "credential-lifetime"
SERVICES = ["cognito-identity"]

# Enhanced-flow credentials are documented as valid for one hour.
_CREDENTIAL_LIFETIME_S = 3600
# A developer token without TokenDuration lasts 15 minutes; 86400 s is the largest allowed.
_DEFAULT_TOKEN_S = 900
_LONGEST_TOKEN_S = 86400
# Clock skew between this host and the service, plus request latency, either side.
_SLACK_S = 120
_GUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _undo(delete, *gone_codes: str):
    """Teardown that runs ``delete`` and tolerates only the resource's own not-found codes."""

    def _go() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _go


def _login_key(issuer: str) -> str:
    """The Logins key for a token: its issuer host, without the URL scheme the claim carries."""
    parsed = urlparse(issuer)
    return parsed.netloc if parsed.scheme else issuer


def _jwt_body(token: str) -> dict:
    """The decoded claim set of a compact JWT."""
    segment = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4)))


def _trust(pool_id: str) -> str:
    """Trust policy letting authenticated identities of ``pool_id`` assume the role."""
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Federated": "cognito-identity.amazonaws.com"},
            "Action": "sts:AssumeRoleWithWebIdentity",
            "Condition": {
                "StringEquals": {"cognito-identity.amazonaws.com:aud": pool_id},
                "ForAnyValue:StringLike": {"cognito-identity.amazonaws.com:amr": "authenticated"},
            },
        }],
    })


def _vend(ci, identity_id: str, logins: dict, ctx):
    """(credentials, instant just before the answering call); waits out role propagation."""
    left = ctx.time_left()
    deadline = time.monotonic() + (90.0 if left is None else max(5.0, min(90.0, left - 30.0)))
    pause = 1.0
    for _ in range(10):
        started = datetime.now(timezone.utc)
        try:
            answer = ci.get_credentials_for_identity(IdentityId=identity_id, Logins=logins)
            return answer, started
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidIdentityPoolConfigurationException":
                raise
            if time.monotonic() > deadline:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    raise AssertionError("credentials were still refused after 10 attempts")


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Credentials a developer-authenticated identity gets from GetCredentialsForIdentity expire one
    hour after issue, whether its OpenID token lasts the default 15 minutes or the maximum 24 hours.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/authentication-flow.html
    """
    ci = ctx.client("cognito-identity")
    iam = ctx.client("iam")

    role_name = ctx.unique_name("sim2real-devttl-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=_trust("pending"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[\w-]*:iam::{ctx.account}:role/{re.escape(role_name)}", role_arn), (
        f"role ARN {role_arn!r} is not arn:<partition>:iam::<account>:role/<name>"
    )

    provider = f"login.{ctx.unique_name('sim2real.devttl.')}"
    pool_id = ci.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real_devttl_"),
        AllowUnauthenticatedIdentities=False,
        DeveloperProviderName=provider,
        IdentityPoolTags={"sim2real": CHECK},
    )["IdentityPoolId"]
    ctx.on_cleanup(
        _undo(lambda: ci.delete_identity_pool(IdentityPoolId=pool_id), "ResourceNotFoundException")
    )
    assert re.fullmatch(rf"{re.escape(ctx.region)}:{_GUID}", pool_id), (
        f"identity pool id {pool_id!r} is not '<region>:<guid>'"
    )
    iam.update_assume_role_policy(RoleName=role_name, PolicyDocument=_trust(pool_id))
    ci.set_identity_pool_roles(IdentityPoolId=pool_id, Roles={"authenticated": role_arn})

    user = f"member-{uuid.uuid4().hex[:10]}"
    long_lived = ci.get_open_id_token_for_developer_identity(
        IdentityPoolId=pool_id, Logins={provider: user}, TokenDuration=_LONGEST_TOKEN_S
    )
    identity_id = long_lived["IdentityId"]
    assert re.fullmatch(r"[\w-]+:[0-9a-f-]+", identity_id), f"IdentityId {identity_id!r} is malformed"
    long_claims = _jwt_body(long_lived["Token"])
    assert long_claims["exp"] - long_claims["iat"] == _LONGEST_TOKEN_S, (
        f"the token asked for {_LONGEST_TOKEN_S}s lasts {long_claims['exp'] - long_claims['iat']}s"
    )
    assert long_claims["sub"] == identity_id, "the developer token names another identity"

    short_lived = ci.get_open_id_token_for_developer_identity(
        IdentityPoolId=pool_id, Logins={provider: user}
    )
    assert short_lived["IdentityId"] == identity_id, "the same developer user moved identity"
    short_claims = _jwt_body(short_lived["Token"])
    assert short_claims["exp"] - short_claims["iat"] == _DEFAULT_TOKEN_S, (
        f"a token without TokenDuration lasts {short_claims['exp'] - short_claims['iat']}s, "
        f"expected {_DEFAULT_TOKEN_S}s"
    )

    sts_arn = ctx.client("sts").get_caller_identity()["Arn"]
    partition = sts_arn.split(":")[1]
    session_prefix = f"arn:{partition}:sts::{ctx.account}:assumed-role/{role_name}/"

    for label, token, claims in (
        ("15-minute", short_lived["Token"], short_claims),
        ("24-hour", long_lived["Token"], long_claims),
    ):
        answer, started = _vend(ci, identity_id, {_login_key(claims["iss"]): token}, ctx)
        assert answer["IdentityId"] == identity_id, (
            f"the {label} token vended for another identity ({answer['IdentityId']!r})"
        )
        creds = answer["Credentials"]
        lifetime = (creds["Expiration"] - started).total_seconds()
        assert abs(lifetime - _CREDENTIAL_LIFETIME_S) <= _SLACK_S, (
            f"credentials from the {label} token expire {lifetime:.0f}s after issue, expected "
            f"{_CREDENTIAL_LIFETIME_S}s within {_SLACK_S}s"
        )
        caller = ctx.client("sts", creds={
            "aws_access_key_id": creds["AccessKeyId"],
            "aws_secret_access_key": creds["SecretKey"],
            "aws_session_token": creds["SessionToken"],
        }).get_caller_identity()
        assert caller["Arn"].startswith(session_prefix), (
            f"credentials from the {label} token act as {caller['Arn']!r}, not a session of the "
            f"pool's authenticated role"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
