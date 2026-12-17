"""assume-role-with-web-identity-defaults-to-a-one-hour-session."""
from __future__ import annotations

import json
import re
import time
from email.utils import parsedate_to_datetime

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "assume-role-with-web-identity-defaults-to-a-one-hour-session"
GROUP = "session-duration"
SERVICES = ["sts"]

_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"

# Expiration is stamped from the server clock; the Date header has whole-second precision.
_SLACK_S = 30


def _gone_ok(undo, *not_found: str):
    """A cleanup that runs ``undo()`` and raises on anything but the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _lifetime_s(answer) -> float:
    """Seconds between the response's Date header and the credentials' Expiration."""
    issued = parsedate_to_datetime(answer["ResponseMetadata"]["HTTPHeaders"]["date"])
    return (answer["Credentials"]["Expiration"] - issued).total_seconds()


def _exchange(sts, role_arn, token, session, **extra):
    """AssumeRoleWithWebIdentity, retried while the new role's trust policy propagates."""
    last = None
    for attempt in range(10):
        try:
            return sts.assume_role_with_web_identity(
                RoleArn=role_arn, RoleSessionName=session, WebIdentityToken=token, **extra
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied":
                raise
            last = exc
        time.sleep(min(2 * (attempt + 1), 10))
    raise AssertionError(f"the role never accepted the identity pool's token: {last}")


@tags("axis:happy-path", "cap:c4", "cap:c7", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """Credentials from AssumeRoleWithWebIdentity without DurationSeconds last one hour, even when
    the role allows two; an explicit 900 or 7200 seconds is honoured instead.

    Reference: https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRoleWithWebIdentity.html
    """
    cid = ctx.client("cognito-identity")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    provider = ctx.unique_name("login.sim2real.dev-")
    pool = cid.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real_wid_").replace("-", "_"),
        AllowUnauthenticatedIdentities=False,
        AllowClassicFlow=True,
        DeveloperProviderName=provider,
        IdentityPoolTags={"sim2real": CHECK},
    )
    pool_id = pool["IdentityPoolId"]
    assert re.fullmatch(rf"{re.escape(ctx.region)}:{_UUID}", pool_id), (
        f"IdentityPoolId is not a region-prefixed UUID ({len(pool_id)} chars)"
    )
    ctx.on_cleanup(_gone_ok(
        lambda: cid.delete_identity_pool(IdentityPoolId=pool_id), "ResourceNotFoundException"
    ))

    role = ctx.unique_name("sim2real-widdur-")[:64]
    trust = {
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
    }
    created = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        MaxSessionDuration=7200,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert re.fullmatch(r"AROA[A-Z0-9]{17}", created["RoleId"]), (
        f"RoleId does not carry the AROA role prefix ({created['RoleId'][:4]!r}, "
        f"{len(created['RoleId'])} chars)"
    )
    read_back = iam.get_role(RoleName=role)["Role"]
    assert read_back["MaxSessionDuration"] == 7200, (
        f"role MaxSessionDuration read back as {read_back['MaxSessionDuration']!r}, expected 7200"
    )

    def token():
        return cid.get_open_id_token_for_developer_identity(
            IdentityPoolId=pool_id, Logins={provider: "user-one"}
        )

    first = token()
    assert re.fullmatch(rf"{re.escape(ctx.region)}:{_UUID}", first["IdentityId"]), (
        f"IdentityId is not a region-prefixed UUID ({len(first['IdentityId'])} chars)"
    )
    default = _exchange(sts, created["Arn"], first["Token"], "default-length")
    lifetime = _lifetime_s(default)
    assert abs(lifetime - 3600) <= _SLACK_S, (
        f"credentials with no DurationSeconds expire {lifetime:.0f}s after issue, expected 3600s"
    )
    assert default["SubjectFromWebIdentityToken"] == first["IdentityId"], (
        "SubjectFromWebIdentityToken is not the identity the token was issued for"
    )
    assert default["Audience"] == pool_id, "Audience is not the identity pool the token names"

    short = _exchange(sts, created["Arn"], token()["Token"], "short-length", DurationSeconds=900)
    assert abs(_lifetime_s(short) - 900) <= _SLACK_S, (
        f"DurationSeconds=900 gave credentials lasting {_lifetime_s(short):.0f}s"
    )
    long_ = _exchange(sts, created["Arn"], token()["Token"], "long-length", DurationSeconds=7200)
    assert abs(_lifetime_s(long_) - 7200) <= _SLACK_S, (
        f"DurationSeconds=7200 on a role allowing 7200 gave credentials lasting "
        f"{_lifetime_s(long_):.0f}s"
    )

    keys = default["Credentials"]
    as_session = ctx.client("sts", creds={
        "aws_access_key_id": keys["AccessKeyId"],
        "aws_secret_access_key": keys["SecretAccessKey"],
        "aws_session_token": keys["SessionToken"],
    })
    me = as_session.get_caller_identity()
    want_arn = f"arn:aws:sts::{ctx.account}:assumed-role/{role}/default-length"
    assert me["Arn"] == want_arn, (
        f"the default-length credentials identify as session {me['Arn'].split('/')[-1]!r}"
    )
    assert me["UserId"] == f"{created['RoleId']}:default-length", (
        f"UserId session part was {me['UserId'].split(':')[-1]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
