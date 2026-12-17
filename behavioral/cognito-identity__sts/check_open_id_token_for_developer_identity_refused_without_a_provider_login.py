"""open-id-token-for-developer-identity-refused-without-a-provider-login."""
from __future__ import annotations

import base64
import json
import re
import time

from botocore import UNSIGNED
from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "open-id-token-for-developer-identity-refused-without-a-provider-login"
GROUP = "developer-basic-flow"
SERVICES = ["cognito-identity", "sts"]

_ISSUER_KEY = "cognito-identity.amazonaws.com"
_ID_SHAPE = r"[\w-]+:[0-9a-f-]+"


def _refusal(call) -> tuple[str, str]:
    """(code, message) that ``call`` is refused with; an accepted call raises."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"].get("Code", ""), exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _undo(delete, *gone: str):
    """Cleanup that runs ``delete`` and tolerates only the resource's not-found codes."""

    def _run() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return _run


def _payload(jwt: str) -> dict:
    """Decoded claims of a compact JWT."""
    part = jwt.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))


def _drop_role(iam, role: str) -> None:
    iam.delete_role(RoleName=role)


def _exchange(sts, role_arn: str, token: str, session: str) -> dict:
    """AssumeRoleWithWebIdentity, retried while a freshly created role's trust policy propagates."""
    pause = 1.0
    for attempt in range(10):
        try:
            return sts.assume_role_with_web_identity(
                RoleArn=role_arn, RoleSessionName=session, WebIdentityToken=token
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError("trust policy never took effect")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An authenticated developer identity gets no GetOpenIdToken without a login nor with its own
    Cognito-issued token as one; only the signed developer request renews a token STS exchanges.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/authentication-flow.html
    """
    ci = ctx.client("cognito-identity")
    ci_anon = ctx.client("cognito-identity", config=Config(signature_version=UNSIGNED))
    sts_anon = ctx.client("sts", config=Config(signature_version=UNSIGNED))
    iam = ctx.client("iam")

    developer = f"auth.{ctx.unique_name('sim2real-xsvc-oidlogin')}"
    member = ctx.unique_name("dev-member-")
    pool_id = ci.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real_xsvc_oidlogin").replace("-", "_"),
        AllowUnauthenticatedIdentities=False,
        AllowClassicFlow=True,
        DeveloperProviderName=developer,
        IdentityPoolTags={"sim2real": CHECK},
    )["IdentityPoolId"]
    ctx.on_cleanup(_undo(lambda: ci.delete_identity_pool(IdentityPoolId=pool_id),
                         "ResourceNotFoundException"))
    assert re.fullmatch(rf"{re.escape(ctx.region)}:[0-9a-f-]+", pool_id), (
        f"identity pool id {pool_id!r} is not '<region>:<guid>'"
    )

    role = ctx.unique_name("sim2real-xsvc-oidlogin-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Federated": _ISSUER_KEY},
            "Action": "sts:AssumeRoleWithWebIdentity",
            "Condition": {
                "StringEquals": {f"{_ISSUER_KEY}:aud": pool_id},
                "ForAnyValue:StringLike": {f"{_ISSUER_KEY}:amr": "authenticated"},
            },
        }],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: _drop_role(iam, role), "NoSuchEntity"))

    issued = ci.get_open_id_token_for_developer_identity(
        IdentityPoolId=pool_id, Logins={developer: member}
    )
    identity_id = issued["IdentityId"]
    developer_token = issued["Token"]
    assert re.fullmatch(_ID_SHAPE, identity_id) and identity_id.startswith(f"{ctx.region}:"), (
        f"developer identity id {identity_id!r} is malformed"
    )
    assert developer_token.count(".") == 2, "the developer token is not a compact JWT"

    bare = _refusal(lambda: ci_anon.get_open_id_token(IdentityId=identity_id))
    assert bare == ("NotAuthorizedException", f"Access to Identity '{identity_id}' is forbidden."), (
        f"GetOpenIdToken with no login for an authenticated identity answered {bare!r}"
    )
    own_token = _refusal(lambda: ci_anon.get_open_id_token(
        IdentityId=identity_id, Logins={_ISSUER_KEY: developer_token}
    ))
    assert own_token == ("NotAuthorizedException", "Invalid login token. Can't pass in a Cognito token."), (
        f"GetOpenIdToken with the identity's own Cognito token as its login answered {own_token!r}"
    )

    logins = ci.describe_identity(IdentityId=identity_id).get("Logins")
    assert logins == [developer], (
        f"after both refusals the identity lists logins {logins!r}, expected only the developer one"
    )

    renewed = ci.get_open_id_token_for_developer_identity(
        IdentityPoolId=pool_id, IdentityId=identity_id, Logins={developer: member}
    )
    assert renewed["IdentityId"] == identity_id, (
        f"the signed developer request renewed a token for {renewed['IdentityId']!r}"
    )
    token = renewed["Token"]
    claims = _payload(token)
    assert claims.get("sub") == identity_id and claims.get("aud") == pool_id, (
        f"the new token names sub/aud {claims.get('sub')!r}/{claims.get('aud')!r}"
    )
    assert "authenticated" in claims.get("amr", []), (
        f"the new token carries amr {claims.get('amr')!r}, expected an authenticated one"
    )

    session = "developer-login-session"
    assumed = _exchange(sts_anon, role_arn, token, session)
    assert assumed["SubjectFromWebIdentityToken"] == identity_id, (
        "STS resolved the token to a subject other than the developer identity"
    )
    assert assumed["Audience"] == pool_id, "STS resolved the token to another audience"
    keys = assumed["Credentials"]
    caller = ctx.client("sts", creds={
        "aws_access_key_id": keys["AccessKeyId"],
        "aws_secret_access_key": keys["SecretAccessKey"],
        "aws_session_token": keys["SessionToken"],
    }).get_caller_identity()
    assert caller["Account"] == ctx.account, "the exchanged session belongs to another account"
    assert caller["Arn"].endswith(f":assumed-role/{role}/{session}"), (
        f"the exchanged session signs as {caller['Arn']!r}, not the trusting role"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
