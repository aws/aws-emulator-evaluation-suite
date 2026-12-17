"""web-identity-exchange-needs-no-signature-while-assume-role-does."""
from __future__ import annotations

import json
import re
import time

from botocore import UNSIGNED
from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "web-identity-exchange-needs-no-signature-while-assume-role-does"
GROUP = "assume-role-with-web-identity"
SERVICES = ["sts"]

_COGNITO_ISSUER = "cognito-identity.amazonaws.com"
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_TEMP_KEY_ID = re.compile(r"ASIA[A-Z0-9]{16}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"expected the unsigned call to be refused, it returned {result!r}")


def _make_role(iam, name: str, pool_id: str) -> str:
    """A role only authenticated identities of the given identity pool may assume."""
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Federated": _COGNITO_ISSUER},
                "Action": "sts:AssumeRoleWithWebIdentity",
                "Condition": {
                    "StringEquals": {f"{_COGNITO_ISSUER}:aud": pool_id},
                    "ForAnyValue:StringLike": {f"{_COGNITO_ISSUER}:amr": "authenticated"},
                },
            }
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    return arn


def _exchange(anon, role_arn: str, session: str, token: str) -> dict:
    """AssumeRoleWithWebIdentity, retried only while a freshly created role propagates."""
    delay = 2.0
    for attempt in range(10):
        try:
            return anon.assume_role_with_web_identity(
                RoleArn=role_arn, RoleSessionName=session, WebIdentityToken=token
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 1.5, 10.0)
    raise AssertionError("unreachable")


@tags("axis:happy-path", "cap:c7", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An unsigned AssumeRoleWithWebIdentity carrying an identity pool token returns working
    credentials for the trusted role, while the same unsigned client is refused AssumeRole.
    """
    iam = ctx.client("iam")
    cognito = ctx.client("cognito-identity")
    anon = ctx.client("sts", config=Config(signature_version=UNSIGNED, retries={"max_attempts": 1}))

    provider = "login.sim2real.example"
    pool_id = cognito.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real_wiu_").replace("-", "_"),
        AllowUnauthenticatedIdentities=False,
        DeveloperProviderName=provider,
        IdentityPoolTags={"sim2real": CHECK},
    )["IdentityPoolId"]
    assert re.fullmatch(f"{re.escape(ctx.region)}:{_UUID}", pool_id), (
        f"unexpected identity pool id shape {pool_id!r}"
    )
    ctx.on_cleanup(
        _teardown(lambda: cognito.delete_identity_pool(IdentityPoolId=pool_id), "ResourceNotFoundException")
    )

    role_name = ctx.unique_name("sim2real-wiu-role-")
    role_arn = _make_role(iam, role_name, pool_id)
    assert role_arn == f"arn:aws:iam::{ctx.account}:role/{role_name}", f"unexpected role ARN shape {role_arn!r}"
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    minted = cognito.get_open_id_token_for_developer_identity(
        IdentityPoolId=pool_id, Logins={provider: ctx.unique_name("dev-user-")}
    )
    identity_id = minted["IdentityId"]
    assert re.fullmatch(f"{re.escape(ctx.region)}:{_UUID}", identity_id), (
        f"unexpected identity id shape {identity_id!r}"
    )
    token = minted["Token"]

    session = ctx.unique_name("wiu-")
    got = _exchange(anon, role_arn, session, token)

    expected_arn = f"arn:aws:sts::{ctx.account}:assumed-role/{role_name}/{session}"
    assert got["AssumedRoleUser"]["Arn"] == expected_arn, (
        f"expected AssumedRoleUser.Arn {expected_arn!r}, got {got['AssumedRoleUser']['Arn']!r}"
    )
    assert got["SubjectFromWebIdentityToken"] == identity_id, (
        f"expected the token subject to be the minted identity, got {got['SubjectFromWebIdentityToken']!r}"
    )
    assert got["Audience"] == pool_id, f"expected Audience to be the pool id, got {got['Audience']!r}"
    assert got["Provider"] == _COGNITO_ISSUER, f"expected Provider {_COGNITO_ISSUER!r}, got {got['Provider']!r}"

    creds = got["Credentials"]
    assert _TEMP_KEY_ID.fullmatch(creds["AccessKeyId"]), (
        f"expected a temporary ASIA access key id, got one of {len(creds['AccessKeyId'])} chars"
    )
    token_len = len(creds["SessionToken"])
    assert token_len >= 100, f"expected a session token of plausible length, got {token_len} chars"
    session_sts = ctx.client(
        "sts",
        creds={
            "aws_access_key_id": creds["AccessKeyId"],
            "aws_secret_access_key": creds["SecretAccessKey"],
            "aws_session_token": creds["SessionToken"],
        },
    )
    who = session_sts.get_caller_identity()
    assert who["Arn"] == expected_arn, f"expected the vended credentials to act as {expected_arn!r}, got {who['Arn']!r}"
    assert who["Account"] == ctx.account, "expected the vended credentials to belong to this account"

    refused = _refusal(
        lambda: anon.assume_role(RoleArn=role_arn, RoleSessionName=ctx.unique_name("wiu-ar-"))
    )
    assert refused == ("MissingAuthenticationToken", "Request is missing Authentication Token"), (
        f"expected an unsigned AssumeRole to be refused for its missing signature, got {refused!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
