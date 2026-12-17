"""assume-role-with-web-identity-session-name-shapes-the-assumed-role-arn-and-id."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "assume-role-with-web-identity-session-name-shapes-the-assumed-role-arn-and-id"
GROUP = "web-identity-federation"
SERVICES = ["sts"]

COGNITO_FEDERATED = "cognito-identity.amazonaws.com"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _exchange(sts, role_arn: str, token: str, session_name: str) -> dict:
    """AssumeRoleWithWebIdentity, retried only while the new role's trust propagates."""
    seen = []
    for attempt in range(10):
        try:
            return sts.assume_role_with_web_identity(
                RoleArn=role_arn, RoleSessionName=session_name, WebIdentityToken=token,
                DurationSeconds=900,
            )
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            seen.append(code)
            if code != "AccessDenied" or attempt == 9:
                raise AssertionError(
                    f"AssumeRoleWithWebIdentity for session {session_name!r} was refused: {code!r} "
                    f"{exc.response['Error'].get('Message')!r} after {seen!r}"
                ) from exc
            time.sleep(min(2.0 * (attempt + 1), 8.0))
    raise AssertionError("unreachable")


def _signer(ctx, creds: dict):
    """An STS client signing with ``creds``, polled until the new key authenticates."""
    client = ctx.client("sts", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })
    for attempt in range(10):
        try:
            return client, client.get_caller_identity()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidClientTokenId" or attempt == 9:
                raise
            time.sleep(2.0)
    raise AssertionError("unreachable")


@tags("axis:happy-path", "cap:c7", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The RoleSessionName given to AssumeRoleWithWebIdentity is the last segment of the
    assumed-role ARN and the suffix of the assumed role id, per session, as the credentials sign.

    Reference: https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRoleWithWebIdentity.html
    """
    iam = ctx.client("iam")
    cognito = ctx.client("cognito-identity")
    sts = ctx.client("sts")
    marker = {"sim2real": CHECK}

    developer_provider = ctx.unique_name("login.dev.") + ".test"
    pool = cognito.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real_wif_").replace("-", "_"),
        AllowUnauthenticatedIdentities=False,
        DeveloperProviderName=developer_provider,
        IdentityPoolTags=marker,
    )
    pool_id = pool["IdentityPoolId"]
    ctx.on_cleanup(_teardown(lambda: cognito.delete_identity_pool(IdentityPoolId=pool_id),
                             "ResourceNotFoundException"))

    role_name = ctx.unique_name("sim2real-wif-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Federated": COGNITO_FEDERATED},
            "Action": "sts:AssumeRoleWithWebIdentity",
            "Condition": {
                "StringEquals": {f"{COGNITO_FEDERATED}:aud": pool_id},
                "ForAnyValue:StringLike": {f"{COGNITO_FEDERATED}:amr": "authenticated"},
            },
        }],
    }
    role = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                           Tags=[{"Key": k, "Value": v} for k, v in marker.items()])["Role"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    assert re.fullmatch(r"AROA[A-Z0-9]+", role["RoleId"]), (
        f"CreateRole returned a RoleId of unexpected shape: {role['RoleId']!r}"
    )

    login = cognito.get_open_id_token_for_developer_identity(
        IdentityPoolId=pool_id, Logins={developer_provider: "member-" + uuid.uuid4().hex[:8]},
        TokenDuration=900,
    )
    identity_id = login["IdentityId"]

    suffix = uuid.uuid4().hex[:8]
    names = [f"alpha-{suffix}", f"ops=beta,{suffix}.x@"]
    issued = {}
    for name in names:
        granted = _exchange(sts, role["Arn"], login["Token"], name)
        user = granted["AssumedRoleUser"]
        expected_arn = f"arn:aws:sts::{ctx.account}:assumed-role/{role_name}/{name}"
        assert user["Arn"] == expected_arn, (
            f"session {name!r}: AssumedRoleUser.Arn does not end in the session name: {user['Arn']!r}"
        )
        assert user["AssumedRoleId"] == f"{role['RoleId']}:{name}", (
            f"session {name!r}: AssumedRoleId is not '<role id>:<session name>': "
            f"{user['AssumedRoleId']!r}"
        )
        assert granted["SubjectFromWebIdentityToken"] == identity_id, (
            f"SubjectFromWebIdentityToken {granted.get('SubjectFromWebIdentityToken')!r} is not "
            "the identity the token was issued for"
        )
        assert granted["Audience"] == pool_id, (
            f"Audience {granted.get('Audience')!r} is not the identity pool id"
        )
        issued[name] = (expected_arn, user["AssumedRoleId"], granted["Credentials"])

    keys = {creds["AccessKeyId"] for _, _, creds in issued.values()}
    assert len(keys) == 2, "two sessions from one token share an access key id"

    for name, (expected_arn, role_user_id, creds) in issued.items():
        _, who = _signer(ctx, creds)
        assert who["Arn"] == expected_arn, (
            f"credentials of session {name!r} sign as {who['Arn']!r}, not their own session"
        )
        assert who["UserId"] == role_user_id, (
            f"credentials of session {name!r} carry UserId {who['UserId']!r}, not the AssumedRoleId"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
