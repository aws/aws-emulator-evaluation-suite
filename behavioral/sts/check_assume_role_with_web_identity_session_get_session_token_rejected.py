"""assume-role-with-web-identity-session-get-session-token-rejected."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "assume-role-with-web-identity-session-get-session-token-rejected"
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


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Credentials from AssumeRoleWithWebIdentity cannot call GetSessionToken, even when the role's
    own policy allows it, while the same session still authenticates GetCallerIdentity.

    Reference: https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRoleWithWebIdentity.html
    """
    iam = ctx.client("iam")
    cognito = ctx.client("cognito-identity")
    sts = ctx.client("sts")
    marker = {"sim2real": CHECK}

    developer_provider = ctx.unique_name("login.dev.") + ".test"
    pool_id = cognito.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real_wif_").replace("-", "_"),
        AllowUnauthenticatedIdentities=False,
        DeveloperProviderName=developer_provider,
        IdentityPoolTags=marker,
    )["IdentityPoolId"]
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
    # The role itself is allowed the call, so only the credential type can refuse it.
    allow = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "sts:GetSessionToken", "Resource": "*"}]}
    iam.put_role_policy(RoleName=role_name, PolicyName="allow-session-token",
                        PolicyDocument=json.dumps(allow))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="allow-session-token"),
        "NoSuchEntity"))

    token = cognito.get_open_id_token_for_developer_identity(
        IdentityPoolId=pool_id, Logins={developer_provider: "member-" + uuid.uuid4().hex[:8]},
        TokenDuration=900,
    )["Token"]
    session_name = "wif-" + uuid.uuid4().hex[:10]
    granted = _exchange(sts, role["Arn"], token, session_name)
    session, who = _signer(ctx, granted["Credentials"])
    expected_arn = f"arn:aws:sts::{ctx.account}:assumed-role/{role_name}/{session_name}"
    assert who["Arn"] == expected_arn, (
        f"the web identity session does not sign as its role session: {who['Arn']!r}"
    )

    try:
        minted = session.get_session_token(DurationSeconds=900)
    except ClientError as exc:
        refusal = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
    else:
        raise AssertionError(
            "GetSessionToken succeeded with web identity session credentials, expiring "
            f"{minted.get('Credentials', {}).get('Expiration')!r}"
        )
    assert refusal == ("AccessDenied", "Cannot call GetSessionToken with session credentials"), (
        f"GetSessionToken from a web identity session answered {refusal!r}"
    )

    again = session.get_caller_identity()
    assert again["Arn"] == expected_arn, (
        f"after the refusal the web identity session signs as {again['Arn']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
