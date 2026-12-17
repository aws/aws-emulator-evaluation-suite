"""web-identity-session-rejected-for-get-session-token-and-get-federation-token."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "web-identity-session-rejected-for-get-session-token-and-get-federation-token"
GROUP = "session-credentials"
SERVICES = ["sts"]

_SESSION = "wid-session"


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


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(
        f"expected the call to be refused, but it succeeded with keys: {sorted(answer)!r}"
    )


def _web_identity_session(sts, role_arn, token):
    """AssumeRoleWithWebIdentity, retried while the new role's trust policy propagates."""
    last = None
    for attempt in range(10):
        try:
            return sts.assume_role_with_web_identity(
                RoleArn=role_arn, RoleSessionName=_SESSION, WebIdentityToken=token,
                DurationSeconds=900,
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied":
                raise
            last = exc
        time.sleep(min(2 * (attempt + 1), 10))
    raise AssertionError(f"the role never accepted the identity pool's token: {last}")


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Credentials from AssumeRoleWithWebIdentity cannot mint further sessions: GetSessionToken and
    GetFederationToken refuse them even when the role's policy allows both actions.

    Reference: https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRoleWithWebIdentity.html
    """
    cid = ctx.client("cognito-identity")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    provider = ctx.unique_name("login.sim2real.mint-")
    pool_id = cid.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real_widmint_").replace("-", "_"),
        AllowUnauthenticatedIdentities=False,
        AllowClassicFlow=True,
        DeveloperProviderName=provider,
        IdentityPoolTags={"sim2real": CHECK},
    )["IdentityPoolId"]
    ctx.on_cleanup(_gone_ok(
        lambda: cid.delete_identity_pool(IdentityPoolId=pool_id), "ResourceNotFoundException"
    ))
    assert re.fullmatch(
        rf"{re.escape(ctx.region)}:[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}",
        pool_id,
    ), f"IdentityPoolId is not a region-prefixed UUID ({len(pool_id)} chars)"

    role = ctx.unique_name("sim2real-widmint-")[:64]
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
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    allow = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["sts:GetSessionToken", "sts:GetFederationToken"],
            "Resource": "*",
        }],
    }
    iam.put_role_policy(RoleName=role, PolicyName="allow-minting", PolicyDocument=json.dumps(allow))
    ctx.on_cleanup(_gone_ok(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="allow-minting"), "NoSuchEntity"
    ))

    token = cid.get_open_id_token_for_developer_identity(
        IdentityPoolId=pool_id, Logins={provider: "user-two"}
    )["Token"]
    keys = _web_identity_session(sts, role_arn, token)["Credentials"]
    as_session = ctx.client("sts", creds={
        "aws_access_key_id": keys["AccessKeyId"],
        "aws_secret_access_key": keys["SecretAccessKey"],
        "aws_session_token": keys["SessionToken"],
    })

    # Positive control: the same session credentials authenticate to STS.
    me = as_session.get_caller_identity()
    assert me["Arn"] == f"arn:aws:sts::{ctx.account}:assumed-role/{role}/{_SESSION}", (
        f"the web-identity session identifies as session {me['Arn'].split('/')[-1]!r}"
    )

    got = _refusal(lambda: as_session.get_session_token(DurationSeconds=900))
    assert got == ("AccessDenied", "Cannot call GetSessionToken with session credentials"), (
        f"GetSessionToken with web-identity session credentials answered {got!r}"
    )

    got = _refusal(lambda: as_session.get_federation_token(Name="fed-probe", DurationSeconds=900))
    assert got == ("AccessDenied", "Cannot call GetFederationToken with session credentials"), (
        f"GetFederationToken with web-identity session credentials answered {got!r}"
    )

    # The refusals left the session usable: its identity still resolves.
    again = as_session.get_caller_identity()
    assert again["Arn"] == me["Arn"], "the session's identity changed after the refused calls"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
