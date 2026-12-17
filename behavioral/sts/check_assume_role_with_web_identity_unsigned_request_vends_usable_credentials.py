"""assume-role-with-web-identity-unsigned-request-vends-usable-credentials."""
from __future__ import annotations

import json
import time

from botocore import UNSIGNED
from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "assume-role-with-web-identity-unsigned-request-vends-usable-credentials"
GROUP = "web-identity-federation"
SERVICES = ["sts"]

_ISSUER = "cognito-identity.amazonaws.com"
_NO_AUTH_MESSAGE = "Request is missing Authentication Token"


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


def _refusal(fn) -> tuple:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _exchange(sts_anon, **kwargs) -> dict:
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


@tags("axis:happy-path", "cap:c7", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A request carrying no AWS signature at all exchanges an identity pool token for role
    credentials, while the same unsigned client is refused an ordinary STS call.

    Reference: https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRoleWithWebIdentity.html
    """
    ci = ctx.client("cognito-identity")
    iam = ctx.client("iam")
    sts_anon = ctx.client("sts", config=Config(signature_version=UNSIGNED))

    provider = ctx.unique_name("sim2real-unsigned-dev-")
    pool_id = ci.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real_unsigned_pool_").replace("-", "_"),
        AllowUnauthenticatedIdentities=False,
        DeveloperProviderName=provider,
        IdentityPoolTags={"sim2real": CHECK},
    )["IdentityPoolId"]
    ctx.on_cleanup(_teardown(lambda p=pool_id: ci.delete_identity_pool(IdentityPoolId=p),
                             "ResourceNotFoundException"))

    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Federated": _ISSUER},
            "Action": "sts:AssumeRoleWithWebIdentity",
            "Condition": {
                "StringEquals": {f"{_ISSUER}:aud": pool_id},
                "ForAnyValue:StringLike": {f"{_ISSUER}:amr": "authenticated"},
            },
        }],
    }
    role_name = ctx.unique_name("sim2real-unsigned-role-")[:64]
    role = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]
    ctx.on_cleanup(_teardown(lambda n=role_name: iam.delete_role(RoleName=n), "NoSuchEntity"))

    minted = ci.get_open_id_token_for_developer_identity(
        IdentityPoolId=pool_id, Logins={provider: ctx.unique_name("user-")},
    )
    identity_id = minted["IdentityId"]

    # The unsigned client really carries no credentials: an operation that needs them is refused.
    got = _refusal(lambda: sts_anon.get_caller_identity())
    assert got == ("MissingAuthenticationToken", _NO_AUTH_MESSAGE), (
        f"an unsigned GetCallerIdentity should be refused as "
        f"('MissingAuthenticationToken', {_NO_AUTH_MESSAGE!r}), got {got!r}"
    )

    session = ctx.unique_name("unsigned-")[:64]
    resp = _exchange(
        sts_anon, RoleArn=role["Arn"], RoleSessionName=session, WebIdentityToken=minted["Token"],
    )
    assert resp["SubjectFromWebIdentityToken"] == identity_id, (
        f"the session subject should be the token's identity {identity_id!r}, "
        f"got {resp['SubjectFromWebIdentityToken']!r}"
    )
    assert resp["AssumedRoleUser"]["AssumedRoleId"] == f"{role['RoleId']}:{session}", (
        f"AssumedRoleId should be the role id joined to session {session!r}, "
        f"got {resp['AssumedRoleUser']['AssumedRoleId']!r}"
    )

    # Independent read: the vended keys sign a call that resolves to the assumed role session.
    creds = resp["Credentials"]
    sts_session = ctx.client("sts", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })
    who = sts_session.get_caller_identity()
    assert who["Arn"] == resp["AssumedRoleUser"]["Arn"], (
        f"the vended credentials should act as {resp['AssumedRoleUser']['Arn']!r}, "
        f"got {who['Arn']!r}"
    )
    assert who["Account"] == ctx.account, (
        "the vended credentials resolve to a different account than the role's own"
    )
    assert who["UserId"] == resp["AssumedRoleUser"]["AssumedRoleId"], (
        f"GetCallerIdentity UserId {who['UserId']!r} should equal the AssumedRoleId "
        f"{resp['AssumedRoleUser']['AssumedRoleId']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
