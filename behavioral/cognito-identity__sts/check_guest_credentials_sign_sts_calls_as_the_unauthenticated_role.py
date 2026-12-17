"""guest-credentials-sign-sts-calls-as-the-unauthenticated-role."""
from __future__ import annotations

import json
import time

from botocore import UNSIGNED
from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "guest-credentials-sign-sts-calls-as-the-unauthenticated-role"
GROUP = "enhanced-flow-credentials"
SERVICES = ["cognito-identity", "sts"]

_TAG = "guest-credentials-at-sts"
_FEDERATED = "cognito-identity.amazonaws.com"
# The session name Cognito gives the role session it opens for GetCredentialsForIdentity.
_COGNITO_SESSION = "CognitoIdentityCredentials"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _bounded(fn, transient: tuple[str, ...]):
    """``fn()``, retried at most 10 times with backoff while a new role propagates."""
    delay = 1.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in transient or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError("unreachable")


@tags("axis:happy-path", "cap:c7", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A guest identity's GetCredentialsForIdentity credentials, fetched with the same empty Logins
    as GetId, sign STS calls as the unauthenticated role's Cognito session in this account.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/authentication-flow.html
    """
    ci = ctx.client("cognito-identity")
    ci_unsigned = ctx.client("cognito-identity", config=Config(signature_version=UNSIGNED))
    sts = ctx.client("sts")
    iam = ctx.client("iam")

    pool_id = ci.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real_xsvc_gueststs").replace("-", "_"),
        AllowUnauthenticatedIdentities=True,
        IdentityPoolTags={"sim2real": _TAG},
    )["IdentityPoolId"]
    ctx.on_cleanup(_teardown(lambda: ci.delete_identity_pool(IdentityPoolId=pool_id),
                             "ResourceNotFoundException"))

    role = ctx.unique_name("sim2real-xsvc-guest-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Federated": _FEDERATED},
            "Action": "sts:AssumeRoleWithWebIdentity",
            "Condition": {
                "StringEquals": {f"{_FEDERATED}:aud": pool_id},
                "ForAnyValue:StringLike": {f"{_FEDERATED}:amr": "unauthenticated"},
            },
        }],
    }
    created = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": _TAG}],
    )["Role"]
    ctx.on_cleanup(_teardown(lambda: _delete_role(iam, role), "NoSuchEntity"))

    _bounded(lambda: ci.set_identity_pool_roles(
        IdentityPoolId=pool_id, Roles={"unauthenticated": created["Arn"]}),
        ("InvalidParameterException", "AccessDeniedException"))

    logins: dict = {}
    identity_id = ci_unsigned.get_id(IdentityPoolId=pool_id, Logins=logins)["IdentityId"]
    vended = _bounded(lambda: ci_unsigned.get_credentials_for_identity(
        IdentityId=identity_id, Logins=logins),
        ("InvalidIdentityPoolConfigurationException", "NotAuthorizedException"))
    assert vended["IdentityId"] == identity_id, (
        f"credentials were vended for {vended['IdentityId']!r}, not the identity GetId returned"
    )
    creds = vended["Credentials"]
    missing = {"AccessKeyId", "SecretKey", "SessionToken", "Expiration"} - set(creds)
    assert not missing, f"the vended Credentials lack {sorted(missing)!r}"

    owner = sts.get_access_key_info(AccessKeyId=creds["AccessKeyId"])
    assert owner["Account"] == ctx.account, (
        "STS attributes the vended access key to another account"
    )

    sts_vended = ctx.client("sts", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretKey"],
        "aws_session_token": creds["SessionToken"],
    })
    caller = _bounded(sts_vended.get_caller_identity, ("InvalidClientTokenId",))
    assert caller["Account"] == ctx.account, "the vended session signs for another account"
    assert caller["UserId"] == f"{created['RoleId']}:{_COGNITO_SESSION}", (
        f"the session's user id {caller['UserId']!r} is not the role id with Cognito's session name"
    )
    assert caller["Arn"].endswith(f":assumed-role/{role}/{_COGNITO_SESSION}"), (
        f"the vended credentials sign as {caller['Arn']!r}, not the unauthenticated role"
    )

    again = ci_unsigned.get_credentials_for_identity(IdentityId=identity_id, Logins=logins)
    assert again["IdentityId"] == identity_id, (
        f"a repeat request moved the guest to {again['IdentityId']!r}"
    )
    repeat_caller = ctx.client("sts", creds={
        "aws_access_key_id": again["Credentials"]["AccessKeyId"],
        "aws_secret_access_key": again["Credentials"]["SecretKey"],
        "aws_session_token": again["Credentials"]["SessionToken"],
    }).get_caller_identity()
    assert repeat_caller["Arn"] == caller["Arn"], (
        f"repeat credentials sign as {repeat_caller['Arn']!r}, not {caller['Arn']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
