"""credentials-refused-until-roles-set-and-after-roles-removed."""
from __future__ import annotations

import base64
import json
import time

from botocore import UNSIGNED
from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "credentials-refused-until-roles-set-and-after-roles-removed"
GROUP = "enhanced-flow-credentials"
SERVICES = ["cognito-identity", "sts"]

_TAG = "pool-roles-required"
_FEDERATED = "cognito-identity.amazonaws.com"
_NO_ROLES = (
    "InvalidIdentityPoolConfigurationException",
    "Invalid identity pool configuration. Check assigned IAM roles for this pool.",
)


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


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


def _issuer_key(token: str) -> str:
    """The Logins key a Cognito token is presented under: its ``iss`` claim without the scheme."""
    payload = token.split(".")[1]
    claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    return claims["iss"].removeprefix("https://")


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


def _sts_for(ctx, creds: dict):
    return ctx.client("sts", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretKey"],
        "aws_session_token": creds["SessionToken"],
    })


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetCredentialsForIdentity vends nothing while the pool has no IAM roles, vends the role's STS
    session once one is set, and refuses again after removal while issued sessions stay valid.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/authentication-flow.html
    """
    ci = ctx.client("cognito-identity")
    ci_unsigned = ctx.client("cognito-identity", config=Config(signature_version=UNSIGNED))
    iam = ctx.client("iam")

    provider = f"login.{ctx.unique_name('sim2real-xsvc-roles')}"
    pool_id = ci.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real_xsvc_roles").replace("-", "_"),
        AllowUnauthenticatedIdentities=False,
        DeveloperProviderName=provider,
        IdentityPoolTags={"sim2real": _TAG},
    )["IdentityPoolId"]
    ctx.on_cleanup(_teardown(lambda: ci.delete_identity_pool(IdentityPoolId=pool_id),
                             "ResourceNotFoundException"))

    role = ctx.unique_name("sim2real-xsvc-roles-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Federated": _FEDERATED},
            "Action": "sts:AssumeRoleWithWebIdentity",
            "Condition": {
                "StringEquals": {f"{_FEDERATED}:aud": pool_id},
                "ForAnyValue:StringLike": {f"{_FEDERATED}:amr": "authenticated"},
            },
        }],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": _TAG}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _delete_role(iam, role), "NoSuchEntity"))

    minted = ci.get_open_id_token_for_developer_identity(
        IdentityPoolId=pool_id, Logins={provider: ctx.unique_name("member-")})
    identity_id = minted["IdentityId"]
    request = {"IdentityId": identity_id, "Logins": {_issuer_key(minted["Token"]): minted["Token"]}}

    refused = _refusal(lambda: ci_unsigned.get_credentials_for_identity(**request))
    assert refused == _NO_ROLES, f"a pool with no roles answered {refused!r}"
    assert ci.get_identity_pool_roles(IdentityPoolId=pool_id).get("Roles", {}) == {}, (
        "the pool reports roles it was never given"
    )

    _bounded(lambda: ci.set_identity_pool_roles(
        IdentityPoolId=pool_id, Roles={"authenticated": role_arn}),
        ("InvalidParameterException", "AccessDeniedException"))
    vended = _bounded(lambda: ci_unsigned.get_credentials_for_identity(**request),
                      ("InvalidIdentityPoolConfigurationException", "NotAuthorizedException"))
    assert vended["IdentityId"] == identity_id, f"vended for {vended['IdentityId']!r}"
    issued = _sts_for(ctx, vended["Credentials"])
    arn = _bounded(issued.get_caller_identity, ("InvalidClientTokenId",))["Arn"]
    assert f":assumed-role/{role}/" in arn, f"the vended session signs as {arn!r}, not the role"

    ci.set_identity_pool_roles(IdentityPoolId=pool_id, Roles={})
    assert ci.get_identity_pool_roles(IdentityPoolId=pool_id).get("Roles", {}) == {}, (
        "the pool still reports roles after they were removed"
    )
    again = _refusal(lambda: ci_unsigned.get_credentials_for_identity(**request))
    assert again == _NO_ROLES, f"after the roles were removed the pool answered {again!r}"

    still = issued.get_caller_identity()["Arn"]
    assert still == arn, (
        f"a session issued before the roles were removed now signs as {still!r}, not {arn!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
