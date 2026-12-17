"""developer-token-of-another-pool-refused-for-credentials."""
from __future__ import annotations

import base64
import json
import time

from botocore import UNSIGNED
from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "developer-token-of-another-pool-refused-for-credentials"
GROUP = "enhanced-flow-credentials"
SERVICES = ["cognito-identity", "sts"]

_TAG = "foreign-pool-token"
_FEDERATED = "cognito-identity.amazonaws.com"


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


def _developer_pool(ctx, ci, iam, label: str) -> dict:
    """An identity pool with a developer provider and its own authenticated role."""
    provider = f"login.{ctx.unique_name('sim2real-xsvc-' + label)}"
    pool_id = ci.create_identity_pool(
        IdentityPoolName=ctx.unique_name(f"sim2real_xsvc_{label}").replace("-", "_"),
        AllowUnauthenticatedIdentities=False,
        DeveloperProviderName=provider,
        IdentityPoolTags={"sim2real": _TAG},
    )["IdentityPoolId"]
    ctx.on_cleanup(_teardown(lambda: ci.delete_identity_pool(IdentityPoolId=pool_id),
                             "ResourceNotFoundException"))
    role = ctx.unique_name(f"sim2real-xsvc-{label}-")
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
    arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": _TAG}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _delete_role(iam, role), "NoSuchEntity"))
    _bounded(lambda: ci.set_identity_pool_roles(
        IdentityPoolId=pool_id, Roles={"authenticated": arn}),
        ("InvalidParameterException", "AccessDeniedException"))
    user = ctx.unique_name("member-")
    minted = ci.get_open_id_token_for_developer_identity(
        IdentityPoolId=pool_id, Logins={provider: user})
    return {"pool": pool_id, "provider": provider, "role": role,
            "identity": minted["IdentityId"], "token": minted["Token"]}


def _signs_as(ctx, vended: dict) -> str:
    creds = vended["Credentials"]
    sts = ctx.client("sts", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretKey"],
        "aws_session_token": creds["SessionToken"],
    })
    return _bounded(sts.get_caller_identity, ("InvalidClientTokenId",))["Arn"]


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetCredentialsForIdentity validates the token against the identity's own pool: a token one
    pool minted vends no credentials for another pool's identity, while each pool's own does.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/authentication-flow.html
    """
    ci = ctx.client("cognito-identity")
    ci_unsigned = ctx.client("cognito-identity", config=Config(signature_version=UNSIGNED))
    iam = ctx.client("iam")

    home = _developer_pool(ctx, ci, iam, "home")
    other = _developer_pool(ctx, ci, iam, "other")

    own = _bounded(lambda: ci_unsigned.get_credentials_for_identity(
        IdentityId=home["identity"], Logins={_issuer_key(home["token"]): home["token"]}),
        ("InvalidIdentityPoolConfigurationException", "NotAuthorizedException"))
    assert own["IdentityId"] == home["identity"], f"own token vended for {own['IdentityId']!r}"
    home_arn = _signs_as(ctx, own)
    assert f":assumed-role/{home['role']}/" in home_arn, (
        f"the home pool's own token signs as {home_arn!r}, not the home pool's role"
    )

    foreign_logins = {_issuer_key(other["token"]): other["token"]}
    refused = _refusal(lambda: ci_unsigned.get_credentials_for_identity(
        IdentityId=home["identity"], Logins=foreign_logins))
    assert refused == ("NotAuthorizedException", "Invalid login token. Not a Cognito token."), (
        f"another pool's token for the home identity answered {refused!r}"
    )

    described = ci.describe_identity(IdentityId=home["identity"])
    assert described["Logins"] == [home["provider"]], (
        f"after the refusal the home identity holds logins {described['Logins']!r}"
    )

    theirs = _bounded(lambda: ci_unsigned.get_credentials_for_identity(
        IdentityId=other["identity"], Logins=foreign_logins),
        ("InvalidIdentityPoolConfigurationException", "NotAuthorizedException"))
    other_arn = _signs_as(ctx, theirs)
    assert f":assumed-role/{other['role']}/" in other_arn, (
        f"the other pool's token for its own identity signs as {other_arn!r}, not its pool's role"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
