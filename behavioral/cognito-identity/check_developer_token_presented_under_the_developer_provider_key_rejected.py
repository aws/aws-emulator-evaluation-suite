"""developer-token-presented-under-the-developer-provider-key-rejected."""
from __future__ import annotations

import base64
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "developer-token-presented-under-the-developer-provider-key-rejected"
GROUP = "developer-authenticated-identities"
SERVICES = ["cognito-identity"]

_ROLE_WAIT_S = 120.0
_HEX_UUID = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _shaped(ctx, value: str, what: str) -> None:
    """Pool and identity ids are the Region, a colon and a lowercase UUID."""
    assert re.fullmatch(f"{re.escape(ctx.region)}:{_HEX_UUID}", value), (
        f"{what} {value[:14]!r}... is not <region>:<uuid>"
    )


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _claims(jwt: str) -> dict:
    """The decoded payload of a compact JWS."""
    body = jwt.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))


def _issuer_key(jwt: str) -> str:
    """The Logins key a token is presented under: its iss claim without the scheme."""
    iss = _claims(jwt)["iss"]
    return iss.split("://", 1)[1] if "://" in iss else iss


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A developer OpenID token vends credentials only under its issuer key; under the developer
    provider name GetCredentialsForIdentity refuses it and the identity gains no login.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/developer-authenticated-identities.html
    """
    cid = ctx.client("cognito-identity")
    iam = ctx.client("iam")
    provider = ctx.unique_name("login.sim2real.dev").lower()
    dev_user = ctx.unique_name("member-")

    pool_id = cid.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real_devkey").replace("-", "_"),
        AllowUnauthenticatedIdentities=False,
        DeveloperProviderName=provider,
        IdentityPoolTags={"sim2real": CHECK},
    )["IdentityPoolId"]
    _shaped(ctx, pool_id, "identity pool id")
    ctx.on_cleanup(_teardown(lambda: cid.delete_identity_pool(IdentityPoolId=pool_id),
                             "ResourceNotFoundException"))

    role_name = ctx.unique_name("sim2real-devkey-auth")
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
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    cid.set_identity_pool_roles(IdentityPoolId=pool_id, Roles={"authenticated": role_arn})

    issued = cid.get_open_id_token_for_developer_identity(
        IdentityPoolId=pool_id, Logins={provider: dev_user})
    identity_id, token = issued["IdentityId"], issued["Token"]
    _shaped(ctx, identity_id, "identity id")
    issuer_key = _issuer_key(token)
    assert issuer_key != provider, f"token issuer {issuer_key!r} equals the developer provider"

    # The refused presentation: the developer provider name as the key for the pool's own token.
    got = _refusal(lambda: cid.get_credentials_for_identity(
        IdentityId=identity_id, Logins={provider: token}))
    assert got == ("InvalidParameterException", "Please provide a valid public provider"), (
        f"token under the developer provider key answered {got!r}"
    )

    logins = cid.describe_identity(IdentityId=identity_id).get("Logins", [])
    assert logins == [provider], f"identity logins after the refusal are {logins!r}, want [{provider!r}]"

    # The legal neighbour: the same token under its issuer key vends the authenticated role.
    deadline = time.monotonic() + _ROLE_WAIT_S
    while True:
        try:
            creds = cid.get_credentials_for_identity(
                IdentityId=identity_id, Logins={issuer_key: token})["Credentials"]
            break
        except ClientError as exc:
            # A new role's trust can take a short while to accept the web identity.
            if exc.response["Error"]["Code"] != "InvalidIdentityPoolConfigurationException":
                raise
            if time.monotonic() > deadline:
                raise
            time.sleep(2)
    session = ctx.client("sts", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretKey"],
        "aws_session_token": creds["SessionToken"],
    })
    arn = session.get_caller_identity()["Arn"]
    want = f"arn:aws:sts::{ctx.account}:assumed-role/{role_name}/"
    assert arn.startswith(want), f"vended session resolves to an arn of shape {arn.split('/')[0]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
