"""logins-keyed-by-the-full-issuer-url-rejected-while-the-issuer-host-vends."""
from __future__ import annotations

import base64
import json
import re
import time
from urllib.parse import urlsplit

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'logins-keyed-by-the-full-issuer-url-rejected-while-the-issuer-host-vends'
GROUP = 'developer-identity'
SERVICES = ['cognito-identity']

FULL_ISSUER_REFUSAL = ("NotAuthorizedException", "Invalid login token. Can't pass in a Cognito token.")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, unless the code means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(
        f"expected a refusal, but the call vended credentials for {result.get('IdentityId')!r}"
    )


def _claims(token: str) -> dict:
    """The JSON payload of a compact JWT, decoded without verifying it."""
    parts = token.split(".")
    assert len(parts) == 3, f"the OpenID token has {len(parts)} dot-separated parts, expected 3"
    body = parts[1] + "=" * (-len(parts[1]) % 4)
    return json.loads(base64.urlsafe_b64decode(body))


def _trust(pool_id: str) -> str:
    """A web-identity trust policy admitting authenticated identities of one identity pool."""
    return json.dumps({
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
    })


def _vend(ctx, ci, identity_id: str, logins: dict) -> dict:
    """GetCredentialsForIdentity, retried only while a freshly updated trust policy propagates."""
    delay = 1.0
    for attempt in range(10):
        try:
            return ci.get_credentials_for_identity(IdentityId=identity_id, Logins=logins)
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            left = ctx.time_left()
            if code != "InvalidIdentityPoolConfigurationException" or attempt == 9:
                raise
            if left is not None and left < max(30.0, delay):
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError("credentials were never vended")


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A developer token's Logins key is its iss claim without the https:// scheme: that key vends
    the authenticated role, while the full iss URL as the key is refused and vends nothing.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/developer-authenticated-identities.html
    """
    ci = ctx.client("cognito-identity")
    iam = ctx.client("iam")

    role_name = ctx.unique_name("sim2real-ci-iss-")[:64]
    placeholder = f"{ctx.region}:00000000-0000-0000-0000-000000000000"
    role = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=_trust(placeholder),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]
    ctx.on_cleanup(_teardown(lambda n=role_name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    role_arn = role["Arn"]
    assert re.fullmatch(rf"arn:aws[\w-]*:iam::{ctx.account}:role/{re.escape(role_name)}", role_arn), (
        f"CreateRole returned an ARN of unexpected shape for role {role_name!r}"
    )

    provider = f"login.example.{ctx.unique_name('dev')[-10:].lower()}"
    pool = ci.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real_ci_iss_").replace("-", "_")[:128],
        AllowUnauthenticatedIdentities=False,
        DeveloperProviderName=provider,
        IdentityPoolTags={"sim2real": CHECK},
    )
    pool_id = pool["IdentityPoolId"]
    ctx.on_cleanup(_teardown(lambda p=pool_id: ci.delete_identity_pool(IdentityPoolId=p),
                             "ResourceNotFoundException"))
    assert re.fullmatch(rf"{re.escape(ctx.region)}:[0-9a-f]{{8}}(-[0-9a-f]{{4}}){{3}}-[0-9a-f]{{12}}",
                        pool_id), f"CreateIdentityPool returned an id of unexpected shape: {pool_id!r}"

    iam.update_assume_role_policy(RoleName=role_name, PolicyDocument=_trust(pool_id))
    ci.set_identity_pool_roles(IdentityPoolId=pool_id, Roles={"authenticated": role_arn})

    minted = ci.get_open_id_token_for_developer_identity(
        IdentityPoolId=pool_id, Logins={provider: "user-one"}
    )
    identity_id = minted["IdentityId"]
    assert re.fullmatch(rf"{re.escape(ctx.region)}:[0-9a-f]{{8}}(-[0-9a-f]{{4}}){{3}}-[0-9a-f]{{12}}",
                        identity_id), f"the minted IdentityId has an unexpected shape: {identity_id!r}"
    token = minted["Token"]
    claims = _claims(token)
    assert claims.get("aud") == pool_id, "the token's aud claim is not the identity pool's id"
    assert claims.get("sub") == identity_id, "the token's sub claim is not the minted IdentityId"
    assert "authenticated" in claims.get("amr", []), f"amr claim was {claims.get('amr')!r}"

    iss = claims.get("iss")
    assert isinstance(iss, str), f"the token carries no string iss claim: {iss!r}"
    parts = urlsplit(iss)
    assert (parts.scheme, parts.path, parts.query, parts.fragment) == ("https", "", "", ""), (
        f"iss is not a bare https issuer URL: scheme={parts.scheme!r} path={parts.path!r}"
    )
    host = parts.netloc
    assert host and iss == f"https://{host}", f"iss {iss!r} does not split into https:// and a host"

    first = _vend(ctx, ci, identity_id, {host: token})
    assert first["IdentityId"] == identity_id, "credentials were vended for a different identity"
    creds = first["Credentials"]
    assert all(creds.get(k) for k in ("AccessKeyId", "SecretKey", "SessionToken")), (
        f"the vended credentials miss members: present {sorted(k for k in creds if creds[k])!r}"
    )
    session = {"aws_access_key_id": creds["AccessKeyId"],
               "aws_secret_access_key": creds["SecretKey"],
               "aws_session_token": creds["SessionToken"]}
    caller = ctx.client("sts", creds=session).get_caller_identity()["Arn"]
    assert re.fullmatch(
        rf"arn:aws[\w-]*:sts::{ctx.account}:assumed-role/{re.escape(role_name)}/[^/]+", caller
    ), "the credentials keyed by the issuer host do not act as the pool's authenticated role"

    got = _refusal(lambda: ci.get_credentials_for_identity(IdentityId=identity_id,
                                                           Logins={iss: token}))
    assert got == FULL_ISSUER_REFUSAL, (
        f"Logins keyed by the full iss URL answered {got!r}, expected {FULL_ISSUER_REFUSAL!r}"
    )

    logins = ci.describe_identity(IdentityId=identity_id).get("Logins", [])
    assert logins == [provider], (
        f"after the refusal the identity's logins are {logins!r}, expected only {[provider]!r}"
    )

    again = ci.get_credentials_for_identity(IdentityId=identity_id, Logins={host: token})
    assert again["IdentityId"] == identity_id and again["Credentials"].get("AccessKeyId"), (
        "the same token keyed by the issuer host no longer vends after the refused request"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
