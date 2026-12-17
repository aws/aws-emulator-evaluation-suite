"""developer-token-unsigned-request-refused-signed-token-assumes-role."""
from __future__ import annotations

import base64
import json
import time

from botocore import UNSIGNED
from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "developer-token-unsigned-request-refused-signed-token-assumes-role"
GROUP = "developer-basic-flow"
SERVICES = ["cognito-identity", "sts"]

_TAG = "developer-basic-flow-signing"
_FEDERATED = "cognito-identity.amazonaws.com"
_SESSION = "developer-basic-session"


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


def _claims(token: str) -> dict:
    """The JSON payload of a compact JWT."""
    payload = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))


def _delete_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _assume(sts_unsigned, role_arn: str, token: str) -> dict:
    """AssumeRoleWithWebIdentity, retried a bounded number of times while the new role's trust propagates."""
    delay = 1.0
    for attempt in range(10):
        try:
            return sts_unsigned.assume_role_with_web_identity(
                RoleArn=role_arn, RoleSessionName=_SESSION, WebIdentityToken=token
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("AccessDenied", "InvalidIdentityToken") or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetOpenIdTokenForDeveloperIdentity sent without a signature is refused and links no user,
    while the signed request's token is exchanged at STS for the trusting role's session.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/authentication-flow.html
    """
    ci = ctx.client("cognito-identity")
    ci_unsigned = ctx.client("cognito-identity", config=Config(signature_version=UNSIGNED))
    sts_unsigned = ctx.client("sts", config=Config(signature_version=UNSIGNED))
    iam = ctx.client("iam")

    provider = f"login.{ctx.unique_name('sim2real-xsvc-dev')}"
    user = ctx.unique_name("member-")
    pool_id = ci.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real_xsvc_devbasic").replace("-", "_"),
        AllowUnauthenticatedIdentities=False,
        DeveloperProviderName=provider,
        IdentityPoolTags={"sim2real": _TAG},
    )["IdentityPoolId"]
    ctx.on_cleanup(_teardown(lambda: ci.delete_identity_pool(IdentityPoolId=pool_id),
                             "ResourceNotFoundException"))

    role = ctx.unique_name("sim2real-xsvc-devbasic-")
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

    request = {"IdentityPoolId": pool_id, "Logins": {provider: user}}
    refused = _refusal(lambda: ci_unsigned.get_open_id_token_for_developer_identity(**request))
    assert refused == ("MissingAuthenticationTokenException", "Missing Authentication Token"), (
        f"an unsigned developer-identity token request answered {refused!r}"
    )
    absent = _refusal(lambda: ci.lookup_developer_identity(
        IdentityPoolId=pool_id, DeveloperUserIdentifier=user, MaxResults=10))
    # A developer user no identity holds is reported as inaccessible, not as missing.
    assert absent == ("NotAuthorizedException", "You do not have access to this identity"), (
        f"after the refused unsigned request, looking the user up answered {absent!r}"
    )

    minted = ci.get_open_id_token_for_developer_identity(**request)
    identity_id = minted["IdentityId"]
    claims = _claims(minted["Token"])
    assert claims.get("aud") == pool_id and claims.get("sub") == identity_id, (
        f"token aud/sub were {claims.get('aud')!r}/{claims.get('sub')!r}; the pool and identity "
        f"were expected"
    )
    assert "authenticated" in claims.get("amr", []), f"token amr was {claims.get('amr')!r}"

    assumed = _assume(sts_unsigned, role_arn, minted["Token"])
    assert assumed["SubjectFromWebIdentityToken"] == identity_id, (
        f"STS saw subject {assumed['SubjectFromWebIdentityToken']!r}, not the minted identity"
    )
    assert assumed["Audience"] == pool_id, f"STS saw audience {assumed['Audience']!r}"
    assert claims.get("iss") == f"https://{assumed['Provider']}", (
        f"STS provider {assumed['Provider']!r} does not match token issuer {claims.get('iss')!r}"
    )

    creds = assumed["Credentials"]
    sts_vended = ctx.client("sts", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })
    caller = sts_vended.get_caller_identity()
    assert caller["Account"] == ctx.account, "the vended session belongs to another account"
    assert caller["Arn"] == assumed["AssumedRoleUser"]["Arn"], (
        f"the session signs as {caller['Arn']!r}, not the assumed role user STS returned"
    )
    assert caller["Arn"].endswith(f":assumed-role/{role}/{_SESSION}"), (
        f"the session signs as {caller['Arn']!r}, not the trusting role"
    )

    found = ci.lookup_developer_identity(
        IdentityPoolId=pool_id, DeveloperUserIdentifier=user, MaxResults=10)
    assert found["IdentityId"] == identity_id, (
        f"the signed request linked the user to {found['IdentityId']!r}, not the minted identity"
    )
    assert found["DeveloperUserIdentifierList"] == [user], (
        f"the identity lists developer users {found['DeveloperUserIdentifierList']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
