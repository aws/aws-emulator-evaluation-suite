"""developer-token-logins-rejected-by-get-id-yet-vend-the-authenticated-role."""
from __future__ import annotations

import json
import re
import time

from botocore import UNSIGNED
from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "developer-token-logins-rejected-by-get-id-yet-vend-the-authenticated-role"
GROUP = "developer-enhanced-flow"
SERVICES = ["cognito-identity", "sts"]

_LABEL = "developer-token-logins"
_ISSUER = "cognito-identity.amazonaws.com"
_COGNITO_TOKEN_REFUSAL = ("NotAuthorizedException",
                          "Invalid login token. Can't pass in a Cognito token.")


def _guarded(undo, *gone: str):
    """Cleanup that runs ``undo`` and tolerates only the resource's own not-found codes."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return _run


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {sorted(answer)!r}")


def _pool_identities(ci, pool_id: str) -> set[str]:
    """Every identity id the pool lists, across pages."""
    found: set[str] = set()
    marker = None
    while True:
        page = ci.list_identities(IdentityPoolId=pool_id, MaxResults=60,
                                  **({"NextToken": marker} if marker else {}))
        found |= {row["IdentityId"] for row in page["Identities"]}
        marker = page.get("NextToken")
        if not marker:
            return found


def _listed_with(ci, pool_id: str, wanted: set[str]) -> set[str]:
    """The pool's identities once the listing shows every id in ``wanted``; bounded by 30 reads."""
    for _ in range(30):
        found = _pool_identities(ci, pool_id)
        if wanted <= found:
            return found
        time.sleep(1)
    raise AssertionError("the pool's listing never showed both the developer and guest identities")


def _jwt(token) -> str:
    """``token`` once it is shown to be a compact JWT of three non-empty segments."""
    assert isinstance(token, str) and all(token.split(".")) and token.count(".") == 2, (
        f"the issued token is not a compact JWT but a {type(token).__name__}"
    )
    return token


def _until_vended(fn):
    """``fn()`` retried with backoff, at most 10 times, while the pool's new role propagates."""
    pause = 1.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in ("InvalidIdentityPoolConfigurationException", "InvalidClientTokenId"):
                raise
            if attempt == 9:
                raise AssertionError(f"credentials never became usable: {exc}") from exc
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A developer identity's Cognito token is refused as a GetId or GetOpenIdToken login and adds no
    identity, though the same pool answers both calls for a guest, while GetCredentialsForIdentity with
    that same Logins map vends credentials that STS reports as the pool's authenticated role.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/developer-authenticated-identities.html
    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/authentication-flow.html
    """
    ci = ctx.client("cognito-identity")
    public = ctx.client("cognito-identity", config=Config(signature_version=UNSIGNED))
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    developer = "login.devtoken.example"
    pool_id = ci.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real_xsvc_devtoken").replace("-", "_"),
        AllowUnauthenticatedIdentities=True,
        DeveloperProviderName=developer,
        IdentityPoolTags={"sim2real": _LABEL},
    )["IdentityPoolId"]
    assert re.fullmatch(rf"{re.escape(ctx.region)}:[0-9a-f-]+", pool_id), (
        f"the identity pool id {pool_id!r} is not of this region's form"
    )
    ctx.on_cleanup(_guarded(lambda: ci.delete_identity_pool(IdentityPoolId=pool_id),
                            "ResourceNotFoundException"))

    role = ctx.unique_name("sim2real-xsvc-devtoken-auth-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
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
        }),
        Tags=[{"Key": "sim2real", "Value": _LABEL}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_guarded(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    ci.set_identity_pool_roles(IdentityPoolId=pool_id, Roles={"authenticated": role_arn})

    issued = ci.get_open_id_token_for_developer_identity(
        IdentityPoolId=pool_id, Logins={developer: ctx.unique_name("member-")})
    identity_id = issued["IdentityId"]
    assert re.fullmatch(rf"{re.escape(ctx.region)}:[0-9a-f-]+", identity_id), (
        f"the developer identity id {identity_id!r} is not of this region's form"
    )
    logins = {_ISSUER: _jwt(issued["Token"])}

    guest_id = public.get_id(IdentityPoolId=pool_id)["IdentityId"]
    assert re.fullmatch(rf"{re.escape(ctx.region)}:[0-9a-f-]+", guest_id), (
        f"the guest identity id {guest_id!r} is not of this region's form"
    )
    assert guest_id != identity_id, "GetId for a guest returned the developer identity"
    guest = public.get_open_id_token(IdentityId=guest_id)
    assert guest["IdentityId"] == guest_id, "GetOpenIdToken answered for another identity"
    _jwt(guest["Token"])
    expected = {identity_id, guest_id}
    assert _listed_with(ci, pool_id, expected) == expected, (
        "the pool does not list exactly the developer and the guest identity"
    )

    by_get_id = _refused(lambda: public.get_id(IdentityPoolId=pool_id, Logins=logins))
    assert by_get_id == _COGNITO_TOKEN_REFUSAL, (
        f"GetId with the Cognito token as a login was answered {by_get_id!r}"
    )
    by_open_id = _refused(lambda: public.get_open_id_token(IdentityId=identity_id, Logins=logins))
    assert by_open_id == _COGNITO_TOKEN_REFUSAL, (
        f"GetOpenIdToken with the Cognito token as a login was answered {by_open_id!r}"
    )
    after_refusals = _pool_identities(ci, pool_id)
    assert after_refusals == expected, (
        f"after the refusals the pool lists {len(after_refusals)} identities, expected two"
    )

    vended = _until_vended(lambda: public.get_credentials_for_identity(
        IdentityId=identity_id, Logins=logins))
    assert vended["IdentityId"] == identity_id, "credentials were vended for another identity"
    creds = vended["Credentials"]
    absent = {"AccessKeyId", "SecretKey", "SessionToken", "Expiration"} - set(creds)
    assert not absent, f"the vended Credentials lack {sorted(absent)!r}"

    session_sts = ctx.client("sts", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretKey"],
        "aws_session_token": creds["SessionToken"],
    })
    caller = _until_vended(session_sts.get_caller_identity)
    partition = role_arn.split(":")[1]
    assert caller["Account"] == ctx.account, "the vended session signs for another account"
    assert re.fullmatch(
        rf"arn:{partition}:sts::{ctx.account}:assumed-role/{re.escape(role)}/[\w+=,.@-]+",
        caller["Arn"]), f"the vended session is {caller['Arn']!r}, not the authenticated role's"
    key_owner = sts.get_access_key_info(AccessKeyId=creds["AccessKeyId"])["Account"]
    assert key_owner == ctx.account, "STS attributes the vended access key to another account"

    final = _pool_identities(ci, pool_id)
    assert final == expected, (
        f"vending credentials left {len(final)} identities in the pool, expected two"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
