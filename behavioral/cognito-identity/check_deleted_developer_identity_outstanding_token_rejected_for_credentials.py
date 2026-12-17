"""deleted-developer-identity-outstanding-token-rejected-for-credentials."""
from __future__ import annotations

import base64
import json
import re
import time
import urllib.parse
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-developer-identity-outstanding-token-rejected-for-credentials"
GROUP = "developer-identities"
SERVICES = ["cognito-identity"]

TRUST_PRINCIPAL = "cognito-identity.amazonaws.com"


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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {sorted(result)!r}")


def _login_key(token: str) -> str:
    """The Logins key for a Cognito OpenID token: the host of its iss claim."""
    payload = token.split(".")[1]
    claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    issuer = claims["iss"]
    host = urllib.parse.urlsplit(issuer).netloc or issuer
    assert host, f"the token's iss claim {issuer!r} names no host"
    return host


def _assert_id(value: object, region: str, what: str) -> str:
    """``value`` is a ``<region>:<uuid>`` id as the model's IdentityId and IdentityPoolId patterns
    allow (at most 55 characters)."""
    assert isinstance(value, str) and len(value) <= 55 and re.fullmatch(
        rf"{re.escape(region)}:[0-9a-f-]{{36}}", value
    ), f"{what} is not a {region}:<uuid> id: {type(value).__name__} of length {len(str(value))}"
    return value


def _assert_jwt(token: object, what: str) -> str:
    """``token`` is a compact JWS: three non-empty base64url segments."""
    assert isinstance(token, str) and re.fullmatch(
        r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", token
    ), f"{what} is not a three-part JWT: {type(token).__name__} of length {len(str(token))}"
    return token


def _lookup(ci, pool_id: str, user: str) -> dict:
    """LookupDeveloperIdentity of ``user``; polls a bounded while a just-minted mapping propagates."""
    deadline = time.monotonic() + 60
    while True:
        try:
            return ci.lookup_developer_identity(
                IdentityPoolId=pool_id, DeveloperUserIdentifier=user, MaxResults=10
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotAuthorizedException":
                raise
            if time.monotonic() > deadline:
                raise
        time.sleep(2)


def _vend(ci, identity_id: str, token: str) -> dict:
    """Credentials for ``identity_id``; retries only while the new role's trust propagates."""
    delay = 1.0
    for attempt in range(10):
        try:
            return ci.get_credentials_for_identity(
                IdentityId=identity_id, Logins={_login_key(token): token}
            )
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code != "InvalidIdentityPoolConfigurationException" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError("unreachable")


def _role_trust(pool_id: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Federated": TRUST_PRINCIPAL},
            "Action": "sts:AssumeRoleWithWebIdentity",
            "Condition": {
                "StringEquals": {f"{TRUST_PRINCIPAL}:aud": pool_id},
                "ForAnyValue:StringLike": {f"{TRUST_PRINCIPAL}:amr": "authenticated"},
            },
        }],
    })


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """After DeleteIdentities, the deleted developer identity's still-unexpired OpenID token vends no
    credentials, a sibling identity's token still does, and the freed developer user next mints a
    different identity that vends again.
    """
    ci = ctx.client("cognito-identity")
    iam = ctx.client("iam")
    provider = f"login.devdel.{uuid.uuid4().hex[:10]}"

    pool_id = ci.create_identity_pool(
        IdentityPoolName=ctx.unique_name("devdel_").replace("-", "_"),
        AllowUnauthenticatedIdentities=False,
        DeveloperProviderName=provider,
        IdentityPoolTags={"check": CHECK},
    )["IdentityPoolId"]
    _assert_id(pool_id, ctx.region, "CreateIdentityPool IdentityPoolId")
    ctx.on_cleanup(_teardown(lambda p=pool_id: ci.delete_identity_pool(IdentityPoolId=p),
                             "ResourceNotFoundException"))

    role_name = ctx.unique_name("devdel-auth-")[:64]
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=_role_trust(pool_id),
        Tags=[{"Key": "check", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role_name: iam.delete_role(RoleName=r), "NoSuchEntity"))
    ci.set_identity_pool_roles(IdentityPoolId=pool_id, Roles={"authenticated": role_arn})

    user_doomed = f"user-{uuid.uuid4().hex[:12]}"
    user_kept = f"user-{uuid.uuid4().hex[:12]}"
    doomed = ci.get_open_id_token_for_developer_identity(
        IdentityPoolId=pool_id, Logins={provider: user_doomed}, TokenDuration=3600
    )
    doomed_id = _assert_id(doomed["IdentityId"], ctx.region, "the first user's IdentityId")
    doomed_token = _assert_jwt(doomed["Token"], "the first user's Token")
    ctx.on_cleanup(lambda i=doomed_id: ci.delete_identities(IdentityIdsToDelete=[i]))
    kept = ci.get_open_id_token_for_developer_identity(
        IdentityPoolId=pool_id, Logins={provider: user_kept}, TokenDuration=3600
    )
    kept_id = _assert_id(kept["IdentityId"], ctx.region, "the second user's IdentityId")
    kept_token = _assert_jwt(kept["Token"], "the second user's Token")
    ctx.on_cleanup(lambda i=kept_id: ci.delete_identities(IdentityIdsToDelete=[i]))
    assert doomed_id != kept_id, "two developer users were given one identity"

    # Positive control: the token vends credentials for its identity before the delete.
    before = _vend(ci, doomed_id, doomed_token)
    assert before["IdentityId"] == doomed_id, (
        f"credentials were vended for an identity of shape {before['IdentityId'][:12]!r}..., "
        "not the requested one"
    )
    assert before["Credentials"]["SessionToken"], "the vended credentials carry no session token"

    deleted = ci.delete_identities(IdentityIdsToDelete=[doomed_id])
    assert deleted["UnprocessedIdentityIds"] == [], (
        f"DeleteIdentities left {len(deleted['UnprocessedIdentityIds'])} identity unprocessed: "
        f"{[u.get('ErrorCode') for u in deleted['UnprocessedIdentityIds']]!r}"
    )

    # The deletion may take a moment to reach the credentials path; poll for the refusal.
    deadline = time.monotonic() + 60
    while True:
        try:
            ci.get_credentials_for_identity(
                IdentityId=doomed_id, Logins={_login_key(doomed_token): doomed_token}
            )
        except ClientError as exc:
            got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
            break
        if time.monotonic() > deadline:
            raise AssertionError("the deleted identity's token still vended credentials after 60 s")
        time.sleep(2)
    expected = ("ResourceNotFoundException", f"Identity '{doomed_id}' not found.")
    assert got == expected, f"expected {expected!r} for the deleted identity, got {got!r}"

    described = _refusal(lambda: ci.describe_identity(IdentityId=doomed_id))
    assert described == expected, (
        f"DescribeIdentity of the deleted identity answered {described!r}, expected {expected!r}"
    )

    # The sibling identity in the same pool is untouched.
    sibling = _vend(ci, kept_id, kept_token)
    assert sibling["IdentityId"] == kept_id, "the sibling identity's credentials name another identity"

    # The developer user is freed: its next token mints a different identity, which vends.
    reminted = ci.get_open_id_token_for_developer_identity(
        IdentityPoolId=pool_id, Logins={provider: user_doomed}, TokenDuration=3600
    )
    new_id = _assert_id(reminted["IdentityId"], ctx.region, "the freed user's new IdentityId")
    new_token = _assert_jwt(reminted["Token"], "the freed user's new Token")
    ctx.on_cleanup(lambda i=new_id: ci.delete_identities(IdentityIdsToDelete=[i]))
    assert new_id not in (doomed_id, kept_id), (
        "the freed developer user was given back an identity that already existed"
    )
    looked_up = _lookup(ci, pool_id, user_doomed)
    assert looked_up["IdentityId"] == new_id, (
        "LookupDeveloperIdentity resolves the freed user to a different identity than its new token"
    )
    after = _vend(ci, new_id, new_token)
    assert after["IdentityId"] == new_id, "the new identity's credentials name another identity"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
