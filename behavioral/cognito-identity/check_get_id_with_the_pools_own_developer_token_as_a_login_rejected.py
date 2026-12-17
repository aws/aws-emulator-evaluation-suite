"""get-id-with-the-pools-own-developer-token-as-a-login-rejected."""
from __future__ import annotations

import base64
import json
import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-id-with-the-pools-own-developer-token-as-a-login-rejected"
GROUP = "developer-identities"
SERVICES = ["cognito-identity"]

# The pool cannot use a role IAM has not propagated yet.
_ROLE_PENDING = "InvalidIdentityPoolConfigurationException"


def _teardown(undo, *not_found):
    """Run ``undo``; anything but the resource's own not-found codes is a leak and raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _rejected(call) -> tuple[str, str]:
    """``(code, message)`` of the refusal; a call that succeeds raises with what it returned."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned keys {sorted(answer)!r}")


def _listed_identities(ci, pool_id: str, expect: str) -> list:
    """The pool's IdentityIds across every page, polled up to 30 s until ``expect`` appears."""
    deadline = time.monotonic() + 30
    while True:
        ids, marker = [], None
        while True:
            kwargs = {"IdentityPoolId": pool_id, "MaxResults": 60}
            if marker:
                kwargs["NextToken"] = marker
            page = ci.list_identities(**kwargs)
            ids.extend(i["IdentityId"] for i in page.get("Identities", []))
            marker = page.get("NextToken")
            if not marker:
                break
        if expect in ids or time.monotonic() > deadline:
            return ids
        time.sleep(2)


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "concern:data-plane",
    "plane:data",
    "dp:api",
)
def run(ctx) -> None:
    """GetId refuses the identity pool's own developer OpenID token as a login and creates no identity,
    while GetCredentialsForIdentity redeems that token for its identity as the authenticated role.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/developer-authenticated-identities.html
    """
    ci = ctx.client("cognito-identity")
    iam = ctx.client("iam")
    provider = "login.sim2real.devauth"

    pool_id = ci.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real_devtoken_getid").replace("-", "_"),
        AllowUnauthenticatedIdentities=False,
        DeveloperProviderName=provider,
        IdentityPoolTags={"sim2real": CHECK},
    )["IdentityPoolId"]
    ctx.on_cleanup(_teardown(
        lambda: ci.delete_identity_pool(IdentityPoolId=pool_id), "ResourceNotFoundException"
    ))
    assert re.fullmatch(rf"{re.escape(ctx.region)}:[0-9a-f-]+", pool_id), (
        f"CreateIdentityPool returned IdentityPoolId {pool_id!r}, expected '<region>:<uuid>'"
    )

    role_name = ctx.unique_name("sim2real-cid-member")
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
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    ci.set_identity_pool_roles(IdentityPoolId=pool_id, Roles={"authenticated": role_arn})

    issued = ci.get_open_id_token_for_developer_identity(
        IdentityPoolId=pool_id, Logins={provider: ctx.unique_name("member")}
    )
    identity_id = issued["IdentityId"]
    assert re.fullmatch(rf"{re.escape(ctx.region)}:[0-9a-f-]+", identity_id), (
        f"GetOpenIdTokenForDeveloperIdentity returned IdentityId {identity_id!r}, "
        "expected '<region>:<uuid>'"
    )
    assert re.fullmatch(r"[\w-]+\.[\w-]+\.[\w-]+", issued["Token"]), (
        "GetOpenIdTokenForDeveloperIdentity returned a Token that is not a three-part JWT"
    )
    payload = issued["Token"].split(".")[1]
    claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    assert claims.get("sub") == identity_id, "the developer token's sub names another identity"
    login_key = claims["iss"].split("://", 1)[-1]
    logins = {login_key: issued["Token"]}

    got = _rejected(lambda: ci.get_id(IdentityPoolId=pool_id, Logins=logins))
    assert got == ("NotAuthorizedException", "Invalid login token. Can't pass in a Cognito token."), (
        f"GetId with the pool's own developer token as a login answered {got!r}"
    )

    listed = _listed_identities(ci, pool_id, identity_id)
    assert listed == [identity_id], (
        f"the pool lists {len(listed)} identities after the refused GetId, "
        "expected only the developer identity"
    )
    described = ci.describe_identity(IdentityId=identity_id).get("Logins", [])
    assert described == [provider], (
        f"the developer identity holds logins {described!r} after the refusal, expected [{provider!r}]"
    )

    pause = 2.0
    for attempt in range(10):
        try:
            vended = ci.get_credentials_for_identity(IdentityId=identity_id, Logins=logins)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != _ROLE_PENDING or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    assert vended["IdentityId"] == identity_id, (
        "the developer token vended credentials for another IdentityId than its own"
    )
    creds = vended["Credentials"]
    sts = ctx.client(
        "sts",
        config=Config(retries={"max_attempts": 1}),
        creds={
            "aws_access_key_id": creds["AccessKeyId"],
            "aws_secret_access_key": creds["SecretKey"],
            "aws_session_token": creds["SessionToken"],
        },
    )
    parts = sts.get_caller_identity()["Arn"].split(":", 5)[5].split("/")
    assert parts[:2] == ["assumed-role", role_name], (
        f"the redeemed session is a {parts[0]!r} resource that does not name the pool's "
        "authenticated role"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
