"""get-credentials-for-identity-login-of-another-identity-conflict."""
from __future__ import annotations

import base64
import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-credentials-for-identity-login-of-another-identity-conflict"
GROUP = "linked-logins"
SERVICES = ["cognito-identity"]


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _ignore_missing(undo, *codes: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_undo


def _issuer_key(id_token: str) -> str:
    """The Logins key for a user pool ID token: its ``iss`` claim without the scheme."""
    body = id_token.split(".")[1]
    body += "=" * (-len(body) % 4)
    return json.loads(base64.urlsafe_b64decode(body))["iss"].split("://", 1)[1]


def _user_pool_with_members(ctx, idp, members: tuple[str, ...]):
    """A user pool, an app client and one signed-in ID token per member: (provider, client, tokens)."""
    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-ci-conflict-"), UserPoolTags={"sim2real": CHECK}
    )["UserPool"]["Id"]
    ctx.on_cleanup(_ignore_missing(lambda: idp.delete_user_pool(UserPoolId=pool),
                                   "ResourceNotFoundException"))
    client = idp.create_user_pool_client(
        UserPoolId=pool, ClientName="sim2real-signin",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    tokens = {}
    for member in members:
        username = ctx.unique_name(f"sim2real-{member}-")
        secret = f"Zq9#{uuid.uuid4().hex}"
        idp.admin_create_user(UserPoolId=pool, Username=username, MessageAction="SUPPRESS")
        idp.admin_set_user_password(UserPoolId=pool, Username=username, Password=secret,
                                    Permanent=True)
        tokens[member] = idp.admin_initiate_auth(
            UserPoolId=pool, ClientId=client, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": username, "PASSWORD": secret},
        )["AuthenticationResult"]["IdToken"]
    return _issuer_key(tokens[members[0]]), client, tokens


def _credentials(ci, identity_id: str, logins: dict[str, str]) -> dict:
    """GetCredentialsForIdentity, retried while a just-created role's trust is not yet in force."""
    delay = 2.0
    for attempt in range(10):
        try:
            return ci.get_credentials_for_identity(IdentityId=identity_id, Logins=logins)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidIdentityPoolConfigurationException" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError("unreachable")


def _linked(ci, identity_id: str) -> list[str]:
    return sorted(ci.describe_identity(IdentityId=identity_id).get("Logins", []))


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """GetCredentialsForIdentity refuses Logins that carry a login another authenticated identity
    owns (ResourceConflictException), linking nothing, while a not-yet-linked login is linked.
    """
    idp = ctx.client("cognito-idp")
    ci = ctx.client("cognito-identity")
    iam = ctx.client("iam")
    first, first_client, first_tokens = _user_pool_with_members(ctx, idp, ("ana", "ben"))
    second, second_client, second_tokens = _user_pool_with_members(ctx, idp, ("cai", "dee"))

    role_name = ctx.unique_name("sim2real-ci-auth-")
    # Delete the role only after the identity pool that assumes it is gone (registered first).
    ctx.on_cleanup(_ignore_missing(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    pool_id = ci.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real-ci-conflict-"),
        AllowUnauthenticatedIdentities=False,
        CognitoIdentityProviders=[
            {"ProviderName": first, "ClientId": first_client},
            {"ProviderName": second, "ClientId": second_client},
        ],
        IdentityPoolTags={"sim2real": CHECK},
    )["IdentityPoolId"]
    ctx.on_cleanup(_ignore_missing(lambda: ci.delete_identity_pool(IdentityPoolId=pool_id),
                                   "ResourceNotFoundException"))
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
    ci.set_identity_pool_roles(IdentityPoolId=pool_id, Roles={"authenticated": role_arn})

    mine = ci.get_id(IdentityPoolId=pool_id, Logins={first: first_tokens["ana"]})["IdentityId"]
    theirs = ci.get_id(
        IdentityPoolId=pool_id,
        Logins={first: first_tokens["ben"], second: second_tokens["cai"]},
    )["IdentityId"]
    assert mine != theirs, "two different users must hold two different identities"

    got = _refusal(lambda: ci.get_credentials_for_identity(
        IdentityId=mine, Logins={first: first_tokens["ana"], second: second_tokens["cai"]},
    ))
    assert got == ("ResourceConflictException", "Cannot merge these identities."), (
        f"credentials with a login owned by another identity answered {got!r}"
    )
    assert _linked(ci, mine) == [first], (
        f"the refused call must link nothing to the caller's identity, it lists {_linked(ci, mine)!r}"
    )
    assert _linked(ci, theirs) == sorted([first, second]), (
        f"the other identity must keep both its logins, it lists {_linked(ci, theirs)!r}"
    )

    # Legal neighbour: a second-provider login no identity owns yet is linked and vends credentials.
    vended = _credentials(ci, mine, {first: first_tokens["ana"], second: second_tokens["dee"]})
    assert vended["IdentityId"] == mine, (
        f"credentials named a different identity (the other user's: {vended['IdentityId'] == theirs!r})"
    )
    creds = vended.get("Credentials", {})
    assert creds.get("AccessKeyId") and creds.get("SessionToken"), (
        f"no usable credentials came back; keys present: {sorted(creds)!r}"
    )
    assert _linked(ci, mine) == sorted([first, second]), (
        f"the new login should now be linked to the caller's identity, it lists {_linked(ci, mine)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
