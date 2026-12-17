"""user-pool-id-token-finds-one-identity-across-sign-ins-and-vends-the-authenticated-role."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "user-pool-id-token-finds-one-identity-across-sign-ins-and-vends-the-authenticated-role"
GROUP = "enhanced-flow"
SERVICES = ["cognito-identity", "cognito-idp", "iam", "sts"]

_PASSWORD = "Sim2real-Pw-4821!"
_GUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
# IAM exposes no state saying a new role's trust is usable; the bounded retry at first use is what
# makes the check correct, and this pause only spares it the retries.
_TRUST_SETTLE_S = 15


def _shaped(value, pattern, what):
    """Return ``value`` after asserting it has the documented ``pattern`` shape."""
    assert isinstance(value, str) and re.fullmatch(pattern, value), (
        f"{what} has the shape {value[:10] if isinstance(value, str) else value!r}..., "
        f"expected {pattern!r}"
    )
    return value


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _sign_in(idp, pool_id, client_id, username):
    """A fresh password sign-in; returns the AuthenticationResult."""
    out = idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=client_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": _PASSWORD},
    )
    return out["AuthenticationResult"]


def _add_user(idp, pool_id, username):
    idp.admin_create_user(
        UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS",
        TemporaryPassword=_PASSWORD,
    )
    idp.admin_set_user_password(
        UserPoolId=pool_id, Username=username, Password=_PASSWORD, Permanent=True
    )


def _identities(cid, identity_pool):
    """Every IdentityId the pool lists, across pages."""
    found, token = set(), None
    while True:
        kw = {"NextToken": token} if token else {}
        page = cid.list_identities(IdentityPoolId=identity_pool, MaxResults=60, **kw)
        found.update(i["IdentityId"] for i in page["Identities"])
        token = page.get("NextToken")
        if not token:
            return found


def _credentials(cid, identity_id, logins):
    """GetCredentialsForIdentity, retried only while the new role's trust has not propagated."""
    delay = 1.0
    for attempt in range(10):
        try:
            return cid.get_credentials_for_identity(IdentityId=identity_id, Logins=logins)
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code != "InvalidIdentityPoolConfigurationException" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError("unreachable")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetId with a user pool ID token finds the same identity on every sign-in of one user and a
    new one for another user; the same Logins vend credentials STS resolves to the authenticated role.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/getting-started-identity-pools-application.html
    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/authentication-flow.html
    """
    idp = ctx.client("cognito-idp")
    cid = ctx.client("cognito-identity")
    iam = ctx.client("iam")

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-up-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    _shaped(pool_id, rf"{re.escape(ctx.region)}_[0-9a-zA-Z]+", "the user pool id")
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="sim2real-app",
        GenerateSecret=False,
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    _shaped(client_id, r"[\w+]{1,128}", "the app client id")
    provider = f"cognito-idp.{ctx.region}.amazonaws.com/{pool_id}"

    identity_pool = cid.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real_xsvc_ip_").replace("-", "_"),
        AllowUnauthenticatedIdentities=False,
        CognitoIdentityProviders=[{"ProviderName": provider, "ClientId": client_id}],
        IdentityPoolTags={"sim2real": CHECK},
    )["IdentityPoolId"]
    _shaped(identity_pool, rf"{re.escape(ctx.region)}:{_GUID}", "the identity pool id")
    ctx.on_cleanup(_teardown(lambda: cid.delete_identity_pool(IdentityPoolId=identity_pool),
                             "ResourceNotFoundException"))

    role_name = ctx.unique_name("sim2real-xsvc-auth-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Federated": "cognito-identity.amazonaws.com"},
            "Action": "sts:AssumeRoleWithWebIdentity",
            "Condition": {
                "StringEquals": {"cognito-identity.amazonaws.com:aud": identity_pool},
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
    # fixed-wait: IAM role trust propagation, which no API reports; the verdict never depends on it
    time.sleep(_TRUST_SETTLE_S)
    cid.set_identity_pool_roles(IdentityPoolId=identity_pool, Roles={"authenticated": role_arn})

    alice = ctx.unique_name("alice-")
    bob = ctx.unique_name("bob-")
    _add_user(idp, pool_id, alice)
    _add_user(idp, pool_id, bob)

    first = _sign_in(idp, pool_id, client_id, alice)["IdToken"]
    second = _sign_in(idp, pool_id, client_id, alice)["IdToken"]
    assert first != second, "two sign-ins returned the same ID token; expected two distinct tokens"
    bob_token = _sign_in(idp, pool_id, client_id, bob)["IdToken"]

    identity_shape = rf"{re.escape(ctx.region)}:{_GUID}"
    alice_id = cid.get_id(IdentityPoolId=identity_pool, Logins={provider: first})["IdentityId"]
    _shaped(alice_id, identity_shape, "the first user's IdentityId")
    again = cid.get_id(IdentityPoolId=identity_pool, Logins={provider: second})["IdentityId"]
    assert again == alice_id, (
        "a second sign-in of the same user resolved to a different identity; GetId must find the "
        "identity the first token created"
    )
    bob_id = cid.get_id(IdentityPoolId=identity_pool, Logins={provider: bob_token})["IdentityId"]
    _shaped(bob_id, identity_shape, "the second user's IdentityId")
    assert bob_id != alice_id, "two different users resolved to one identity"

    listed = _identities(cid, identity_pool)
    assert listed == {alice_id, bob_id}, (
        f"the pool lists {len(listed)} identities, expected exactly the two GetId returned"
    )
    described = cid.describe_identity(IdentityId=alice_id)
    assert described.get("Logins") == [provider], (
        f"DescribeIdentity lists logins {described.get('Logins')!r}, expected [{provider!r}]"
    )

    vended = _credentials(cid, alice_id, {provider: second})
    assert vended["IdentityId"] == alice_id, "GetCredentialsForIdentity answered for another identity"
    creds = vended["Credentials"]
    sts = ctx.client("sts", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretKey"],
        "aws_session_token": creds["SessionToken"],
    })
    caller = sts.get_caller_identity()
    assert caller["Account"] == ctx.account, "the vended credentials resolve to another account"
    partition = role_arn.split(":")[1]
    expected = (
        f"arn:{partition}:sts::{ctx.account}:assumed-role/{role_name}/CognitoIdentityCredentials"
    )
    assert caller["Arn"] == expected, (
        f"the vended credentials resolve to {caller['Arn'].split(':')[-1]!r}, expected "
        f"'assumed-role/{role_name}/CognitoIdentityCredentials'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
