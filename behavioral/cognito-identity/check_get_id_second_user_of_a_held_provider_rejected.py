"""get-id-second-user-of-a-held-provider-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-id-second-user-of-a-held-provider-rejected"
GROUP = "linking"
SERVICES = ["cognito-identity"]

_SECRET = "Gk7#mature-Lantern42"


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success fails the check, naming the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _gone(undo, *missing: str):
    """Cleanup that runs ``undo`` and accepts only the resource's own not-found codes."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return _run


def _provider(ctx, idp, label: str) -> tuple[str, str, str]:
    """A tagged user pool and app client; returns (pool id, client id, Logins key)."""
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name(f"sim2real-gid-{label}-"), UserPoolTags={"sim2real": CHECK}
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _gone(lambda p=pool_id: idp.delete_user_pool(UserPoolId=p), "ResourceNotFoundException")
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=f"app-{label}",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    return pool_id, client_id, f"cognito-idp.{ctx.region}.amazonaws.com/{pool_id}"


def _sign_in(idp, pool_id: str, client_id: str, username: str) -> str:
    """Create a confirmed user in the pool and return its ID token."""
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    idp.admin_set_user_password(
        UserPoolId=pool_id, Username=username, Password=_SECRET, Permanent=True
    )
    result = idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=client_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": _SECRET},
    )
    return result["AuthenticationResult"]["IdToken"]


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """GetId refuses to link a second user of a provider the identity already holds, links nothing,
    and links the same login once the held user is unlinked.

    Reference: https://docs.aws.amazon.com/cognitoidentity/latest/APIReference/API_GetId.html
    """
    idp = ctx.client("cognito-idp")
    ci = ctx.client("cognito-identity")

    pool_a, client_a, key_a = _provider(ctx, idp, "a")
    pool_b, client_b, key_b = _provider(ctx, idp, "b")
    held = _sign_in(idp, pool_a, client_a, "first-member")
    newcomer = _sign_in(idp, pool_a, client_a, "second-member")
    other = _sign_in(idp, pool_b, client_b, "b-member")

    ipid = ci.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real_gid_"),
        AllowUnauthenticatedIdentities=False,
        CognitoIdentityProviders=[
            {"ProviderName": key_a, "ClientId": client_a},
            {"ProviderName": key_b, "ClientId": client_b},
        ],
        IdentityPoolTags={"sim2real": CHECK},
    )["IdentityPoolId"]
    ctx.on_cleanup(
        _gone(lambda: ci.delete_identity_pool(IdentityPoolId=ipid), "ResourceNotFoundException")
    )

    linked = ci.get_id(IdentityPoolId=ipid, Logins={key_a: held, key_b: other})["IdentityId"]
    providers = sorted(ci.describe_identity(IdentityId=linked)["Logins"])
    assert providers == sorted([key_a, key_b]), (
        f"the identity should hold both providers, DescribeIdentity listed {len(providers)}"
    )

    # Positive control: the user already on the identity, beside the same second login, resolves.
    again = ci.get_id(IdentityPoolId=ipid, Logins={key_b: other, key_a: held})["IdentityId"]
    assert again == linked, "GetId with the identity's own two logins resolved to another identity"

    got = _refusal(lambda: ci.get_id(IdentityPoolId=ipid, Logins={key_b: other, key_a: newcomer}))
    assert got == ("ResourceConflictException", "Cannot link these logins."), (
        f"linking a second user of a held provider gave {got!r}"
    )

    # The refused login was not attached: alone it mints an identity of its own.
    alone = ci.get_id(IdentityPoolId=ipid, Logins={key_a: newcomer})["IdentityId"]
    assert alone != linked, "the refused login resolves to the identity GetId refused to link it to"
    alone_providers = ci.describe_identity(IdentityId=alone)["Logins"]
    assert alone_providers == [key_a], (
        f"the refused login's own identity should hold only its provider, got {len(alone_providers)}"
    )
    ci.delete_identities(IdentityIdsToDelete=[alone])

    ci.unlink_identity(
        IdentityId=linked, Logins={key_a: held, key_b: other}, LoginsToRemove=[key_a]
    )
    after_unlink = ci.describe_identity(IdentityId=linked)["Logins"]
    assert after_unlink == [key_b], (
        f"after unlinking provider a the identity should hold only provider b, got {len(after_unlink)}"
    )

    restored = ci.get_id(IdentityPoolId=ipid, Logins={key_b: other, key_a: newcomer})["IdentityId"]
    assert restored == linked, "once the slot is free GetId linked the login to another identity"
    final = sorted(ci.describe_identity(IdentityId=linked)["Logins"])
    assert final == sorted([key_a, key_b]), (
        f"the re-linked identity should hold both providers, got {len(final)}"
    )
    reresolved = ci.get_id(IdentityPoolId=ipid, Logins={key_a: newcomer})["IdentityId"]
    assert reresolved == linked, "the newly linked login alone does not resolve to its identity"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
