"""get-open-id-token-merge-moves-both-developer-users-to-the-identity-passed-in."""
from __future__ import annotations

import base64
import json
import re
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-open-id-token-merge-moves-both-developer-users-to-the-identity-passed-in"
GROUP = "linked-logins"
SERVICES = ["cognito-identity"]


def _teardown(undo, *gone_codes: str):
    """Run ``undo``; only the resource's own not-found codes count as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return run_undo


def _provider_key(id_token: str) -> str:
    """The Logins key of a user pool ID token: its ``iss`` claim with the scheme removed."""
    seg = id_token.split(".")[1]
    claims = json.loads(base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4)))
    return claims["iss"].removeprefix("https://")


def _one_member_pool(ctx, idp, label: str):
    """A user pool of its own with one app client and one signed-in member.

    Returns (provider key, app client id, the member's ID token).
    """
    upid = idp.create_user_pool(
        PoolName=ctx.unique_name(f"sim2real-oidmv-{label}-"), UserPoolTags={"sim2real": CHECK}
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=upid),
                             "ResourceNotFoundException"))
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9A-Za-z]+", upid) and len(upid) <= 55, (
        f"the user pool id should read '{ctx.region}_<alphanumerics>', it has {len(upid)} characters"
    )
    app = idp.create_user_pool_client(
        UserPoolId=upid, ClientName=f"sim2real-{label}-signin",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    assert re.fullmatch(r"\w{1,128}", app), (
        f"the app client id should be 1 to 128 word characters, it has {len(app)} characters"
    )
    member = ctx.unique_name(f"sim2real-{label}-member-")
    secret = f"Wm3%{uuid.uuid4().hex}"
    idp.admin_create_user(UserPoolId=upid, Username=member, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=upid, Username=member, Password=secret, Permanent=True)
    token = idp.admin_initiate_auth(
        UserPoolId=upid, ClientId=app, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": member, "PASSWORD": secret},
    )["AuthenticationResult"]["IdToken"]
    return _provider_key(token), app, token


def _assert_regional_id(ctx, value: str, what: str) -> None:
    """Identity pool and identity ids read '<region>:<uuid>' in the Region that issued them."""
    assert re.fullmatch(rf"{re.escape(ctx.region)}:[0-9a-f-]{{36}}", value), (
        f"{what} should read '{ctx.region}:<uuid>', it has {len(value)} characters"
    )


def _developer_users_of(ci, pool_id: str, identity_id: str) -> set[str]:
    page = ci.lookup_developer_identity(IdentityPoolId=pool_id, IdentityId=identity_id,
                                        MaxResults=10)
    return set(page.get("DeveloperUserIdentifierList", []))


def _owner_of(ci, pool_id: str, user: str) -> str:
    return ci.lookup_developer_identity(
        IdentityPoolId=pool_id, DeveloperUserIdentifier=user, MaxResults=10
    )["IdentityId"]


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetOpenIdToken given the login of an identity holding another developer user merges it into
    the identity passed in, which then holds both developer users while the other reads DISABLED.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/authentication-flow.html
    """
    idp = ctx.client("cognito-idp")
    ci = ctx.client("cognito-identity")
    first_key, first_app, first_token = _one_member_pool(ctx, idp, "first")
    second_key, second_app, second_token = _one_member_pool(ctx, idp, "second")
    backend = ctx.unique_name("sim2real.accounts.")

    pool_id = ci.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real_oidmv_"),
        AllowUnauthenticatedIdentities=False,
        DeveloperProviderName=backend,
        CognitoIdentityProviders=[
            {"ProviderName": first_key, "ClientId": first_app},
            {"ProviderName": second_key, "ClientId": second_app},
        ],
        IdentityPoolTags={"sim2real": CHECK},
    )["IdentityPoolId"]
    ctx.on_cleanup(_teardown(lambda: ci.delete_identity_pool(IdentityPoolId=pool_id),
                             "ResourceNotFoundException"))
    _assert_regional_id(ctx, pool_id, "the identity pool id")

    keeper_user, merged_user = ctx.unique_name("keeper-"), ctx.unique_name("merged-")
    keeper = ci.get_open_id_token_for_developer_identity(
        IdentityPoolId=pool_id, Logins={backend: keeper_user, first_key: first_token}
    )["IdentityId"]
    other = ci.get_open_id_token_for_developer_identity(
        IdentityPoolId=pool_id, Logins={backend: merged_user, second_key: second_token}
    )["IdentityId"]
    _assert_regional_id(ctx, keeper, "the first developer user's identity id")
    _assert_regional_id(ctx, other, "the second developer user's identity id")
    assert keeper != other, "two developer users were registered to one identity"
    assert _developer_users_of(ci, pool_id, keeper) == {keeper_user}, (
        "before the merge the kept identity should hold only its own developer user"
    )

    answer = ci.get_open_id_token(
        IdentityId=keeper, Logins={first_key: first_token, second_key: second_token}
    )
    assert answer["IdentityId"] == keeper, (
        f"the merge returned {'the absorbed identity' if answer['IdentityId'] == other else 'a third identity'}, "
        "not the identity passed in"
    )

    held = _developer_users_of(ci, pool_id, keeper)
    assert held == {keeper_user, merged_user}, (
        f"the kept identity should hold both developer users, it holds {len(held)} "
        f"(own: {keeper_user in held!r}, absorbed: {merged_user in held!r})"
    )
    assert _owner_of(ci, pool_id, merged_user) == keeper, (
        "the absorbed developer user does not map to the kept identity"
    )
    assert _owner_of(ci, pool_id, keeper_user) == keeper, (
        "the kept developer user no longer maps to the kept identity"
    )
    providers = sorted(ci.describe_identity(IdentityId=keeper)["Logins"])
    assert providers == sorted([backend, backend, first_key, second_key]), (
        f"DescribeIdentity of the kept identity listed {len(providers)} logins, expected the "
        "developer provider once per developer user and both user pools"
    )
    absorbed = ci.describe_identity(IdentityId=other)["Logins"]
    assert absorbed == ["DISABLED", ctx.region], (
        f"the absorbed identity should read DISABLED in {ctx.region}, it lists {absorbed!r}"
    )

    # The absorbed developer user keeps signing in, now to the kept identity.
    again = ci.get_open_id_token_for_developer_identity(
        IdentityPoolId=pool_id, Logins={backend: merged_user}
    )
    assert again["IdentityId"] == keeper, "the absorbed developer user signed in to another identity"
    via_login = ci.get_id(IdentityPoolId=pool_id, Logins={second_key: second_token})["IdentityId"]
    assert via_login == keeper, "the absorbed user pool login still resolves to its old identity"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
