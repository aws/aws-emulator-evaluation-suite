"""get-id-merge-keeps-both-developer-users-on-one-identity."""
from __future__ import annotations

import base64
import json
import re
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-id-merge-keeps-both-developer-users-on-one-identity"
GROUP = "linked-logins"
SERVICES = ["cognito-identity"]


def _delete_unless_gone(delete, missing_code: str):
    """A cleanup that raises on every failure except the resource's own not-found code."""

    def undo() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != missing_code:
                raise

    return undo


def _iss_host_path(jwt: str) -> str:
    """The issuer of a JWT without its https:// scheme, which identity pools use as the Logins key."""
    payload = jwt.split(".")[1]
    payload += "=" * (-len(payload) % 4)
    return json.loads(base64.urlsafe_b64decode(payload))["iss"].removeprefix("https://")


def _shaped(ctx, value: str, what: str) -> str:
    """``value`` after asserting the '<region>:<uuid>' form identity pools give their ids."""
    assert re.fullmatch(rf"{re.escape(ctx.region)}:[0-9a-f-]{{36}}", value), (
        f"{what} is not '{ctx.region}:<uuid>' ({len(value)} characters)"
    )
    return value


class _SignIn:
    """A user pool and app client owned by the check, signing in members on demand."""

    def __init__(self, ctx, idp, tag: str):
        self.idp, self.ctx, self.tag = idp, ctx, tag
        self.pool = idp.create_user_pool(
            PoolName=ctx.unique_name(f"sim2real-gidmk-{tag}-"), UserPoolTags={"sim2real": CHECK}
        )["UserPool"]["Id"]
        ctx.on_cleanup(_delete_unless_gone(
            lambda pool=self.pool: idp.delete_user_pool(UserPoolId=pool),
            "ResourceNotFoundException",
        ))
        assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9A-Za-z]+", self.pool) and (
            len(self.pool) <= 55
        ), f"the {tag} user pool id is not '{ctx.region}_<alphanumerics>' ({len(self.pool)} characters)"
        self.client = idp.create_user_pool_client(
            UserPoolId=self.pool, ClientName=f"sim2real-gidmk-{tag}",
            ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
        )["UserPoolClient"]["ClientId"]
        assert re.fullmatch(r"\w{1,128}", self.client), (
            f"the {tag} app client id is not 1 to 128 word characters ({len(self.client)} characters)"
        )

    def token(self) -> str:
        username = self.ctx.unique_name(f"sim2real-{self.tag}-u-")
        password = f"Hv8^{uuid.uuid4().hex}"
        self.idp.admin_create_user(UserPoolId=self.pool, Username=username,
                                   MessageAction="SUPPRESS")
        self.idp.admin_set_user_password(UserPoolId=self.pool, Username=username,
                                         Password=password, Permanent=True)
        return self.idp.admin_initiate_auth(
            UserPoolId=self.pool, ClientId=self.client, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": username, "PASSWORD": password},
        )["AuthenticationResult"]["IdToken"]


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetId with logins of two identities that each hold a different developer user merges them:
    one identity keeps both developer users and both logins, and the other reads DISABLED.

    Reference: https://docs.aws.amazon.com/cognitoidentity/latest/APIReference/API_GetId.html
    """
    idp = ctx.client("cognito-idp")
    ci = ctx.client("cognito-identity")
    red, blue = _SignIn(ctx, idp, "red"), _SignIn(ctx, idp, "blue")
    red_token, blue_token = red.token(), blue.token()
    red_key, blue_key = _iss_host_path(red_token), _iss_host_path(blue_token)
    developer = ctx.unique_name("sim2real.members.")

    ipid = _shaped(ctx, ci.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real_gidmk_"),
        AllowUnauthenticatedIdentities=False,
        DeveloperProviderName=developer,
        CognitoIdentityProviders=[
            {"ProviderName": red_key, "ClientId": red.client},
            {"ProviderName": blue_key, "ClientId": blue.client},
        ],
        IdentityPoolTags={"sim2real": CHECK},
    )["IdentityPoolId"], "CreateIdentityPool's IdentityPoolId")
    ctx.on_cleanup(_delete_unless_gone(lambda: ci.delete_identity_pool(IdentityPoolId=ipid),
                                       "ResourceNotFoundException"))

    red_user, blue_user = ctx.unique_name("red-member-"), ctx.unique_name("blue-member-")
    red_id = _shaped(ctx, ci.get_open_id_token_for_developer_identity(
        IdentityPoolId=ipid, Logins={developer: red_user, red_key: red_token}
    )["IdentityId"], "the red developer user's IdentityId")
    blue_id = _shaped(ctx, ci.get_open_id_token_for_developer_identity(
        IdentityPoolId=ipid, Logins={developer: blue_user, blue_key: blue_token}
    )["IdentityId"], "the blue developer user's IdentityId")
    assert red_id != blue_id, "the two developer users were given one identity before any merge"

    survivor = _shaped(ctx, ci.get_id(
        IdentityPoolId=ipid, Logins={red_key: red_token, blue_key: blue_token}
    )["IdentityId"], "the merging GetId's IdentityId")
    assert survivor in (red_id, blue_id), "the merge answered a third identity instead of keeping one"
    absorbed = blue_id if survivor == red_id else red_id

    users = set(ci.lookup_developer_identity(
        IdentityPoolId=ipid, IdentityId=survivor, MaxResults=10
    ).get("DeveloperUserIdentifierList", []))
    assert users == {red_user, blue_user}, (
        f"the surviving identity should hold both developer users, it holds {len(users)}"
    )
    for user in (red_user, blue_user):
        owner = ci.lookup_developer_identity(
            IdentityPoolId=ipid, DeveloperUserIdentifier=user, MaxResults=10
        )["IdentityId"]
        assert owner == survivor, "a developer user maps to the absorbed identity after the merge"

    held = sorted(ci.describe_identity(IdentityId=survivor)["Logins"])
    assert held == sorted([developer, developer, red_key, blue_key]), (
        f"the surviving identity listed {len(held)} logins, expected both user pools and the "
        "developer provider once per developer user"
    )
    left_behind = ci.describe_identity(IdentityId=absorbed)["Logins"]
    assert left_behind == ["DISABLED", ctx.region], (
        f"the absorbed identity should read DISABLED in {ctx.region}, it lists {left_behind!r}"
    )

    for key, token in ((red_key, red_token), (blue_key, blue_token)):
        resolved = ci.get_id(IdentityPoolId=ipid, Logins={key: token})["IdentityId"]
        assert resolved == survivor, "a login resolves to the absorbed identity after the merge"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
