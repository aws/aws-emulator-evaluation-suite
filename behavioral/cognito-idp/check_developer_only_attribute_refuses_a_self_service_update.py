"""developer-only-attribute-refuses-a-self-service-update."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "developer-only-attribute-refuses-a-self-service-update"
GROUP = "attribute-permissions"
SERVICES = ["cognito-idp"]

PASSWORD = "Sup3r-Secret-Passw0rd!"

_UNAUTHORIZED_ATTRIBUTE_WRITE = ("NotAuthorizedException", "A client attempted to write unauthorized attribute")


def _expect_error(fn, code: str, message: str) -> None:
    """Assert fn() raises exactly (code, message); an unexpected success names what came back."""
    try:
        result = fn()
    except ClientError as exc:
        error = exc.response["Error"]
        assert error["Code"] == code, (
            f"expected code {code!r}, got {error['Code']!r}: {error.get('Message')!r}"
        )
        assert error.get("Message") == message, (
            f"expected message {message!r}, got {error.get('Message')!r}"
        )
        return
    raise AssertionError(f"expected {code} ({message!r}), call returned {result!r} instead")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A developer-only attribute set by an administrator cannot be overwritten by the user's own
    UpdateUserAttributes call: the call is refused and AdminGetUser still reports the admin value,
    while an ordinary mutable attribute in the same request path stays writable."""
    cog = ctx.client("cognito-idp")
    pool_id = cog.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-cip-devattr-"),
        Schema=[{"Name": "plan", "AttributeDataType": "String", "Mutable": True,
                 "DeveloperOnlyAttribute": True}],
        UserPoolTags={"sim2real:managed": "true", "sim2real:prefix": "sim2real-behav"},
    )["UserPool"]["Id"]
    ctx.on_cleanup(lambda _p=pool_id: cog.delete_user_pool(UserPoolId=_p))
    names = [a["Name"] for a in cog.describe_user_pool(UserPoolId=pool_id)["UserPool"]["SchemaAttributes"]]
    assert "dev:custom:plan" in names, (
        f"the developer-only attribute is not in the schema as dev:custom:plan: {names!r}"
    )

    client_id = cog.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-behav-cip-client-"),
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(lambda _p=pool_id, _c=client_id: cog.delete_user_pool_client(UserPoolId=_p, ClientId=_c))

    username = ctx.unique_name("sim2real-behav-cip-user-")
    cog.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    ctx.on_cleanup(lambda _p=pool_id, _u=username: cog.admin_delete_user(UserPoolId=_p, Username=_u))
    cog.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=PASSWORD, Permanent=True)
    cog.admin_update_user_attributes(UserPoolId=pool_id, Username=username,
                                     UserAttributes=[{"Name": "dev:custom:plan", "Value": "gold"}])

    token = cog.initiate_auth(
        ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": PASSWORD},
    )["AuthenticationResult"]["AccessToken"]

    cog.update_user_attributes(AccessToken=token, UserAttributes=[{"Name": "name", "Value": "Pat"}])

    _expect_error(
        lambda: cog.update_user_attributes(
            AccessToken=token, UserAttributes=[{"Name": "dev:custom:plan", "Value": "free"}]),
        *_UNAUTHORIZED_ATTRIBUTE_WRITE,
    )

    attrs = {a["Name"]: a["Value"] for a in
             cog.admin_get_user(UserPoolId=pool_id, Username=username)["UserAttributes"]}
    assert attrs.get("dev:custom:plan") == "gold", (
        f"the developer-only attribute is {attrs.get('dev:custom:plan')!r} after the refused self-update, "
        f"expected the administrator's 'gold'"
    )
    assert attrs.get("name") == "Pat", f"the ordinary attribute write did not land: {attrs.get('name')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
