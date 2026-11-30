"""create-user-pool-client-empty-write-attribute-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-user-pool-client-empty-write-attribute-rejected"
GROUP = "app-clients"
SERVICES = ["cognito-idp"]

_POOL_GONE = ("ResourceNotFoundException",)


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _teardown(undo, *gone):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_undo


def _client_names(idp, pool_id: str) -> set:
    names = set()
    for page in idp.get_paginator("list_user_pool_clients").paginate(
        UserPoolId=pool_id, MaxResults=60
    ):
        names.update(c["ClientName"] for c in page["UserPoolClients"])
    return names


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """An empty string in an app client's WriteAttributes is refused and creates no client; a
    client limited to name lets its user's token write name and refuses family_name.
    """
    idp = ctx.client("cognito-idp")
    raw = ctx.client("cognito-idp", config=Config(parameter_validation=False))

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-client-wattr-"),
        UserPoolTier="LITE",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), *_POOL_GONE))

    flows = ["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"]
    refused_name = "blank-write-attribute"
    try:
        stray = raw.create_user_pool_client(
            UserPoolId=pool_id, ClientName=refused_name, ExplicitAuthFlows=flows,
            WriteAttributes=[""],
        )
    except ClientError as exc:
        code, message = exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    else:
        stray_id = stray["UserPoolClient"]["ClientId"]
        ctx.on_cleanup(_teardown(
            lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=stray_id),
            *_POOL_GONE))
        raise AssertionError(f"WriteAttributes [''] was accepted: {stray['UserPoolClient']!r}")
    assert (code, message) == (
        "InvalidParameterException",
        "1 validation error detected: Value '[]' at 'writeAttributes' failed to satisfy "
        "constraint: Member must satisfy constraint: [Member must have length less than or "
        "equal to 2048, Member must have length greater than or equal to 1]",
    ), f"WriteAttributes [''] was refused with {code!r}: {message!r}"

    client = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="name-writer", ExplicitAuthFlows=flows,
        WriteAttributes=["name"],
    )["UserPoolClient"]
    client_id = client["ClientId"]
    ctx.on_cleanup(_teardown(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
        *_POOL_GONE))
    assert client.get("WriteAttributes") == ["name"], (
        f"the accepted client stored WriteAttributes {client.get('WriteAttributes')!r}"
    )

    names = _client_names(idp, pool_id)
    assert names == {"name-writer"}, f"the pool lists clients {sorted(names)!r}, expected only name-writer"

    username = "attribute-writer"
    password = "Attr-Writer-7q!"
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    ctx.on_cleanup(_teardown(
        lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=username),
        "UserNotFoundException", *_POOL_GONE))
    idp.admin_set_user_password(
        UserPoolId=pool_id, Username=username, Password=password, Permanent=True)

    token = idp.initiate_auth(
        ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": password},
    )["AuthenticationResult"]["AccessToken"]

    code, message = _refusal(lambda: idp.update_user_attributes(
        AccessToken=token, UserAttributes=[{"Name": "family_name", "Value": "Mary Major"}]))
    assert (code, message) == (
        "NotAuthorizedException", "A client attempted to write unauthorized attribute",
    ), f"writing family_name through the name-only client gave {code!r}: {message!r}"

    idp.update_user_attributes(
        AccessToken=token, UserAttributes=[{"Name": "name", "Value": "Richard Roe"}])

    stored = {
        a["Name"]: a["Value"]
        for a in idp.admin_get_user(UserPoolId=pool_id, Username=username)["UserAttributes"]
    }
    assert stored.get("name") == "Richard Roe", f"name read back as {stored.get('name')!r}"
    assert "family_name" not in stored, (
        f"the refused write left family_name {stored.get('family_name')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
